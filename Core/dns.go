package approutecore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// ResolveDoH answers a raw DNS query packet (base64-encoded application/dns-message) via
// DNS-over-HTTPS, dialing the DoH endpoint through the local sing-box SOCKS5 inbound over TCP
// (with RFC1929 auth). Uses string/base64 + int signature to match gomobile's most reliable
// binding types (identical shape to ParseShadowrocketConf / ProbeProxyPort).
// Returns a base64-encoded DNS response packet.
func ResolveDoH(dnsPacketB64 string, username string, password string, socksPort int) (string, error) {
	dnsPacket, err := base64.StdEncoding.DecodeString(dnsPacketB64)
	if err != nil {
		return "", fmt.Errorf("bad base64 dns packet: %w", err)
	}
	if len(dnsPacket) < 12 {
		return "", fmt.Errorf("invalid dns query packet (%d bytes)", len(dnsPacket))
	}
	if socksPort <= 0 || socksPort > 65535 {
		return "", fmt.Errorf("invalid socks port %d", socksPort)
	}

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	endpoints := []string{
		"https://cloudflare-dns.com/dns-query",
		"https://dns.google/dns-query",
	}

	var lastErr error
	for _, ep := range endpoints {
		respData, err := dohQueryOnce(ep, dnsPacket, username, password, socksAddr)
		if err == nil {
			return base64.StdEncoding.EncodeToString(respData), nil
		}
		lastErr = err
	}
	return "", lastErr
}

func dohQueryOnce(endpoint string, dnsPacket []byte, username, password, socksAddr string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	transport := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSocks5(ctx, socksAddr, addr, username, password)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(dnsPacket))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh http status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("short doh response (%d bytes)", len(body))
	}
	// Guarantee transaction ID matches the original client query.
	body[0] = dnsPacket[0]
	body[1] = dnsPacket[1]
	return body, nil
}

// dialViaSocks5 establishes a TCP connection to targetAddr through a username/password SOCKS5 server.
func dialViaSocks5(ctx context.Context, socksAddr, targetAddr, username, password string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial local socks failed: %w", err)
	}
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Greeting: VER=5, NMETHODS=1, username/password auth (0x02)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return fail(err)
	}
	gResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, gResp); err != nil {
		return fail(err)
	}
	if gResp[0] != 0x05 || gResp[1] != 0x02 {
		return fail(fmt.Errorf("socks5 auth method rejected: %v", gResp))
	}

	uBytes := []byte(username)
	pBytes := []byte(password)
	if len(uBytes) > 255 || len(pBytes) > 255 {
		return fail(fmt.Errorf("socks credentials too long"))
	}
	auth := make([]byte, 0, 3+len(uBytes)+len(pBytes))
	auth = append(auth, 0x01, byte(len(uBytes)))
	auth = append(auth, uBytes...)
	auth = append(auth, byte(len(pBytes)))
	auth = append(auth, pBytes...)
	if _, err := conn.Write(auth); err != nil {
		return fail(err)
	}
	aResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, aResp); err != nil {
		return fail(err)
	}
	if aResp[1] != 0x00 {
		return fail(fmt.Errorf("socks5 auth failed status=%d", aResp[1]))
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fail(fmt.Errorf("split target addr failed: %w", err))
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return fail(fmt.Errorf("bad target port: %s", portStr))
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("target domain too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fail(err)
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("socks5 connect rep=%d", hdr[1]))
	}
	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lenB [1]byte
		if _, err := io.ReadFull(conn, lenB[:]); err != nil {
			return fail(err)
		}
		addrLen = int(lenB[0])
	default:
		return fail(fmt.Errorf("unexpected socks5 atyp %d", hdr[3]))
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return fail(err)
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
