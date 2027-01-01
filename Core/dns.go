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
	"sync"
	"time"
)

type dnsCacheItem struct {
	resp      []byte
	expiresAt time.Time
}

type dnsFlight struct {
	done chan struct{}
	resp []byte
	err  error
}

var (
	dnsCacheMu sync.Mutex
	dnsCache   = make(map[string]dnsCacheItem)

	dnsFlightMu sync.Mutex
	dnsFlights  = make(map[string]*dnsFlight)

	dnsTransMu sync.Mutex
	dnsTrans   = make(map[string]*http.Transport)

	dnsUpstreamSem = make(chan struct{}, 12)
)

// ResolveDoH answers a raw DNS query packet (base64-encoded application/dns-message) via
// DNS-over-HTTPS through the bound node's local SOCKS5 inbound, with caching, concurrent
// query coalescing (singleflight), persistent HTTP connections, and a fast direct public-DNS
// UDP fallback so DNS never blackholes just because the selected proxy node is down.
func ResolveDoH(dnsPacketB64 string, username string, password string, socksPort int) (string, error) {
	dnsPacket, err := base64.StdEncoding.DecodeString(dnsPacketB64)
	if err != nil {
		return "", fmt.Errorf("bad base64 dns packet: %w", err)
	}
	if len(dnsPacket) < 12 {
		return "", fmt.Errorf("invalid dns query packet (%d bytes)", len(dnsPacket))
	}

	// Cache key uses question section + opcode bits (ignoring transaction ID at [0:2]).
	key := string(dnsPacket[2:4]) + "|" + string(dnsPacket[12:])

	if resp, ok := lookupDNSCache(key, dnsPacket); ok {
		return base64.StdEncoding.EncodeToString(resp), nil
	}

	// Singleflight: coalesce concurrent identical queries into one upstream fetch.
	dnsFlightMu.Lock()
	if fl, exists := dnsFlights[key]; exists {
		dnsFlightMu.Unlock()
		<-fl.done
		if fl.err != nil {
			return "", fl.err
		}
		resp := cloneWithID(fl.resp, dnsPacket)
		return base64.StdEncoding.EncodeToString(resp), nil
	}
	fl := &dnsFlight{done: make(chan struct{})}
	dnsFlights[key] = fl
	dnsFlightMu.Unlock()

	resp, fetchErr := fetchDNSWithFallback(dnsPacket, username, password, socksPort)

	dnsFlightMu.Lock()
	fl.resp, fl.err = resp, fetchErr
	delete(dnsFlights, key)
	dnsFlightMu.Unlock()
	close(fl.done)

	if fetchErr != nil {
		return "", fetchErr
	}
	storeDNSCache(key, resp)
	return base64.StdEncoding.EncodeToString(resp), nil
}

func lookupDNSCache(key string, query []byte) ([]byte, bool) {
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()
	item, ok := dnsCache[key]
	if !ok || time.Now().After(item.expiresAt) {
		if ok {
			delete(dnsCache, key)
		}
		return nil, false
	}
	return cloneWithID(item.resp, query), true
}

func storeDNSCache(key string, resp []byte) {
	if len(resp) < 12 {
		return
	}
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()
	if len(dnsCache) > 512 {
		dnsCache = make(map[string]dnsCacheItem)
	}
	dnsCache[key] = dnsCacheItem{
		resp:      append([]byte(nil), resp...),
		expiresAt: time.Now().Add(45 * time.Second),
	}
}

func cloneWithID(resp []byte, query []byte) []byte {
	out := append([]byte(nil), resp...)
	if len(out) >= 2 && len(query) >= 2 {
		out[0], out[1] = query[0], query[1]
	}
	return out
}

func fetchDNSWithFallback(dnsPacket []byte, username, password string, socksPort int) ([]byte, error) {
	// Bound concurrent upstream bursts to protect sing-box and node.
	dnsUpstreamSem <- struct{}{}
	defer func() { <-dnsUpstreamSem }()

	var proxyErr error
	if socksPort > 0 && socksPort <= 65535 {
		socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
		transport := getDoHTransport(socksAddr, username, password)
		for _, ep := range []string{
			"https://cloudflare-dns.com/dns-query",
			"https://dns.google/dns-query",
		} {
			respData, err := dohQueryOnce(ep, dnsPacket, transport)
			if err == nil {
				return respData, nil
			}
			proxyErr = err
		}
	}

	// Fast fallback: query public recursive resolvers directly over UDP 53.
	// Provider's own sockets bypass the NE tunnel, so this works even if the bound node is dead.
	if directResp, directErr := directDNSOverUDP(dnsPacket); directErr == nil {
		return directResp, nil
	}
	if proxyErr != nil {
		return nil, proxyErr
	}
	return nil, fmt.Errorf("DNS resolve failed")
}

func getDoHTransport(socksAddr, username, password string) *http.Transport {
	key := socksAddr + "|" + username
	dnsTransMu.Lock()
	defer dnsTransMu.Unlock()
	if t, ok := dnsTrans[key]; ok {
		return t
	}
	t := &http.Transport{
		DisableKeepAlives:     false,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSocks5(ctx, socksAddr, addr, username, password)
		},
	}
	dnsTrans[key] = t
	return t
}

func dohQueryOnce(endpoint string, dnsPacket []byte, transport *http.Transport) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()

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
	body[0] = dnsPacket[0]
	body[1] = dnsPacket[1]
	return body, nil
}

func directDNSOverUDP(query []byte) ([]byte, error) {
	servers := []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"}
	for _, srv := range servers {
		conn, err := net.DialTimeout("udp", srv, 2*time.Second)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(query); err != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err == nil && n >= 12 && buf[0] == query[0] && buf[1] == query[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
	return nil, fmt.Errorf("direct udp dns fallback failed")
}

// dialViaSocks5 establishes a TCP connection to targetAddr through a username/password SOCKS5 server.
func dialViaSocks5(ctx context.Context, socksAddr, targetAddr, username, password string) (net.Conn, error) {
	var d net.Dialer
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < 5*time.Second {
			d.Timeout = rem
		} else {
			d.Timeout = 5 * time.Second
		}
	} else {
		d.Timeout = 5 * time.Second
	}
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial local socks failed: %w", err)
	}
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	deadline := time.Now().Add(4 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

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

	// Hand over to net/http (leave its own deadlines/context in charge).
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
