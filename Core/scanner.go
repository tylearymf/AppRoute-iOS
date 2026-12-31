package approutecore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ScannedPortResult represents a discovered local TCP port and its proxy/Google probe result.
type ScannedPortResult struct {
	Host             string `json:"host"`             // probed IP address, e.g. "127.0.0.1" or Wi-Fi IP
	Port             int    `json:"port"`
	Protocol         string `json:"protocol"`         // "SOCKS5/HTTP", "SOCKS5", "HTTP", "TCP"
	RecommendedProto string `json:"recommendedProto"` // "SOCKS5", "HTTP", ""
	IsProxy          bool   `json:"isProxy"`          // true when SOCKS5/HTTP protocol handshake succeeded even if Google failed
	GoogleOK         bool   `json:"googleOK"`
	AuthRequired     bool   `json:"authRequired"`
	LatencyMs        int    `json:"latencyMs"`
	Detail           string `json:"detail"`
}

var (
	scanMu     sync.Mutex
	scanCancel context.CancelFunc
	scanGen    uint64
)

// CancelLocalScan cancels an in-flight ScanLocalVPNPorts call if any.
func CancelLocalScan() {
	scanMu.Lock()
	if scanCancel != nil {
		scanCancel()
		scanCancel = nil
	}
	scanMu.Unlock()
}

// ScanLocalVPNPorts scans 127.0.0.1:1..65535 (excluding excludePort), detects SOCKS5/HTTP proxies,
// and tests real HTTPS connectivity to https://www.google.com/generate_204 through each proxy.
// Returns a JSON array of ScannedPortResult.
func ScanLocalVPNPorts(excludePort int, probeTimeoutMs int) (string, error) {
	if probeTimeoutMs <= 0 {
		probeTimeoutMs = 3500
	}

	ctx, cancel := context.WithCancel(context.Background())
	scanMu.Lock()
	if scanCancel != nil {
		scanCancel()
	}
	scanGen++
	myGen := scanGen
	scanCancel = cancel
	scanMu.Unlock()
	defer func() {
		scanMu.Lock()
		if scanGen == myGen {
			scanCancel = nil
		}
		scanMu.Unlock()
		cancel()
	}()

	// Phase 1: Fast concurrent loopback TCP scan (1..65535)
	const scanWorkers = 64
	portCh := make(chan int, 256)
	var openMu sync.Mutex
	var openPorts []int

	var wg sync.WaitGroup
	for i := 0; i < scanWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := net.Dialer{Timeout: 80 * time.Millisecond}
			for port := range portCh {
				if ctx.Err() != nil {
					return
				}
				conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if err == nil {
					_ = conn.Close()
					openMu.Lock()
					openPorts = append(openPorts, port)
					openMu.Unlock()
				}
			}
		}()
	}

scanLoop:
	for p := 1; p <= 65535; p++ {
		if p == excludePort {
			continue
		}
		select {
		case <-ctx.Done():
			break scanLoop
		case portCh <- p:
		}
	}
	close(portCh)
	wg.Wait()

	if ctx.Err() != nil {
		return "[]", fmt.Errorf("scan cancelled")
	}

	// Phase 2: Probe each open port for SOCKS5 / HTTP proxy & real Google generate_204 reachability
	probeTimeout := time.Duration(probeTimeoutMs) * time.Millisecond
	var resMu sync.Mutex
	results := make([]ScannedPortResult, 0, len(openPorts))
	sem := make(chan struct{}, 16)
	var pwg sync.WaitGroup

	for _, port := range openPorts {
		pwg.Add(1)
		go func(p int) {
			defer pwg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
				defer func() { <-sem }()
			}
			r := probePortForVPN(ctx, "127.0.0.1", p, probeTimeout)
			resMu.Lock()
			results = append(results, r)
			resMu.Unlock()
		}(port)
	}
	pwg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].GoogleOK != results[j].GoogleOK {
			return results[i].GoogleOK
		}
		if results[i].GoogleOK && results[j].GoogleOK && results[i].LatencyMs != results[j].LatencyMs {
			return results[i].LatencyMs < results[j].LatencyMs
		}
		if results[i].AuthRequired != results[j].AuthRequired {
			return results[i].AuthRequired
		}
		return results[i].Port < results[j].Port
	})

	out, err := json.Marshal(results)
	if err != nil {
		return "[]", err
	}
	return string(out), nil
}

func probePortForVPN(ctx context.Context, host string, port int, timeout time.Duration) ScannedPortResult {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	}
	sIsProxy, sAuth, sOK, sMs := testSocks5Google(ctx, host, port, timeout)
	hIsProxy, hAuth, hOK, hMs := testHTTPProxyGoogle(ctx, host, port, timeout)

	res := ScannedPortResult{
		Host:      host,
		Port:      port,
		Protocol:  "TCP",
		IsProxy:   sIsProxy || hIsProxy,
		LatencyMs: -1,
		Detail:    "普通开放端口（非 HTTP/SOCKS 代理协议）",
	}

	switch {
	case sOK && hOK:
		res.Protocol = "SOCKS5/HTTP"
		res.RecommendedProto = "SOCKS5"
		res.GoogleOK = true
		if sMs > 0 && (hMs <= 0 || sMs <= hMs) {
			res.LatencyMs = sMs
		} else {
			res.LatencyMs = hMs
		}
		res.Detail = "混合代理，已测通 Google"
	case sOK:
		res.Protocol = "SOCKS5"
		res.RecommendedProto = "SOCKS5"
		res.GoogleOK = true
		res.LatencyMs = sMs
		res.Detail = "SOCKS5 代理，已测通 Google"
	case hOK:
		res.Protocol = "HTTP"
		res.RecommendedProto = "HTTP"
		res.GoogleOK = true
		res.LatencyMs = hMs
		res.Detail = "HTTP 代理，已测通 Google"
	case sAuth || hAuth:
		res.AuthRequired = true
		if sAuth && hAuth {
			res.Protocol = "SOCKS5/HTTP"
			res.RecommendedProto = "SOCKS5"
		} else if sAuth {
			res.Protocol = "SOCKS5"
			res.RecommendedProto = "SOCKS5"
		} else {
			res.Protocol = "HTTP"
			res.RecommendedProto = "HTTP"
		}
		res.Detail = "确认是代理端口（需要用户名/密码认证），填入账号密码后即可使用"
	case sIsProxy || hIsProxy:
		if sIsProxy && hIsProxy {
			res.Protocol = "SOCKS5/HTTP"
			res.RecommendedProto = "SOCKS5"
		} else if sIsProxy {
			res.Protocol = "SOCKS5"
			res.RecommendedProto = "SOCKS5"
		} else {
			res.Protocol = "HTTP"
			res.RecommendedProto = "HTTP"
		}
		res.Detail = "确认是代理协议端口，但未测通 Google（常见原因：对方客户端分流规则对 google.com 直连/拦截，或对方当前节点异常；仍可添加后实测）"
	}

	return res
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func testSocks5Google(ctx context.Context, host string, port int, timeout time.Duration) (isProxy bool, authReq bool, googleOK bool, latencyMs int) {
	dialer := net.Dialer{Timeout: 600 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, false, false, -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// SOCKS5 greeting: VER=5, NMETHODS=2, METHODS=[NO_AUTH(0x00), USERPASS(0x02)]
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return false, false, false, -1
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 0x05 {
		return false, false, false, -1
	}
	if reply[1] == 0x02 {
		return true, true, false, -1
	}
	if reply[1] != 0x00 {
		return true, false, false, -1
	}

	// Send SOCKS5 CONNECT to www.google.com:443
	start := time.Now()
	targetHost := "www.google.com"
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, []byte(targetHost)...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, 443)
	req = append(req, portBytes...)
	if _, err := conn.Write(req); err != nil {
		return true, false, false, -1
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 || hdr[1] != 0x00 {
		return true, false, false, -1
	}
	// Drain BND.ADDR + BND.PORT
	switch hdr[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return true, false, false, -1
		}
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return true, false, false, -1
		}
		if _, err := io.ReadFull(conn, make([]byte, int(lenBuf[0])+2)); err != nil {
			return true, false, false, -1
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return true, false, false, -1
		}
	default:
		return true, false, false, -1
	}

	if checkGoogleGenerate204OverTLS(ctx, conn, timeout) {
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return true, false, true, ms
	}
	return true, false, false, -1
}

func testHTTPProxyGoogle(ctx context.Context, host string, port int, timeout time.Duration) (isProxy bool, authReq bool, googleOK bool, latencyMs int) {
	dialer := net.Dialer{Timeout: 600 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, false, false, -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	start := time.Now()
	connectReq := "CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
	if _, err := conn.Write([]byte(connectReq)); err != nil {
		return false, false, false, -1
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(statusLine, "HTTP/") {
		return false, false, false, -1
	}
	// Drain response headers until empty line
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return true, false, false, -1
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	if strings.Contains(statusLine, " 407 ") {
		return true, true, false, -1
	}
	// Only 200 means a real HTTP CONNECT proxy. Responses like 405 Method Not Allowed
	// or 404 indicate a local HTTP API/control server (e.g. external-controller), not a forward proxy.
	if !strings.Contains(statusLine, " 200 ") {
		return false, false, false, -1
	}

	bconn := &bufferedConn{Conn: conn, r: br}
	if checkGoogleGenerate204OverTLS(ctx, bconn, timeout) {
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return true, false, true, ms
	}
	return true, false, false, -1
}

func checkGoogleGenerate204OverTLS(ctx context.Context, rawConn net.Conn, timeout time.Duration) bool {
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: "www.google.com",
		MinVersion: tls.VersionTLS12,
	})
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hctx); err != nil {
		return false
	}
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	httpReq := "GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: AppRoute/0.1\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
		return false
	}
	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return false
	}
	return strings.HasPrefix(statusLine, "HTTP/") &&
		(strings.Contains(statusLine, " 204 ") ||
			strings.Contains(statusLine, " 200 ") ||
			strings.Contains(statusLine, " 301 ") ||
			strings.Contains(statusLine, " 302 "))
}

// ProbeProxyPort probes a single host:port immediately (useful when the user knows the local proxy port
// exposed by a TUN-mode VPN client) and returns one ScannedPortResult JSON object.
func ProbeProxyPort(host string, port int, probeTimeoutMs int) (string, error) {
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("端口需在 1~65535 之间")
	}
	if probeTimeoutMs <= 0 {
		probeTimeoutMs = 3500
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(probeTimeoutMs*3)*time.Millisecond)
	defer cancel()
	res := probePortForVPN(ctx, host, port, time.Duration(probeTimeoutMs)*time.Millisecond)
	data, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ScanTUNCandidatePorts scans common HTTP/SOCKS proxy ports on local non-loopback IPv4 interfaces
// (Wi-Fi IP, where proxy-sharing servers may bind instead of loopback) and common TUN gateway IPs
// such as 198.18.0.1. Only ports confirmed to speak SOCKS5/HTTP are returned.
func ScanTUNCandidatePorts(excludePort int, probeTimeoutMs int) (string, error) {
	if probeTimeoutMs <= 0 {
		probeTimeoutMs = 2500
	}
	hostSet := make(map[string]bool)
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if ip4 := ip.To4(); ip4 != nil {
					hostSet[ip4.String()] = true
				}
			}
		}
	}
	// Common TUN fake-ip gateway addresses used by proxy clients
	for _, gw := range []string{"198.18.0.1", "172.19.0.1"} {
		hostSet[gw] = true
	}

	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	commonPorts := []int{1080, 1081, 1082, 1086, 1087, 6152, 7890, 7891, 7897, 8001, 8080, 8081, 8118, 8888, 8889, 10808, 10809}
	type hp struct {
		host string
		port int
	}
	var targets []hp
	for _, h := range hosts {
		for _, p := range commonPorts {
			if p == excludePort {
				continue
			}
			targets = append(targets, hp{host: h, port: p})
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(probeTimeoutMs*8)*time.Millisecond)
	defer cancel()
	probeTimeout := time.Duration(probeTimeoutMs) * time.Millisecond

	results := make([]ScannedPortResult, 0)
	var mu sync.Mutex
	sem := make(chan struct{}, 24)
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(item hp) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
				defer func() { <-sem }()
			}
			r := probePortForVPN(ctx, item.host, item.port, probeTimeout)
			if r.IsProxy {
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}(t)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].GoogleOK != results[j].GoogleOK {
			return results[i].GoogleOK
		}
		if results[i].Host != results[j].Host {
			return results[i].Host < results[j].Host
		}
		return results[i].Port < results[j].Port
	})
	out, err := json.Marshal(results)
	if err != nil {
		return "[]", err
	}
	return string(out), nil
}
