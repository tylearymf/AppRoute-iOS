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
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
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

type ipDomainItem struct {
	domain    string
	expiresAt time.Time
}

type domesticProbeFlight struct {
	done chan struct{}
	ip   netip.Addr
	ok   bool
}

var (
	dnsCacheMu sync.Mutex
	dnsCache   = make(map[string]dnsCacheItem)

	dnsFlightMu sync.Mutex
	dnsFlights  = make(map[string]*dnsFlight)

	dnsTransMu sync.Mutex
	dnsTrans   = make(map[string]*http.Transport)

	outboundDoHTransMu sync.Mutex
	outboundDoHTrans   = make(map[string]*http.Transport)

	dnsUpstreamSem = make(chan struct{}, 16)

	ipDomainMu    sync.Mutex
	ipDomainCache = make(map[netip.Addr]ipDomainItem)

	domesticProbeMu      sync.Mutex
	domesticProbeFlights = make(map[string]*domesticProbeFlight)

	domesticDoHTransOnce sync.Once
	domesticDoHTrans     *http.Transport
)

// ResetDNSTransports closes idle connections and clears cached DoH HTTP transports.
// Called whenever sing-box stops or restarts so stale SOCKS5 connections/credentials are freed.
func ResetDNSTransports() {
	dnsTransMu.Lock()
	old := dnsTrans
	dnsTrans = make(map[string]*http.Transport)
	dnsTransMu.Unlock()
	for _, tr := range old {
		tr.CloseIdleConnections()
	}

	outboundDoHTransMu.Lock()
	oldOut := outboundDoHTrans
	outboundDoHTrans = make(map[string]*http.Transport)
	outboundDoHTransMu.Unlock()
	for _, tr := range oldOut {
		tr.CloseIdleConnections()
	}
}

func ClearDNSCaches() {
	dnsCacheMu.Lock()
	dnsCache = make(map[string]dnsCacheItem)
	dnsCacheMu.Unlock()

	ipDomainMu.Lock()
	if len(ipDomainCache) > 256 {
		ipDomainCache = make(map[netip.Addr]ipDomainItem)
	}
	ipDomainMu.Unlock()

	if domesticDoHTrans != nil {
		domesticDoHTrans.CloseIdleConnections()
	}
	dnsTransMu.Lock()
	transList := make([]*http.Transport, 0, len(dnsTrans))
	for _, tr := range dnsTrans {
		transList = append(transList, tr)
	}
	dnsTransMu.Unlock()
	for _, tr := range transList {
		tr.CloseIdleConnections()
	}

	outboundDoHTransMu.Lock()
	outList := make([]*http.Transport, 0, len(outboundDoHTrans))
	for _, tr := range outboundDoHTrans {
		outList = append(outList, tr)
	}
	outboundDoHTransMu.Unlock()
	for _, tr := range outList {
		tr.CloseIdleConnections()
	}
}

func getDomesticDoHTransport() *http.Transport {
	domesticDoHTransOnce.Do(func() {
		domesticDoHTrans = &http.Transport{
			DisableKeepAlives:     false,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   2,
			MaxConnsPerHost:       2,
			IdleConnTimeout:       20 * time.Second,
			TLSHandshakeTimeout:   2 * time.Second,
			ResponseHeaderTimeout: 2 * time.Second,
		}
	})
	return domesticDoHTrans
}

// ResolveDoH answers a raw DNS query packet (base64-encoded application/dns-message).
// In rule:* mode it performs split-DNS using DecideRoute:
//   - "reject": returns immediate NXDOMAIN
//   - "direct": resolves concurrently via domestic resolvers (AliDNS / DNSPod) for local CDN IPs
//   - "proxy": suppresses AAAA / HTTPS(Type 65) / SVCB(Type 64) with immediate empty NOERROR
//     to avoid IPv6 blackholes and QUIC alpn=h3 races, and races Cloudflare/Google DoH in parallel.
func ResolveDoH(dnsPacketB64 string, username string, password string, socksPort int) (string, error) {
	dnsPacket, err := base64.StdEncoding.DecodeString(dnsPacketB64)
	if err != nil {
		return "", fmt.Errorf("bad base64 dns packet: %w", err)
	}
	if len(dnsPacket) < 12 {
		return "", fmt.Errorf("invalid dns query packet (%d bytes)", len(dnsPacket))
	}

	qname, qtype, qEnd, qOK := parseDNSQuestion(dnsPacket)
	isRuleMode := strings.HasPrefix(username, "rule:")
	policy := "proxy"
	if isRuleMode && qOK && qname != "" {
		policy = DecideRoute(qname)
	}

	if policy == "reject" && qOK {
		resp := synthesizeEmptyDNSResponse(dnsPacket, qEnd, 3) // NXDOMAIN
		return base64.StdEncoding.EncodeToString(resp), nil
	}

	// On proxied routes, suppress AAAA (28), HTTPS (65), and SVCB (64) immediately with
	// RFC 2308 empty NOERROR so apps use IPv4 cleanly and skip h3/ipv6hint wasted races.
	if policy == "proxy" && qOK && (qtype == 28 || qtype == 65 || qtype == 64) {
		resp := synthesizeEmptyDNSResponse(dnsPacket, qEnd, 0)
		return base64.StdEncoding.EncodeToString(resp), nil
	}

	// Cache key includes route policy + opcode bits + question section (ignoring transaction ID).
	key := policy + "|" + string(dnsPacket[2:4]) + "|" + string(dnsPacket[12:])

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

	var resp []byte
	var fetchErr error
	if policy == "direct" {
		resp, fetchErr = resolveDomesticDNS(dnsPacket)
	} else {
		resp, fetchErr = fetchProxyDNSWithFallback(dnsPacket, username, password, socksPort)
	}

	dnsFlightMu.Lock()
	fl.resp, fl.err = resp, fetchErr
	delete(dnsFlights, key)
	dnsFlightMu.Unlock()
	close(fl.done)

	if fetchErr != nil {
		return "", fetchErr
	}
	if qOK && qname != "" {
		recordDNSAnswerIPs(qname, resp)
	}
	ttl := 45 * time.Second
	if policy == "direct" {
		ttl = 60 * time.Second
	}
	storeDNSCache(key, resp, ttl)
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

func storeDNSCache(key string, resp []byte, ttl time.Duration) {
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
		expiresAt: time.Now().Add(ttl),
	}
}

func cloneWithID(resp []byte, query []byte) []byte {
	out := append([]byte(nil), resp...)
	if len(out) >= 2 && len(query) >= 2 {
		out[0], out[1] = query[0], query[1]
	}
	return out
}

// MARK: - DNS Wire Parsing, Synthesis & Reverse IP->Domain Cache

func parseDNSQuestion(pkt []byte) (qname string, qtype uint16, questionEnd int, ok bool) {
	if len(pkt) < 17 {
		return "", 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, 0, false
	}
	var sb strings.Builder
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 {
			return "", 0, 0, false
		}
		if off+1+l > len(pkt) {
			return "", 0, 0, false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		for i := off + 1; i < off+1+l; i++ {
			c := pkt[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			sb.WriteByte(c)
		}
		off += 1 + l
	}
	if off+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[off : off+2])
	return sb.String(), qtype, off + 4, true
}

func synthesizeEmptyDNSResponse(query []byte, questionEnd int, rcode uint8) []byte {
	if questionEnd < 12 || questionEnd > len(query) {
		questionEnd = len(query)
	}
	resp := make([]byte, questionEnd)
	resp[0] = query[0]
	resp[1] = query[1]
	// QR=1 (0x80), preserve OPCODE + RD from query[2]
	resp[2] = 0x80 | (query[2] & 0x79)
	// RA=1 (0x80) | RCODE
	resp[3] = 0x80 | (rcode & 0x0F)
	// QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
	resp[4], resp[5] = 0, 1
	copy(resp[12:], query[12:questionEnd])
	return resp
}

func buildDNSQueryA(domain string) []byte {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil
	}
	var buf bytes.Buffer
	// 12-byte header: ID=0x1234, RD=1, QDCOUNT=1
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	// QTYPE=A (1), QCLASS=IN (1)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes()
}

func skipDNSName(pkt []byte, off int) (int, bool) {
	for steps := 0; steps < 128; steps++ {
		if off >= len(pkt) {
			return 0, false
		}
		b := pkt[off]
		if b == 0 {
			return off + 1, true
		}
		if b&0xC0 == 0xC0 {
			if off+2 > len(pkt) {
				return 0, false
			}
			return off + 2, true
		}
		if b&0xC0 != 0 {
			return 0, false
		}
		off += 1 + int(b)
	}
	return 0, false
}

func extractAnswerIPs(resp []byte) []netip.Addr {
	if len(resp) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return nil
	}
	off := 12
	var ok bool
	for i := 0; i < qdCount; i++ {
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return nil
		}
		off += 4
	}
	out := make([]netip.Addr, 0, anCount)
	for i := 0; i < anCount; i++ {
		off, ok = skipDNSName(resp, off)
		if !ok || off+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > len(resp) {
			break
		}
		if rrType == 1 && rdLen == 4 {
			addr := netip.AddrFrom4([4]byte{resp[off], resp[off+1], resp[off+2], resp[off+3]})
			out = append(out, addr)
		} else if rrType == 28 && rdLen == 16 {
			var b16 [16]byte
			copy(b16[:], resp[off:off+16])
			out = append(out, netip.AddrFrom16(b16).Unmap())
		}
		off += rdLen
	}
	return out
}

func recordDNSAnswerIPs(qname string, resp []byte) {
	if qname == "" || len(resp) < 12 {
		return
	}
	ips := extractAnswerIPs(resp)
	if len(ips) == 0 {
		return
	}
	exp := time.Now().Add(5 * time.Minute)
	ipDomainMu.Lock()
	defer ipDomainMu.Unlock()
	if len(ipDomainCache) > 512 {
		ipDomainCache = make(map[netip.Addr]ipDomainItem)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !isLocalOrReservedAddr(ip) {
			ipDomainCache[ip] = ipDomainItem{domain: qname, expiresAt: exp}
		}
	}
}

func lookupIPDomain(addr netip.Addr) string {
	addr = addr.Unmap()
	ipDomainMu.Lock()
	defer ipDomainMu.Unlock()
	item, ok := ipDomainCache[addr]
	if !ok || time.Now().After(item.expiresAt) {
		if ok {
			delete(ipDomainCache, addr)
		}
		return ""
	}
	return item.domain
}

// MARK: - Domestic DNS Resolution & Long-Tail CN IP Probe

func resolveDomesticDNS(dnsPacket []byte) ([]byte, error) {
	dnsUpstreamSem <- struct{}{}
	defer func() { <-dnsUpstreamSem }()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, 3)

	// Race encrypted AliDNS DoH + AliDNS UDP + DNSPod UDP in parallel.
	go func() {
		d, err := dohQueryCtx(ctx, "https://223.5.5.5/dns-query", dnsPacket, getDomesticDoHTransport())
		ch <- res{d, err}
	}()
	go func() {
		d, err := udpDNSQueryCtx(ctx, "223.5.5.5:53", dnsPacket)
		ch <- res{d, err}
	}()
	go func() {
		d, err := udpDNSQueryCtx(ctx, "119.29.29.29:53", dnsPacket)
		ch <- res{d, err}
	}()

	var lastErr error
	for i := 0; i < 3; i++ {
		r := <-ch
		if r.err == nil && len(r.data) >= 12 {
			cancel()
			return r.data, nil
		}
		lastErr = r.err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("domestic DNS resolve failed")
}

// probeDomesticA performs a fast singleflight encrypted domestic DoH lookup (with UDP fallback)
// to determine whether a long-tail unknown domain resolves to a Chinese IPv4 address.
func probeDomesticA(domain string) (netip.Addr, bool) {
	domesticProbeMu.Lock()
	if fl, exists := domesticProbeFlights[domain]; exists {
		domesticProbeMu.Unlock()
		<-fl.done
		return fl.ip, fl.ok
	}
	fl := &domesticProbeFlight{done: make(chan struct{})}
	domesticProbeFlights[domain] = fl
	domesticProbeMu.Unlock()

	ip, ok := doProbeDomesticA(domain)

	domesticProbeMu.Lock()
	fl.ip, fl.ok = ip, ok
	delete(domesticProbeFlights, domain)
	domesticProbeMu.Unlock()
	close(fl.done)
	return ip, ok
}

func doProbeDomesticA(domain string) (netip.Addr, bool) {
	query := buildDNSQueryA(domain)
	if len(query) == 0 {
		return netip.Addr{}, false
	}

	// Prefer encrypted DoH by IP (immune to local/ISP transparent UDP 53 hijacking).
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, 2)
	tr := getDomesticDoHTransport()
	for _, ep := range []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"} {
		endpoint := ep
		go func() {
			d, err := dohQueryCtx(ctx, endpoint, query, tr)
			ch <- res{d, err}
		}()
	}

	var resp []byte
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.err == nil && len(r.data) >= 12 {
			resp = r.data
			cancel()
			break
		}
	}

	if len(resp) < 12 {
		udpCtx, udpCancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer udpCancel()
		if d, err := udpDNSQueryCtx(udpCtx, "223.5.5.5:53", query); err == nil {
			resp = d
		}
	}

	for _, ip := range extractAnswerIPs(resp) {
		ip = ip.Unmap()
		if ip.Is4() && !isLocalOrReservedAddr(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// MARK: - Proxied DoH Racing & Direct UDP Fallback

func fetchProxyDNSWithFallback(dnsPacket []byte, username, password string, socksPort int) ([]byte, error) {
	dnsUpstreamSem <- struct{}{}
	defer func() { <-dnsUpstreamSem }()

	var proxyErr error
	if socksPort > 0 && socksPort <= 65535 {
		socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
		transport := getDoHTransport(socksAddr, username, password)
		ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
		defer cancel()

		type res struct {
			data []byte
			err  error
		}
		endpoints := []string{
			"https://cloudflare-dns.com/dns-query",
			"https://dns.google/dns-query",
		}
		ch := make(chan res, len(endpoints))
		for idx, ep := range endpoints {
			endpoint := ep
			delay := time.Duration(idx) * 250 * time.Millisecond
			go func() {
				if delay > 0 {
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						ch <- res{nil, ctx.Err()}
						return
					case <-timer.C:
					}
				}
				d, err := dohQueryCtx(ctx, endpoint, dnsPacket, transport)
				ch <- res{d, err}
			}()
		}
		for i := 0; i < len(endpoints); i++ {
			r := <-ch
			if r.err == nil && len(r.data) >= 12 {
				cancel()
				return r.data, nil
			}
			proxyErr = r.err
		}
	}

	// Fast parallel UDP fallback so DNS never blackholes when the bound node is unreachable.
	if directResp, directErr := directDNSOverUDP(dnsPacket); directErr == nil {
		return directResp, nil
	}
	if proxyErr != nil {
		return nil, proxyErr
	}
	return nil, fmt.Errorf("DNS resolve failed")
}

func getDoHTransport(socksAddr, username, password string) *http.Transport {
	key := socksAddr + "|" + username + "|" + password
	dnsTransMu.Lock()
	defer dnsTransMu.Unlock()
	if t, ok := dnsTrans[key]; ok {
		return t
	}
	t := &http.Transport{
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       2,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   2500 * time.Millisecond,
		ResponseHeaderTimeout: 2500 * time.Millisecond,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSocks5(ctx, socksAddr, addr, username, password)
		},
	}
	dnsTrans[key] = t
	return t
}

// ResolveDNSPacketInProcess answers a raw wire DNS query directly inside Go (used by the
// NEPacketTunnelProvider gVisor TUN stack), dialing proxy DoH directly via sing-box outbound
// without hopping through loopback SOCKS5.
// policyMode: "direct", "rule", or "global".
func ResolveDNSPacketInProcess(dnsPacket []byte, policyMode string, nodeTag string) ([]byte, error) {
	if len(dnsPacket) < 12 {
		return nil, fmt.Errorf("invalid dns query packet (%d bytes)", len(dnsPacket))
	}
	qname, qtype, qEnd, qOK := parseDNSQuestion(dnsPacket)
	policy := "proxy"
	switch policyMode {
	case "direct":
		policy = "direct"
	case "rule":
		if qOK && qname != "" {
			policy = DecideRoute(qname)
		}
	default:
		policy = "proxy"
	}

	if policy == "reject" && qOK {
		return synthesizeEmptyDNSResponse(dnsPacket, qEnd, 3), nil
	}
	if policy == "proxy" && qOK && (qtype == 28 || qtype == 65 || qtype == 64) {
		return synthesizeEmptyDNSResponse(dnsPacket, qEnd, 0), nil
	}

	key := policy + "|" + string(dnsPacket[2:4]) + "|" + string(dnsPacket[12:])
	if resp, ok := lookupDNSCache(key, dnsPacket); ok {
		return resp, nil
	}

	dnsFlightMu.Lock()
	if fl, exists := dnsFlights[key]; exists {
		dnsFlightMu.Unlock()
		<-fl.done
		if fl.err != nil {
			return nil, fl.err
		}
		return cloneWithID(fl.resp, dnsPacket), nil
	}
	fl := &dnsFlight{done: make(chan struct{})}
	dnsFlights[key] = fl
	dnsFlightMu.Unlock()

	var resp []byte
	var fetchErr error
	if policy == "direct" {
		resp, fetchErr = resolveDomesticDNS(dnsPacket)
	} else {
		resp, fetchErr = fetchProxyDNSViaOutboundWithFallback(dnsPacket, nodeTag)
	}

	dnsFlightMu.Lock()
	fl.resp, fl.err = resp, fetchErr
	delete(dnsFlights, key)
	dnsFlightMu.Unlock()
	close(fl.done)

	if fetchErr != nil {
		return nil, fetchErr
	}
	if qOK && qname != "" {
		recordDNSAnswerIPs(qname, resp)
	}
	ttl := 45 * time.Second
	if policy == "direct" {
		ttl = 60 * time.Second
	}
	storeDNSCache(key, resp, ttl)
	return cloneWithID(resp, dnsPacket), nil
}

func fetchProxyDNSViaOutboundWithFallback(dnsPacket []byte, nodeTag string) ([]byte, error) {
	dnsUpstreamSem <- struct{}{}
	defer func() { <-dnsUpstreamSem }()

	var proxyErr error
	if nodeTag != "" {
		if _, ok := lookupBoxOutbound(nodeTag); ok {
			transport := getOutboundDoHTransport(nodeTag)
			ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
			defer cancel()

			type res struct {
				data []byte
				err  error
			}
			endpoints := []string{
				"https://cloudflare-dns.com/dns-query",
				"https://dns.google/dns-query",
			}
			ch := make(chan res, len(endpoints))
			for idx, ep := range endpoints {
				endpoint := ep
				delay := time.Duration(idx) * 250 * time.Millisecond
				go func() {
					if delay > 0 {
						timer := time.NewTimer(delay)
						select {
						case <-ctx.Done():
							timer.Stop()
							ch <- res{nil, ctx.Err()}
							return
						case <-timer.C:
						}
					}
					d, err := dohQueryCtx(ctx, endpoint, dnsPacket, transport)
					ch <- res{d, err}
				}()
			}
			for i := 0; i < len(endpoints); i++ {
				r := <-ch
				if r.err == nil && len(r.data) >= 12 {
					cancel()
					return r.data, nil
				}
				proxyErr = r.err
			}
		}
	}

	if directResp, directErr := directDNSOverUDP(dnsPacket); directErr == nil {
		return directResp, nil
	}
	if proxyErr != nil {
		return nil, proxyErr
	}
	return nil, fmt.Errorf("in-process DNS resolve failed")
}

func getOutboundDoHTransport(nodeTag string) *http.Transport {
	outboundDoHTransMu.Lock()
	defer outboundDoHTransMu.Unlock()
	if t, ok := outboundDoHTrans[nodeTag]; ok {
		return t
	}
	tag := nodeTag
	t := &http.Transport{
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       2,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   2500 * time.Millisecond,
		ResponseHeaderTimeout: 2500 * time.Millisecond,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer, ok := lookupBoxOutbound(tag)
			if !ok {
				return nil, fmt.Errorf("outbound %s not running", tag)
			}
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("bad port %s", portStr)
			}
			return dialer.DialContext(ctx, network, M.ParseSocksaddrHostPort(host, uint16(port)))
		},
	}
	outboundDoHTrans[nodeTag] = t
	return t
}

func dohQueryCtx(ctx context.Context, endpoint string, dnsPacket []byte, transport *http.Transport) ([]byte, error) {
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

func udpDNSQueryCtx(ctx context.Context, server string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 12 || buf[0] != query[0] || buf[1] != query[1] {
		return nil, fmt.Errorf("invalid udp dns reply")
	}
	return append([]byte(nil), buf[:n]...), nil
}

func directDNSOverUDP(query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	servers := []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"}
	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, len(servers))
	for _, srv := range servers {
		server := srv
		go func() {
			d, err := udpDNSQueryCtx(ctx, server, query)
			ch <- res{d, err}
		}()
	}
	for i := 0; i < len(servers); i++ {
		r := <-ch
		if r.err == nil && len(r.data) >= 12 {
			cancel()
			return r.data, nil
		}
	}
	return nil, fmt.Errorf("direct udp dns fallback failed")
}

// dialViaSocks5 establishes a TCP connection to targetAddr through a username/password SOCKS5 server.
func dialViaSocks5(ctx context.Context, socksAddr, targetAddr, username, password string) (net.Conn, error) {
	var d net.Dialer
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < 4*time.Second {
			d.Timeout = rem
		} else {
			d.Timeout = 4 * time.Second
		}
	} else {
		d.Timeout = 4 * time.Second
	}
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial local socks failed: %w", err)
	}
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	deadline := time.Now().Add(3 * time.Second)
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
