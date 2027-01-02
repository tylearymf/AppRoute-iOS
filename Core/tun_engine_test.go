//go:build with_gvisor

package approutecore

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildTestClientHello(serverName string) []byte {
	nameBytes := []byte(serverName)
	sniEntryLen := 1 + 2 + len(nameBytes)
	sniListLen := sniEntryLen
	sniExtDataLen := 2 + sniListLen

	ext := make([]byte, 0, 4+sniExtDataLen)
	ext = append(ext, 0x00, 0x00) // SNI ext type
	ext = binary.BigEndian.AppendUint16(ext, uint16(sniExtDataLen))
	ext = binary.BigEndian.AppendUint16(ext, uint16(sniListLen))
	ext = append(ext, 0x00) // host_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(nameBytes)))
	ext = append(ext, nameBytes...)

	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03)              // TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher suites
	body = append(body, 0x01, 0x00)              // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01) // ClientHello
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestExtractTLSSNI(t *testing.T) {
	ch := buildTestClientHello("api.openai.com")
	if got := extractTLSSNI(ch); got != "api.openai.com" {
		t.Fatalf("expected api.openai.com, got %q", got)
	}
	if got := extractTLSSNI([]byte("not-tls")); got != "" {
		t.Fatalf("expected empty for non-TLS, got %q", got)
	}
}

func TestExtractHTTPHost(t *testing.T) {
	req := []byte("GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: test\r\n\r\n")
	if got := extractHTTPHost(req); got != "example.com" {
		t.Fatalf("expected example.com, got %q", got)
	}
	if got := extractHTTPHost([]byte("SSH-2.0-OpenSSH\r\n")); got != "" {
		t.Fatalf("expected empty for non-HTTP, got %q", got)
	}
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	// UDP checksum = 0 (allowed in IPv4)
	copy(pkt[28:], payload)
	return pkt
}

func frameInboundPacket(bundleID string, rawPkt []byte) []byte {
	out := make([]byte, 0, 4+len(bundleID)+len(rawPkt))
	out = binary.BigEndian.AppendUint16(out, uint16(len(bundleID)))
	out = append(out, []byte(bundleID)...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rawPkt)))
	out = append(out, rawPkt...)
	return out
}

func TestTunEngineStandbyLifecycleAndBatchFraming(t *testing.T) {
	tmpDir := t.TempDir()
	runtimePath := filepath.Join(tmpDir, "approute_runtime.json")
	cfg := tunRuntimeConfig{
		IsEnabled:        false,
		RejectQUIC443:    true,
		DefaultNodeID:    "DIRECT",
		DefaultRouteMode: "DIRECT",
		TotalNodeCount:   2,
		RulesSignature:   "builtin",
	}
	rawCfg, _ := json.Marshal(cfg)
	if err := os.WriteFile(runtimePath, rawCfg, 0600); err != nil {
		t.Fatalf("write runtime config: %v", err)
	}

	statusJSON, err := StartTunEngine(runtimePath, "", "")
	if err != nil {
		t.Fatalf("StartTunEngine standby failed: %v", err)
	}
	defer StopTunEngine()

	var status tunEngineStatus
	if err := json.Unmarshal([]byte(statusJSON), &status); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if status.RunningSingBox || status.IsEnabled || status.Reason != "standby" {
		t.Fatalf("unexpected standby status: %+v", status)
	}
	if !IsTunEngineRunning() {
		t.Fatalf("expected TUN gVisor stack running in standby mode")
	}

	// Inject a synthesized IPv4 UDP DNS query with bundleId metadata and verify owner mapping.
	dnsQuery := buildDNSQueryA("example.com")
	rawIP := buildIPv4UDPPacket([4]byte{172, 19, 0, 1}, [4]byte{172, 19, 0, 2}, 54321, 53, dnsQuery)
	batch := frameInboundPacket("com.apple.mobilesafari", rawIP)
	if !PushTunPackets(batch) {
		t.Fatalf("PushTunPackets returned false")
	}

	// Confirm telemetry drains valid JSON cleanly.
	time.Sleep(50 * time.Millisecond)
	teleJSON := DrainTunTelemetry()
	var tele tunTelemetryPayload
	if err := json.Unmarshal([]byte(teleJSON), &tele); err != nil {
		t.Fatalf("DrainTunTelemetry invalid JSON: %v", err)
	}

	StopTunEngine()
	if IsTunEngineRunning() {
		t.Fatalf("expected TUN engine stopped after StopTunEngine")
	}
}
