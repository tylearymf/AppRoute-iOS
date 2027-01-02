package approutecore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func buildTestDNSQuery(domain string, qtype uint16) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	buf.Write(tail[:])
	return buf.Bytes()
}

func buildTestDNSAResponse(domain string, ip4 [4]byte) []byte {
	q := buildTestDNSQuery(domain, 1)
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[6] = 0x00
	resp[7] = 0x01
	// Pointer to offset 12 (0xC00C), TYPE=A (1), CLASS=IN (1), TTL=60, RDLENGTH=4
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04)
	resp = append(resp, ip4[:]...)
	return resp
}

func TestDecideRouteDomesticAndForeignCoverage(t *testing.T) {
	if err := LoadRulesFromFile(""); err != nil {
		t.Fatalf("LoadRulesFromFile default failed: %v", err)
	}

	domesticHosts := []string{
		"www.jd.com",
		"img10.360buyimg.com",
		"www.zhihu.com",
		"www.xiaohongshu.com",
		"sns-img-bd.xhscdn.com",
		"s1.hdslb.com",
		"g.alicdn.com",
		"mat1.gtimg.com",
		"www.163.com",
		"www.meituan.com",
		"www.gov.cn",
		"223.5.5.5",
		"114.114.114.114",
		"240e::1",
		"2408:8000::1",
		"2409:8000::1",
		"2400:3200::1",
		"[240e::1]:443",
		"2408:8000::1%en0",
		"127.0.0.1",
		"192.168.1.1",
		"fe80::1%en0",
	}
	for _, h := range domesticHosts {
		if got := DecideRoute(h); got != "direct" {
			t.Errorf("DecideRoute(%q) = %q, want direct", h, got)
		}
	}

	foreignHosts := []string{
		"cloudcode-pa.googleapis.com",
		"aicode.googleapis.com",
		"api.openai.com",
		"claude.ai",
		"github.com",
		"142.251.153.13",
		"74.125.247.130",
		"2001:4860:4864:4:8000::2",
		"2404:6800:4005::200e",
	}
	for _, h := range foreignHosts {
		if got := DecideRoute(h); got != "proxy" {
			t.Errorf("DecideRoute(%q) = %q, want proxy", h, got)
		}
	}
}

func TestDecideRouteCustomOverrideAndReverseDNSCache(t *testing.T) {
	t.Cleanup(func() { _ = LoadRulesFromFile("") })

	conf := `
[Rule]
DOMAIN-SUFFIX,zhihu.com,PROXY
DOMAIN-SUFFIX,ads.example.com,REJECT
DOMAIN-SUFFIX,custom-cn.example,DIRECT
GEOIP,CN,DIRECT
FINAL,PROXY
`
	compiled, err := ParseShadowrocketConf(conf, false)
	if err != nil {
		t.Fatalf("ParseShadowrocketConf failed: %v", err)
	}
	tmpPath := filepath.Join(t.TempDir(), "approute_rules.json")
	if err := os.WriteFile(tmpPath, []byte(compiled), 0600); err != nil {
		t.Fatalf("write temp rules failed: %v", err)
	}
	if err := LoadRulesFromFile(tmpPath); err != nil {
		t.Fatalf("LoadRulesFromFile failed: %v", err)
	}

	if got := DecideRoute("www.zhihu.com"); got != "proxy" {
		t.Fatalf("expected explicit conf PROXY rule to override builtin CN table, got %q", got)
	}
	if got := DecideRoute("track.ads.example.com"); got != "reject" {
		t.Fatalf("expected REJECT rule, got %q", got)
	}
	if got := DecideRoute("sub.custom-cn.example"); got != "direct" {
		t.Fatalf("expected DIRECT rule, got %q", got)
	}

	// Verify reverse DNS ip->domain cache lets raw-IP flows match domain rules.
	fakeResp := buildTestDNSAResponse("sub.custom-cn.example", [4]byte{1, 2, 3, 4})
	recordDNSAnswerIPs("sub.custom-cn.example", fakeResp)
	if got := DecideRoute("1.2.3.4"); got != "direct" {
		t.Fatalf("expected reverse DNS cached IP 1.2.3.4 -> direct, got %q", got)
	}
}

func TestResolveDoHSuppressesProxyAAAAAndHTTPSAndRejects(t *testing.T) {
	t.Cleanup(func() { _ = LoadRulesFromFile("") })

	for _, qtype := range []uint16{28, 65, 64} {
		q := buildTestDNSQuery("cloudcode-pa.googleapis.com", qtype)
		b64, err := ResolveDoH(base64.StdEncoding.EncodeToString(q), "global:n1", "sec", 10808)
		if err != nil {
			t.Fatalf("ResolveDoH qtype=%d failed: %v", qtype, err)
		}
		resp, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(resp) < 12 {
			t.Fatalf("bad response for qtype=%d: len=%d err=%v", qtype, len(resp), err)
		}
		if resp[0] != 0xAB || resp[1] != 0xCD {
			t.Fatalf("txid mismatch for qtype=%d: %x %x", qtype, resp[0], resp[1])
		}
		if resp[2]&0x80 == 0 {
			t.Fatalf("expected QR=1 for qtype=%d", qtype)
		}
		if resp[3]&0x0F != 0 {
			t.Fatalf("expected RCODE=0 NOERROR for qtype=%d, got %d", qtype, resp[3]&0x0F)
		}
		if anCount := binary.BigEndian.Uint16(resp[6:8]); anCount != 0 {
			t.Fatalf("expected ANCOUNT=0 for qtype=%d, got %d", qtype, anCount)
		}
	}

	conf := `
[Rule]
DOMAIN-SUFFIX,blocked-ad.test,REJECT
FINAL,PROXY
`
	compiled, err := ParseShadowrocketConf(conf, false)
	if err != nil {
		t.Fatalf("ParseShadowrocketConf failed: %v", err)
	}
	tmpPath := filepath.Join(t.TempDir(), "reject_rules.json")
	if err := os.WriteFile(tmpPath, []byte(compiled), 0600); err != nil {
		t.Fatalf("write temp rules failed: %v", err)
	}
	if err := LoadRulesFromFile(tmpPath); err != nil {
		t.Fatalf("LoadRulesFromFile failed: %v", err)
	}

	q := buildTestDNSQuery("x.blocked-ad.test", 1)
	b64, err := ResolveDoH(base64.StdEncoding.EncodeToString(q), "rule:n1", "sec", 10808)
	if err != nil {
		t.Fatalf("ResolveDoH reject query failed: %v", err)
	}
	resp, _ := base64.StdEncoding.DecodeString(b64)
	if len(resp) < 12 || resp[3]&0x0F != 3 {
		t.Fatalf("expected NXDOMAIN (RCODE=3) for rejected domain, got %x", resp)
	}
}

func TestParserClashUDPFlagAndALPN(t *testing.T) {
	yamlSub := `
proxies:
  - name: US-NoUDP
    type: trojan
    server: us.example.com
    port: 443
    password: secret
    udp: false
    sni: us.example.com
    alpn:
      - h2
      - http/1.1
  - name: US-DefaultUDP
    type: vless
    server: us2.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: us2.example.com
`
	out, err := ParseSubscription(yamlSub)
	if err != nil {
		t.Fatalf("ParseSubscription YAML failed: %v", err)
	}
	var nodes []ParsedNode
	if err := json.Unmarshal([]byte(out), &nodes); err != nil || len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %s (%v)", out, err)
	}
	if !nodes[0].UDPDisabled {
		t.Fatalf("expected udp: false to set UDPDisabled=true")
	}
	if nodes[1].UDPDisabled {
		t.Fatalf("expected omitted udp to default UDPDisabled=false")
	}
	var ob map[string]any
	if err := json.Unmarshal([]byte(nodes[0].OutboundJSON), &ob); err != nil {
		t.Fatalf("unmarshal outboundJSON: %v", err)
	}
	tlsMap, _ := ob["tls"].(map[string]any)
	alpn, _ := tlsMap["alpn"].([]any)
	if len(alpn) != 2 || alpn[0] != "h2" || alpn[1] != "http/1.1" {
		t.Fatalf("expected alpn [h2 http/1.1], got %#v", tlsMap["alpn"])
	}
}

func TestMinimalRuntimeSingBoxTemplateUnmarshalsCleanly(t *testing.T) {
	template := `{
		"log": {"disabled": true, "level": "error"},
		"dns": {
			"servers": [
				{"tag": "dns-cn", "address": "223.5.5.5", "detour": "direct"},
				{"tag": "dns-cn-backup", "address": "119.29.29.29", "detour": "direct"}
			],
			"final": "dns-cn",
			"strategy": "ipv4_only"
		},
		"inbounds": [{
			"type": "socks",
			"tag": "socks-in",
			"listen": "127.0.0.1",
			"listen_port": 10808,
			"users": [
				{"username": "global:node1", "password": "__APPROUTE_SESSION_SECRET__"},
				{"username": "rule:node1", "password": "__APPROUTE_SESSION_SECRET__"}
			]
		}],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
			{"type": "socks", "tag": "node1", "version": "5", "server": "127.0.0.1", "server_port": 7890}
		],
		"route": {
			"rules": [
				{"auth_user": ["global:node1", "rule:node1"], "outbound": "node1"}
			],
			"final": "direct"
		}
	}`
	replaced := bytes.ReplaceAll([]byte(template), []byte("__APPROUTE_SESSION_SECRET__"), []byte("live-secret"))
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry())
	if _, err := singjson.UnmarshalExtendedContext[option.Options](ctx, replaced); err != nil {
		t.Fatalf("sing-box rejected minimal runtime template: %v", err)
	}
}
