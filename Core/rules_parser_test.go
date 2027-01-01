package approutecore

import (
	"context"
	"encoding/json"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func TestParseShadowrocketConfPreservesStageOrderAndValidatesCIDRs(t *testing.T) {
	conf := `
[Rule]
DOMAIN-SUFFIX,cn.bing.com,Direct
DOMAIN-SUFFIX,bing.com,Proxy
IP-CIDR,not-a-valid-cidr,Direct
IP-CIDR,192.168.1.1,Direct
IP-CIDR,10.0.0.0/8,Direct#inline
GEOIP,CN,DIRECT
FINAL,PROXY
`
	compiledJSON, err := ParseShadowrocketConf(conf, false)
	if err != nil {
		t.Fatalf("ParseShadowrocketConf failed: %v", err)
	}
	var compiled CompiledRuleSet
	if err := json.Unmarshal([]byte(compiledJSON), &compiled); err != nil {
		t.Fatalf("unmarshal compiled rules: %v", err)
	}
	if len(compiled.Stages) != 3 {
		t.Fatalf("expected 3 ordered stages (direct -> proxy -> direct), got %d: %+v", len(compiled.Stages), compiled.Stages)
	}
	if compiled.Stages[0].Policy != "direct" || len(compiled.Stages[0].Suffixes) != 1 || compiled.Stages[0].Suffixes[0] != "cn.bing.com" {
		t.Fatalf("stage 0 should be direct cn.bing.com, got %+v", compiled.Stages[0])
	}
	if compiled.Stages[1].Policy != "proxy" || len(compiled.Stages[1].Suffixes) != 1 || compiled.Stages[1].Suffixes[0] != "bing.com" {
		t.Fatalf("stage 1 should be proxy bing.com, got %+v", compiled.Stages[1])
	}
	if compiled.Stages[2].Policy != "direct" || !compiled.Stages[2].HasGeoIPCN || len(compiled.Stages[2].CIDRs) != 2 {
		t.Fatalf("stage 2 should have normalized CIDRs + GeoIPCN, got %+v", compiled.Stages[2])
	}
}

func TestParseShadowrocketConfRejectsInvalidContent(t *testing.T) {
	if _, err := ParseShadowrocketConf("<html><body>404 Not Found</body></html>", false); err == nil {
		t.Fatal("expected HTML error page to be rejected")
	}
}

func TestInjectCompiledRulesProducesValidSingBoxOptions(t *testing.T) {
	compiledJSON, err := ParseShadowrocketConf("", false)
	if err != nil {
		t.Fatalf("default conf parse failed: %v", err)
	}
	baseJSON := `{
		"log": {"disabled": true, "level": "error"},
		"inbounds": [{
			"type": "socks",
			"tag": "socks-in",
			"listen": "127.0.0.1",
			"listen_port": 10808,
			"users": [
				{"username": "global:node1", "password": "secret"},
				{"username": "rule:node1", "password": "secret"}
			]
		}],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
			{"type": "socks", "tag": "node1", "version": "5", "server": "127.0.0.1", "server_port": 7890}
		],
		"route": {"rules": [], "final": "direct"}
	}`
	injected, err := InjectCompiledRulesIntoSingBox(baseJSON, compiledJSON)
	if err != nil {
		t.Fatalf("InjectCompiledRulesIntoSingBox failed: %v", err)
	}
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry())
	if _, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(injected)); err != nil {
		t.Fatalf("sing-box rejected generated config: %v", err)
	}
}

func TestInlineRuleSetSplitsConditionTypesAsORItems(t *testing.T) {
	rs := buildInlineRuleSet("sr-test-direct", []string{"exact.example.com"}, []string{"baidu.com"}, []string{"baidu"}, []string{"183.2.0.0/16"})
	if rs == nil {
		t.Fatal("expected non-nil inline rule set")
	}
	rules, ok := rs["rules"].([]map[string]any)
	if !ok || len(rules) != 4 {
		t.Fatalf("expected 4 separate OR rule items, got %#v", rs["rules"])
	}
	for i, item := range rules {
		if len(item) != 1 {
			t.Fatalf("rule item %d must contain exactly 1 condition key (not AND-ed), got %#v", i, item)
		}
	}
}

func TestParserEdgeCases(t *testing.T) {
	// HTTPS proxy must enable TLS
	out, err := ParseSubscription("https://user:pass@proxy.example.com#HTTPS+Node")
	if err != nil {
		t.Fatalf("ParseSubscription https failed: %v", err)
	}
	var nodes []ParsedNode
	if err := json.Unmarshal([]byte(out), &nodes); err != nil || len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %s (%v)", out, err)
	}
	var ob map[string]any
	if err := json.Unmarshal([]byte(nodes[0].OutboundJSON), &ob); err != nil {
		t.Fatalf("invalid outboundJSON: %v", err)
	}
	tlsMap, ok := ob["tls"].(map[string]any)
	if !ok || tlsMap["enabled"] != true {
		t.Fatalf("expected https proxy to enable tls, got %v", ob)
	}

	// Uppercase SS:// and '+' preserved in fragment
	ssOut, err := ParseSubscription("SS://YWVzLTI1Ni1nY206cGFzcw==@ss.example.com:8388#HK+01")
	if err != nil {
		t.Fatalf("ParseSubscription uppercase SS failed: %v", err)
	}
	var ssNodes []ParsedNode
	if err := json.Unmarshal([]byte(ssOut), &ssNodes); err != nil || len(ssNodes) != 1 || ssNodes[0].Name != "HK+01" {
		t.Fatalf("unexpected SS result: %s (%v)", ssOut, err)
	}

	// Hysteria2 with obfs=none must omit obfs field
	hyOut, err := ParseSubscription("hy2://secret@hy.example.com:443?obfs=none&sni=hy.example.com#HY2")
	if err != nil {
		t.Fatalf("ParseSubscription hy2 failed: %v", err)
	}
	var hyNodes []ParsedNode
	if err := json.Unmarshal([]byte(hyOut), &hyNodes); err != nil || len(hyNodes) != 1 {
		t.Fatalf("unexpected hy2 result: %s (%v)", hyOut, err)
	}
	var hyOb map[string]any
	_ = json.Unmarshal([]byte(hyNodes[0].OutboundJSON), &hyOb)
	if _, hasObfs := hyOb["obfs"]; hasObfs {
		t.Fatalf("expected obfs=none to be omitted, got %v", hyOb)
	}

	// Missing UUID in VLESS must be rejected
	if _, err := ParseSubscription("vless://example.com:443?security=tls#Broken"); err == nil {
		t.Fatal("expected vless URI without UUID to be rejected")
	}
}
