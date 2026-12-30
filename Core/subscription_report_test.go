package approutecore

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestAnalyzeSubscriptionFiltersAndDeduplicates(t *testing.T) {
	encodeRemark := func(s string) string { return url.PathEscape(s) }
	lines := []string{
		"vless://11111111-1111-1111-1111-111111111111@hk1.example.com:443?security=tls&type=tcp#" + encodeRemark("剩余流量"),
		"vless://11111111-1111-1111-1111-111111111111@hk1.example.com:443?security=tls&type=tcp#" + encodeRemark("香港 01"),
		"vless://11111111-1111-1111-1111-111111111111@hk1.example.com:443?security=tls&type=tcp#" + encodeRemark("香港 01 别名"),
		"vless://11111111-1111-1111-1111-111111111111@jp1.example.com:443?security=tls&type=tcp#" + encodeRemark("Expire Date"),
	}
	out, err := AnalyzeSubscription(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatalf("AnalyzeSubscription failed: %v", err)
	}
	var result SubscriptionAnalysis
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.RawCount != 4 || result.KeptCount != 1 || result.FilteredInfoCount != 2 || result.DuplicateCount != 1 {
		t.Fatalf("unexpected summary: %+v", result)
	}
	if len(result.Nodes) != 1 || result.Nodes[0].Name != "香港 01" {
		t.Fatalf("unexpected nodes: %+v", result.Nodes)
	}
}

func TestAnalyzeSubscriptionRefusesAllInfoOnlyPayload(t *testing.T) {
	raw := "vless://11111111-1111-1111-1111-111111111111@example.com:443#" + url.PathEscape("套餐到期时间")
	if _, err := AnalyzeSubscription(raw); err == nil {
		t.Fatal("expected all-info subscription to be rejected")
	}
}

func TestAnalyzeSubscriptionFiltersLineFilterNoticeNode(t *testing.T) {
	lines := []string{
		"vless://11111111-1111-1111-1111-111111111111@notice.example.com:443#" + url.PathEscape("过滤掉 10 条线路"),
		"vless://11111111-1111-1111-1111-111111111111@us1.example.com:443#" + url.PathEscape("美国 LA-优化 2-GPT"),
	}
	out, err := AnalyzeSubscription(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatalf("AnalyzeSubscription failed: %v", err)
	}
	var result SubscriptionAnalysis
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.KeptCount != 1 || result.FilteredInfoCount != 1 {
		t.Fatalf("unexpected summary: %+v", result)
	}
	if len(result.Nodes) != 1 || result.Nodes[0].Name != "美国 LA-优化 2-GPT" {
		t.Fatalf("notice node was not filtered first: %+v", result.Nodes)
	}
}

func TestAnalyzeSubscriptionKeepsNormalGBNamedNode(t *testing.T) {
	raw := "vless://11111111-1111-1111-1111-111111111111@example.com:443#" + url.PathEscape("香港 GB 专线")
	out, err := AnalyzeSubscription(raw)
	if err != nil {
		t.Fatalf("normal node rejected: %v", err)
	}
	var result SubscriptionAnalysis
	if err := json.Unmarshal([]byte(out), &result); err != nil || result.KeptCount != 1 {
		t.Fatalf("expected 1 node, got %s (%v)", out, err)
	}
}
