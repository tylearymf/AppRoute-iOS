package approutecore

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SubscriptionAnalysis summarizes cleanup performed during subscription import.
type SubscriptionAnalysis struct {
	Nodes             []ParsedNode `json:"nodes"`
	RawCount          int          `json:"rawCount"`
	KeptCount         int          `json:"keptCount"`
	FilteredInfoCount int          `json:"filteredInfoCount"`
	DuplicateCount    int          `json:"duplicateCount"`
	FilteredNames     []string     `json:"filteredNames,omitempty"`
}

// AnalyzeSubscription parses a subscription, removes common traffic/expiry notice
// pseudo-nodes, and deduplicates identical protocol/host/port endpoints.
func AnalyzeSubscription(raw string) (string, error) {
	encoded, err := ParseSubscription(raw)
	if err != nil {
		return "", err
	}
	var parsed []ParsedNode
	if err := json.Unmarshal([]byte(encoded), &parsed); err != nil {
		return "", err
	}
	rawCount := len(parsed)
	kept := make([]ParsedNode, 0, len(parsed))
	seenEndpoints := make(map[string]struct{}, len(parsed))
	filteredNames := make([]string, 0, 5)
	filteredCount := 0
	duplicateCount := 0

	for _, node := range parsed {
		if isSubscriptionInfoNode(node) {
			filteredCount++
			if len(filteredNames) < 5 {
				filteredNames = append(filteredNames, node.Name)
			}
			continue
		}
		key := strings.ToUpper(node.ProtocolType) + "|" + strings.ToLower(strings.TrimSpace(node.Host)) + "|" + strconv.Itoa(node.Port)
		if _, exists := seenEndpoints[key]; exists {
			duplicateCount++
			continue
		}
		seenEndpoints[key] = struct{}{}
		kept = append(kept, node)
	}

	if len(kept) == 0 {
		return "", fmt.Errorf("订阅仅包含提示类信息，未找到可用代理节点；为避免清空现有配置已停止导入")
	}

	out, err := json.Marshal(SubscriptionAnalysis{
		Nodes:             kept,
		RawCount:          rawCount,
		KeptCount:         len(kept),
		FilteredInfoCount: filteredCount,
		DuplicateCount:    duplicateCount,
		FilteredNames:     filteredNames,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func isSubscriptionInfoNode(node ParsedNode) bool {
	name := strings.ToLower(strings.TrimSpace(node.Name))
	if name == "" {
		return false
	}
	keywords := []string{
		"剩余流量", "流量剩余", "已用流量", "套餐到期", "到期时间", "有效期至", "距离下次重置",
		"下次重置", "流量重置", "官网", "官方网址", "订阅地址", "刷新订阅", "购买套餐", "续费",
		"条线路", "去重线路",
		"traffic", "remaining", "expire", "expiry", "subscription url", "official website",
	}
	for _, kw := range keywords {
		if strings.Contains(name, kw) {
			return true
		}
	}
	if strings.Contains(name, "过滤") &&
		(strings.Contains(name, "线路") || strings.Contains(name, "节点")) {
		return true
	}
	// Common airport remarks such as "剩余 80.5 GB" or "100 GB / 月" with no node purpose.
	if strings.Contains(name, "gb") || strings.Contains(name, "tb") {
		if strings.ContainsAny(name, "余剩量到期日") || strings.Contains(name, "left") {
			return true
		}
	}
	if node.Host == "0.0.0.0" || node.Host == "255.255.255.255" {
		if strings.Contains(name, "http") || strings.Contains(name, "官网") || strings.Contains(name, "expire") {
			return true
		}
	}
	return false
}
