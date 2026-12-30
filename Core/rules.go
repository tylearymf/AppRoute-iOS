package approutecore

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed assets/default_shadowrocket.conf
var embeddedDefaultConf string

//go:embed assets/cn_ipv4.txt
var embeddedCNIPv4 string

const (
	maxRuleSetFetchBytes = 2 * 1024 * 1024 // 2 MB per remote RULE-SET
	maxRulesPerBucket    = 60000           // Safety cap for iOS 50MB NetworkExtension memory limit
)

// RuleStats summarizes parsed rule counts for UI display.
type RuleStats struct {
	DirectCount  int  `json:"directCount"`
	ProxyCount   int  `json:"proxyCount"`
	RejectCount  int  `json:"rejectCount"`
	RuleSetCount int  `json:"ruleSetCount"`
	HasGeoIPCN   bool `json:"hasGeoIPCN"`
}

// CompiledRuleSet is the compact normalized representation cached in App Group.
type CompiledRuleSet struct {
	DirectDomains  []string  `json:"directDomains,omitempty"`
	DirectSuffixes []string  `json:"directSuffixes,omitempty"`
	DirectKeywords []string  `json:"directKeywords,omitempty"`
	DirectCIDRs    []string  `json:"directCIDRs,omitempty"`
	ProxyDomains   []string  `json:"proxyDomains,omitempty"`
	ProxySuffixes  []string  `json:"proxySuffixes,omitempty"`
	ProxyKeywords  []string  `json:"proxyKeywords,omitempty"`
	ProxyCIDRs     []string  `json:"proxyCIDRs,omitempty"`
	RejectDomains  []string  `json:"rejectDomains,omitempty"`
	RejectSuffixes []string  `json:"rejectSuffixes,omitempty"`
	RejectKeywords []string  `json:"rejectKeywords,omitempty"`
	RejectCIDRs    []string  `json:"rejectCIDRs,omitempty"`
	GeoIPCNPolicy  string    `json:"geoipCNPolicy"` // "direct", "proxy", "reject", ""
	FinalPolicy    string    `json:"finalPolicy"`   // "proxy", "direct", "reject"
	Stats          RuleStats `json:"stats"`
}

// DefaultShadowrocketConf returns the embedded default Shadowrocket .conf content.
func DefaultShadowrocketConf() string {
	return embeddedDefaultConf
}

// ParseShadowrocketConf parses a Shadowrocket/Surge .conf string into a compact CompiledRuleSet JSON.
// When raw is empty, the embedded default Shadowrocket .conf is parsed.
// When fetchRuleSets is true, remote RULE-SET URLs are fetched and expanded concurrently.
func ParseShadowrocketConf(raw string, fetchRuleSets bool) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		text = embeddedDefaultConf
	}

	b := newRuleBuilder()
	var remoteSets []remoteRuleSetTask

	inRuleSection := !strings.Contains(text, "[Rule]")
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inRuleSection = strings.EqualFold(line, "[Rule]")
			continue
		}
		if !inRuleSection {
			continue
		}
		if task, ok := b.addConfRuleLine(line); ok {
			remoteSets = append(remoteSets, task)
		}
	}

	if fetchRuleSets && len(remoteSets) > 0 {
		expandRemoteRuleSets(remoteSets, b)
	}

	compiled := b.build(len(remoteSets))
	out, err := json.Marshal(compiled)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// InjectCompiledRulesIntoSingBox injects compiled Shadowrocket rules (including embedded CN IPv4 CIDRs
// when GEOIP,CN is present) into a base sing-box JSON config using inline rule_sets so rules are stored
// once in memory regardless of how many proxy nodes are configured.
func InjectCompiledRulesIntoSingBox(baseConfigJSON string, compiledRuleJSON string) (string, error) {
	var root map[string]any
	if err := json.Unmarshal([]byte(baseConfigJSON), &root); err != nil {
		return "", fmt.Errorf("invalid base sing-box JSON: %w", err)
	}

	var rules CompiledRuleSet
	if strings.TrimSpace(compiledRuleJSON) == "" {
		defJSON, err := ParseShadowrocketConf("", false)
		if err != nil {
			return baseConfigJSON, nil
		}
		_ = json.Unmarshal([]byte(defJSON), &rules)
	} else {
		if err := json.Unmarshal([]byte(compiledRuleJSON), &rules); err != nil {
			return "", fmt.Errorf("invalid compiled rule JSON: %w", err)
		}
	}

	// Extract configured node IDs from outbounds (excluding "direct" and "block")
	var nodeIDs []string
	if obs, ok := root["outbounds"].([]any); ok {
		for _, item := range obs {
			if m, ok := item.(map[string]any); ok {
				tag, _ := m["tag"].(string)
				if tag != "" && tag != "direct" && tag != "block" {
					nodeIDs = append(nodeIDs, tag)
				}
			}
		}
	}

	// Build inline rule_sets (stored once in sing-box memory)
	var ruleSets []map[string]any
	hasReject := false
	hasProxy := false
	hasDirect := false

	cnCIDRs := loadEmbeddedCNIPv4()

	rejectCIDRs := append([]string(nil), rules.RejectCIDRs...)
	if rules.GeoIPCNPolicy == "reject" {
		rejectCIDRs = append(rejectCIDRs, cnCIDRs...)
	}
	if rs := buildInlineRuleSet("sr-reject", rules.RejectDomains, rules.RejectSuffixes, rules.RejectKeywords, rejectCIDRs); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasReject = true
	}

	proxyCIDRs := append([]string(nil), rules.ProxyCIDRs...)
	if rules.GeoIPCNPolicy == "proxy" {
		proxyCIDRs = append(proxyCIDRs, cnCIDRs...)
	}
	if rs := buildInlineRuleSet("sr-proxy", rules.ProxyDomains, rules.ProxySuffixes, rules.ProxyKeywords, proxyCIDRs); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasProxy = true
	}

	directCIDRs := append([]string(nil), rules.DirectCIDRs...)
	if rules.GeoIPCNPolicy == "direct" {
		directCIDRs = append(directCIDRs, cnCIDRs...)
	}
	if rs := buildInlineRuleSet("sr-direct", rules.DirectDomains, rules.DirectSuffixes, rules.DirectKeywords, directCIDRs); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasDirect = true
	}

	// Build route.rules in strict priority order:
	// 1. global:<nodeId> -> always proxy via <nodeId>
	// 2. rule:* matching sr-reject -> block
	// 3. rule:<nodeId> matching sr-proxy -> <nodeId>
	// 4. rule:* matching sr-direct (incl. LAN + GEOIP,CN) -> direct
	// 5. FINAL policy for remaining rule:<nodeId> traffic
	routeRules := make([]map[string]any, 0, len(nodeIDs)*3+4)

	for _, id := range nodeIDs {
		routeRules = append(routeRules, map[string]any{
			"auth_user": []string{"global:" + id},
			"outbound":  id,
		})
	}

	if hasReject {
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"sr-reject"},
			"outbound": "block",
		})
	}

	if hasProxy {
		for _, id := range nodeIDs {
			routeRules = append(routeRules, map[string]any{
				"auth_user": []string{"rule:" + id},
				"rule_set":  []string{"sr-proxy"},
				"outbound":  id,
			})
		}
	}

	if hasDirect {
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"sr-direct"},
			"outbound": "direct",
		})
	}

	finalOutbound := "direct"
	switch rules.FinalPolicy {
	case "reject":
		finalOutbound = "block"
	case "direct":
		finalOutbound = "direct"
	default: // "proxy"
		for _, id := range nodeIDs {
			routeRules = append(routeRules, map[string]any{
				"auth_user": []string{"rule:" + id},
				"outbound":  id,
			})
		}
		finalOutbound = "direct"
	}

	routeObj := map[string]any{
		"rules": routeRules,
		"final": finalOutbound,
	}
	if len(ruleSets) > 0 {
		routeObj["rule_set"] = ruleSets
	}
	root["route"] = routeObj

	out, err := json.Marshal(root)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func buildInlineRuleSet(tag string, domains, suffixes, keywords, cidrs []string) map[string]any {
	rule := map[string]any{}
	if len(domains) > 0 {
		rule["domain"] = domains
	}
	if len(suffixes) > 0 {
		rule["domain_suffix"] = suffixes
	}
	if len(keywords) > 0 {
		rule["domain_keyword"] = keywords
	}
	if len(cidrs) > 0 {
		rule["ip_cidr"] = cidrs
	}
	if len(rule) == 0 {
		return nil
	}
	return map[string]any{
		"type":  "inline",
		"tag":   tag,
		"rules": []map[string]any{rule},
	}
}

func loadEmbeddedCNIPv4() []string {
	lines := strings.Split(embeddedCNIPv4, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// MARK: - Rule Parsing Helpers

type remoteRuleSetTask struct {
	url    string
	policy string
}

type policyBucket struct {
	domains   []string
	suffixes  []string
	keywords  []string
	cidrs     []string
	seenDom   map[string]struct{}
	seenSuf   map[string]struct{}
	seenKw    map[string]struct{}
	seenCIDR  map[string]struct{}
	totalSize int
}

func newPolicyBucket() *policyBucket {
	return &policyBucket{
		seenDom:  make(map[string]struct{}),
		seenSuf:  make(map[string]struct{}),
		seenKw:   make(map[string]struct{}),
		seenCIDR: make(map[string]struct{}),
	}
}

func (b *policyBucket) add(kind, value string) {
	if b.totalSize >= maxRulesPerBucket {
		return
	}
	v := strings.TrimSpace(value)
	if v == "" {
		return
	}
	switch kind {
	case "DOMAIN":
		v = strings.ToLower(v)
		if _, ok := b.seenDom[v]; !ok {
			b.seenDom[v] = struct{}{}
			b.domains = append(b.domains, v)
			b.totalSize++
		}
	case "DOMAIN-SUFFIX":
		v = strings.ToLower(strings.TrimPrefix(v, "."))
		if v == "" {
			return
		}
		if _, ok := b.seenSuf[v]; !ok {
			b.seenSuf[v] = struct{}{}
			b.suffixes = append(b.suffixes, v)
			b.totalSize++
		}
	case "DOMAIN-KEYWORD":
		v = strings.ToLower(v)
		if _, ok := b.seenKw[v]; !ok {
			b.seenKw[v] = struct{}{}
			b.keywords = append(b.keywords, v)
			b.totalSize++
		}
	case "IP-CIDR", "IP-CIDR6":
		if _, ok := b.seenCIDR[v]; !ok {
			b.seenCIDR[v] = struct{}{}
			b.cidrs = append(b.cidrs, v)
			b.totalSize++
		}
	}
}

type ruleBuilder struct {
	mu            sync.Mutex
	direct        *policyBucket
	proxy         *policyBucket
	reject        *policyBucket
	geoipCNPolicy string
	finalPolicy   string
}

func newRuleBuilder() *ruleBuilder {
	return &ruleBuilder{
		direct:      newPolicyBucket(),
		proxy:       newPolicyBucket(),
		reject:      newPolicyBucket(),
		finalPolicy: "proxy",
	}
}

func normalizePolicy(raw string) string {
	p := strings.ToUpper(strings.TrimSpace(raw))
	switch {
	case p == "DIRECT":
		return "direct"
	case strings.HasPrefix(p, "REJECT"):
		return "reject"
	default:
		return "proxy"
	}
}

func (rb *ruleBuilder) bucketFor(policy string) *policyBucket {
	switch policy {
	case "direct":
		return rb.direct
	case "reject":
		return rb.reject
	default:
		return rb.proxy
	}
}

func (rb *ruleBuilder) addConfRuleLine(line string) (remoteRuleSetTask, bool) {
	// Strip inline comment after '#'
	if idx := strings.Index(line, " #"); idx != -1 {
		line = strings.TrimSpace(line[:idx])
	}
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return remoteRuleSetTask{}, false
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))

	switch ruleType {
	case "FINAL", "MATCH":
		rb.finalPolicy = normalizePolicy(parts[1])
		return remoteRuleSetTask{}, false

	case "RULE-SET":
		if len(parts) >= 3 {
			u := strings.TrimSpace(parts[1])
			pol := normalizePolicy(parts[2])
			if strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://") {
				return remoteRuleSetTask{url: u, policy: pol}, true
			}
		}
		return remoteRuleSetTask{}, false

	case "GEOIP":
		if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[1]), "CN") {
			rb.geoipCNPolicy = normalizePolicy(parts[2])
		}
		return remoteRuleSetTask{}, false

	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6":
		if len(parts) >= 3 {
			val := strings.TrimSpace(parts[1])
			pol := normalizePolicy(parts[2])
			rb.mu.Lock()
			rb.bucketFor(pol).add(ruleType, val)
			rb.mu.Unlock()
		}
		return remoteRuleSetTask{}, false
	}

	return remoteRuleSetTask{}, false
}

func (rb *ruleBuilder) addListRuleLine(line string, policy string) {
	if idx := strings.Index(line, " #"); idx != -1 {
		line = strings.TrimSpace(line[:idx])
	}
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
	val := strings.TrimSpace(parts[1])
	switch ruleType {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6":
		rb.mu.Lock()
		rb.bucketFor(policy).add(ruleType, val)
		rb.mu.Unlock()
	case "GEOIP":
		if strings.EqualFold(val, "CN") {
			rb.mu.Lock()
			if rb.geoipCNPolicy == "" {
				rb.geoipCNPolicy = policy
			}
			rb.mu.Unlock()
		}
	}
}

func (rb *ruleBuilder) build(ruleSetCount int) CompiledRuleSet {
	return CompiledRuleSet{
		DirectDomains:  rb.direct.domains,
		DirectSuffixes: rb.direct.suffixes,
		DirectKeywords: rb.direct.keywords,
		DirectCIDRs:    rb.direct.cidrs,
		ProxyDomains:   rb.proxy.domains,
		ProxySuffixes:  rb.proxy.suffixes,
		ProxyKeywords:  rb.proxy.keywords,
		ProxyCIDRs:     rb.proxy.cidrs,
		RejectDomains:  rb.reject.domains,
		RejectSuffixes: rb.reject.suffixes,
		RejectKeywords: rb.reject.keywords,
		RejectCIDRs:    rb.reject.cidrs,
		GeoIPCNPolicy:  rb.geoipCNPolicy,
		FinalPolicy:    rb.finalPolicy,
		Stats: RuleStats{
			DirectCount:  rb.direct.totalSize,
			ProxyCount:   rb.proxy.totalSize,
			RejectCount:  rb.reject.totalSize,
			RuleSetCount: ruleSetCount,
			HasGeoIPCN:   rb.geoipCNPolicy != "",
		},
	}
}

func expandRemoteRuleSets(tasks []remoteRuleSetTask, rb *ruleBuilder) {
	client := &http.Client{Timeout: 10 * time.Second}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup

	for _, t := range tasks {
		wg.Add(1)
		go func(task remoteRuleSetTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequest("GET", task.url, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Shadowrocket/2000")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetFetchBytes))
			if err != nil {
				return
			}
			for _, rawLine := range strings.Split(string(body), "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
					continue
				}
				rb.addListRuleLine(line, task.policy)
			}
		}(t)
	}
	wg.Wait()
}
