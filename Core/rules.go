package approutecore

import (
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed assets/default_shadowrocket.conf
var embeddedDefaultConf string

//go:embed assets/cn_ipv4.txt
var embeddedCNIPv4 string

const (
	maxRuleSetFetchBytes = 2 * 1024 * 1024 // 2 MB per remote RULE-SET
	maxRulesPerBucket    = 15000           // Safety cap for iOS 15MB NEAppProxyProvider Jetsam limit
	maxOrderedStages     = 32              // Safety cap on inline rule_set stages
)

// RuleStats summarizes parsed rule counts for UI display.
type RuleStats struct {
	DirectCount         int  `json:"directCount"`
	ProxyCount          int  `json:"proxyCount"`
	RejectCount         int  `json:"rejectCount"`
	RuleSetCount        int  `json:"ruleSetCount"`
	RuleSetSuccessCount int  `json:"ruleSetSuccessCount,omitempty"`
	RuleSetFailedCount  int  `json:"ruleSetFailedCount,omitempty"`
	HasGeoIPCN          bool `json:"hasGeoIPCN"`
}

// RuleStage represents a contiguous ordered block of rules sharing the same policy,
// preserving Shadowrocket/Surge top-to-bottom first-match precedence.
type RuleStage struct {
	Policy     string   `json:"policy"` // "direct", "proxy", "reject"
	Domains    []string `json:"domains,omitempty"`
	Suffixes   []string `json:"suffixes,omitempty"`
	Keywords   []string `json:"keywords,omitempty"`
	CIDRs      []string `json:"cidrs,omitempty"`
	HasGeoIPCN bool     `json:"hasGeoIPCN,omitempty"`
}

// CompiledRuleSet is the compact normalized representation cached in App Group.
type CompiledRuleSet struct {
	Stages []RuleStage `json:"stages,omitempty"`

	// Legacy flat fields retained for backward compatibility with older cached JSON files.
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

	if b.matchedDirectives == 0 {
		return "", fmt.Errorf("未在配置中识别到任何有效分流规则（请检查链接或文件内容是否为有效的 .conf 规则）")
	}

	successCount := 0
	failedCount := 0
	if fetchRuleSets && len(remoteSets) > 0 {
		successCount, failedCount = expandRemoteRuleSets(remoteSets, b)
	}

	compiled := b.build(len(remoteSets), successCount, failedCount)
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

	// Build route.rules in strict priority order:
	// 1. global:<nodeId> -> always proxy via <nodeId>
	// 2. Ordered Shadowrocket rule stages (exact top-to-bottom precedence;
	//    no unconditional SOCKS5 sniff, which would stall 300ms waiting for pre-0x00 payload)
	// 3. FINAL policy for remaining rule:<nodeId> traffic
	routeRules := make([]map[string]any, 0, len(nodeIDs)*4+16)

	for _, id := range nodeIDs {
		routeRules = append(routeRules, map[string]any{
			"auth_user": []string{"global:" + id},
			"outbound":  id,
		})
	}

	var ruleSets []map[string]any
	cnCIDRs := loadEmbeddedCNIPv4()

	if len(rules.Stages) > 0 {
		for idx, st := range rules.Stages {
			cidrs := filterValidCIDRs(st.CIDRs)
			if st.HasGeoIPCN {
				cidrs = append(cidrs, cnCIDRs...)
			}
			tag := fmt.Sprintf("sr-%d-%s", idx, st.Policy)
			rs := buildInlineRuleSet(tag, st.Domains, st.Suffixes, st.Keywords, cidrs)
			if rs == nil {
				continue
			}
			ruleSets = append(ruleSets, rs)
			switch st.Policy {
			case "reject":
				routeRules = append(routeRules, map[string]any{
					"rule_set": []string{tag},
					"outbound": "block",
				})
			case "direct":
				routeRules = append(routeRules, map[string]any{
					"rule_set": []string{tag},
					"outbound": "direct",
				})
			default: // "proxy"
				for _, id := range nodeIDs {
					routeRules = append(routeRules, map[string]any{
						"auth_user": []string{"rule:" + id},
						"rule_set":  []string{tag},
						"outbound":  id,
					})
				}
			}
		}
	} else {
		// Backward-compatible path for older cached CompiledRuleSet JSON without stages
		rejectCIDRs := filterValidCIDRs(rules.RejectCIDRs)
		if rules.GeoIPCNPolicy == "reject" {
			rejectCIDRs = append(rejectCIDRs, cnCIDRs...)
		}
		if rs := buildInlineRuleSet("sr-reject", rules.RejectDomains, rules.RejectSuffixes, rules.RejectKeywords, rejectCIDRs); rs != nil {
			ruleSets = append(ruleSets, rs)
			routeRules = append(routeRules, map[string]any{
				"rule_set": []string{"sr-reject"},
				"outbound": "block",
			})
		}

		proxyCIDRs := filterValidCIDRs(rules.ProxyCIDRs)
		if rules.GeoIPCNPolicy == "proxy" {
			proxyCIDRs = append(proxyCIDRs, cnCIDRs...)
		}
		if rs := buildInlineRuleSet("sr-proxy", rules.ProxyDomains, rules.ProxySuffixes, rules.ProxyKeywords, proxyCIDRs); rs != nil {
			ruleSets = append(ruleSets, rs)
			for _, id := range nodeIDs {
				routeRules = append(routeRules, map[string]any{
					"auth_user": []string{"rule:" + id},
					"rule_set":  []string{"sr-proxy"},
					"outbound":  id,
				})
			}
		}

		directCIDRs := filterValidCIDRs(rules.DirectCIDRs)
		if rules.GeoIPCNPolicy == "direct" {
			directCIDRs = append(directCIDRs, cnCIDRs...)
		}
		if rs := buildInlineRuleSet("sr-direct", rules.DirectDomains, rules.DirectSuffixes, rules.DirectKeywords, directCIDRs); rs != nil {
			ruleSets = append(ruleSets, rs)
			routeRules = append(routeRules, map[string]any{
				"rule_set": []string{"sr-direct"},
				"outbound": "direct",
			})
		}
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

// buildInlineRuleSet emits SEPARATE rule items for domain, domain_suffix, domain_keyword and ip_cidr.
// In sing-box, multiple keys inside ONE rule object are AND-ed together, whereas items in a rule_set's
// "rules" array are OR-ed. Keeping each condition type in its own item restores Shadowrocket OR semantics
// (and lets domain rules match without forcing DNS resolution just to evaluate ip_cidr).
func buildInlineRuleSet(tag string, domains, suffixes, keywords, cidrs []string) map[string]any {
	items := make([]map[string]any, 0, 4)
	if len(domains) > 0 {
		items = append(items, map[string]any{"domain": domains})
	}
	if len(suffixes) > 0 {
		items = append(items, map[string]any{"domain_suffix": suffixes})
	}
	if len(keywords) > 0 {
		items = append(items, map[string]any{"domain_keyword": keywords})
	}
	if len(cidrs) > 0 {
		items = append(items, map[string]any{"ip_cidr": cidrs})
	}
	if len(items) == 0 {
		return nil
	}
	return map[string]any{
		"type":  "inline",
		"tag":   tag,
		"rules": items,
	}
}

func loadEmbeddedCNIPv4() []string {
	lines := strings.Split(embeddedCNIPv4, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			if norm, ok := normalizeCIDR(l); ok {
				out = append(out, norm)
			}
		}
	}
	return out
}

func normalizeCIDR(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", false
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked().String(), true
	}
	if addr, err := netip.ParseAddr(v); err == nil {
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		return netip.PrefixFrom(addr, bits).String(), true
	}
	return "", false
}

func filterValidCIDRs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if norm, ok := normalizeCIDR(raw); ok {
			out = append(out, norm)
		}
	}
	return out
}

// MARK: - Rule Parsing Helpers

type remoteRuleSetTask struct {
	url    string
	policy string
	stage  *stageBuilder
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

func (b *policyBucket) add(kind, value string, globalLimit *int) bool {
	if b.totalSize >= maxRulesPerBucket || (globalLimit != nil && *globalLimit >= maxRulesPerBucket) {
		return false
	}
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	switch kind {
	case "DOMAIN":
		v = strings.ToLower(v)
		if strings.ContainsAny(v, " \t\r\n") {
			return false
		}
		if _, ok := b.seenDom[v]; !ok {
			b.seenDom[v] = struct{}{}
			b.domains = append(b.domains, v)
			b.totalSize++
			if globalLimit != nil {
				*globalLimit++
			}
			return true
		}
	case "DOMAIN-SUFFIX":
		v = strings.ToLower(strings.TrimPrefix(v, "."))
		if v == "" || strings.ContainsAny(v, " \t\r\n") {
			return false
		}
		if _, ok := b.seenSuf[v]; !ok {
			b.seenSuf[v] = struct{}{}
			b.suffixes = append(b.suffixes, v)
			b.totalSize++
			if globalLimit != nil {
				*globalLimit++
			}
			return true
		}
	case "DOMAIN-KEYWORD":
		v = strings.ToLower(v)
		if strings.ContainsAny(v, " \t\r\n") {
			return false
		}
		if _, ok := b.seenKw[v]; !ok {
			b.seenKw[v] = struct{}{}
			b.keywords = append(b.keywords, v)
			b.totalSize++
			if globalLimit != nil {
				*globalLimit++
			}
			return true
		}
	case "IP-CIDR", "IP-CIDR6":
		norm, ok := normalizeCIDR(v)
		if !ok {
			return false
		}
		if _, exists := b.seenCIDR[norm]; !exists {
			b.seenCIDR[norm] = struct{}{}
			b.cidrs = append(b.cidrs, norm)
			b.totalSize++
			if globalLimit != nil {
				*globalLimit++
			}
			return true
		}
	}
	return false
}

type stageBuilder struct {
	mu         sync.Mutex
	policy     string
	bucket     *policyBucket
	hasGeoIPCN bool
}

func newStageBuilder(policy string) *stageBuilder {
	return &stageBuilder{
		policy: policy,
		bucket: newPolicyBucket(),
	}
}

type ruleBuilder struct {
	mu                sync.Mutex
	stages            []*stageBuilder
	policyCounts      map[string]int
	geoipCNPolicy     string
	finalPolicy       string
	matchedDirectives int
}

func newRuleBuilder() *ruleBuilder {
	return &ruleBuilder{
		policyCounts: map[string]int{},
		finalPolicy:  "proxy",
	}
}

func normalizePolicy(raw string) string {
	p := strings.ToUpper(strings.TrimSpace(stripTokenComment(raw)))
	switch {
	case p == "DIRECT":
		return "direct"
	case strings.HasPrefix(p, "REJECT"):
		return "reject"
	default:
		return "proxy"
	}
}

func stripInlineComment(line string) string {
	for _, sep := range []string{" #", "\t#", " //", "\t//", " ;", "\t;"} {
		if idx := strings.Index(line, sep); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
	}
	return line
}

func stripTokenComment(token string) string {
	for _, sep := range []string{"#", "//", ";"} {
		if idx := strings.Index(token, sep); idx != -1 {
			token = token[:idx]
		}
	}
	return strings.TrimSpace(token)
}

func (rb *ruleBuilder) stageFor(policy string) *stageBuilder {
	if n := len(rb.stages); n > 0 && rb.stages[n-1].policy == policy {
		return rb.stages[n-1]
	}
	if len(rb.stages) >= maxOrderedStages {
		for i := len(rb.stages) - 1; i >= 0; i-- {
			if rb.stages[i].policy == policy {
				return rb.stages[i]
			}
		}
	}
	st := newStageBuilder(policy)
	rb.stages = append(rb.stages, st)
	return st
}

func (rb *ruleBuilder) allocateRemoteStage(policy string) *stageBuilder {
	if len(rb.stages) >= maxOrderedStages {
		return rb.stageFor(policy)
	}
	st := newStageBuilder(policy)
	rb.stages = append(rb.stages, st)
	return st
}

func (rb *ruleBuilder) addConfRuleLine(line string) (remoteRuleSetTask, bool) {
	line = stripInlineComment(line)
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return remoteRuleSetTask{}, false
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))

	switch ruleType {
	case "FINAL", "MATCH":
		rb.finalPolicy = normalizePolicy(parts[1])
		rb.matchedDirectives++
		return remoteRuleSetTask{}, false

	case "RULE-SET":
		if len(parts) >= 3 {
			u := strings.TrimSpace(parts[1])
			pol := normalizePolicy(parts[2])
			if strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://") {
				rb.matchedDirectives++
				st := rb.allocateRemoteStage(pol)
				return remoteRuleSetTask{url: u, policy: pol, stage: st}, true
			}
		}
		return remoteRuleSetTask{}, false

	case "GEOIP":
		if len(parts) >= 3 && strings.EqualFold(stripTokenComment(parts[1]), "CN") {
			pol := normalizePolicy(parts[2])
			rb.matchedDirectives++
			if rb.geoipCNPolicy == "" {
				rb.geoipCNPolicy = pol
			}
			st := rb.stageFor(pol)
			st.hasGeoIPCN = true
		}
		return remoteRuleSetTask{}, false

	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6":
		if len(parts) >= 3 {
			val := stripTokenComment(parts[1])
			pol := normalizePolicy(parts[2])
			st := rb.stageFor(pol)
			count := rb.policyCounts[pol]
			if st.bucket.add(ruleType, val, &count) {
				rb.policyCounts[pol] = count
				rb.matchedDirectives++
			}
		}
		return remoteRuleSetTask{}, false
	}

	return remoteRuleSetTask{}, false
}

func (rb *ruleBuilder) addListRuleLine(line string, task remoteRuleSetTask) {
	line = stripInlineComment(line)
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
	val := stripTokenComment(parts[1])
	switch ruleType {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6":
		rb.mu.Lock()
		count := rb.policyCounts[task.policy]
		rb.mu.Unlock()

		task.stage.mu.Lock()
		added := task.stage.bucket.add(ruleType, val, &count)
		task.stage.mu.Unlock()

		if added {
			rb.mu.Lock()
			rb.policyCounts[task.policy]++
			rb.mu.Unlock()
		}
	case "GEOIP":
		if strings.EqualFold(val, "CN") {
			task.stage.mu.Lock()
			task.stage.hasGeoIPCN = true
			task.stage.mu.Unlock()
			rb.mu.Lock()
			if rb.geoipCNPolicy == "" {
				rb.geoipCNPolicy = task.policy
			}
			rb.mu.Unlock()
		}
	}
}

func (rb *ruleBuilder) build(ruleSetCount, ruleSetSuccess, ruleSetFailed int) CompiledRuleSet {
	// Compact stages: drop empty stages and merge consecutive stages of the same policy,
	// while deduplicating exact items already matched by an earlier stage.
	seenDom := make(map[string]struct{})
	seenSuf := make(map[string]struct{})
	seenKw := make(map[string]struct{})
	seenCIDR := make(map[string]struct{})
	geoIPCNPlaced := false

	var compact []*RuleStage
	directCount, proxyCount, rejectCount := 0, 0, 0

	addCount := func(policy string, delta int) {
		switch policy {
		case "direct":
			directCount += delta
		case "reject":
			rejectCount += delta
		default:
			proxyCount += delta
		}
	}

	for _, sb := range rb.stages {
		var doms, sufs, kws, cidrs []string
		for _, v := range sb.bucket.domains {
			if _, dup := seenDom[v]; !dup {
				seenDom[v] = struct{}{}
				doms = append(doms, v)
			}
		}
		for _, v := range sb.bucket.suffixes {
			if _, dup := seenSuf[v]; !dup {
				seenSuf[v] = struct{}{}
				sufs = append(sufs, v)
			}
		}
		for _, v := range sb.bucket.keywords {
			if _, dup := seenKw[v]; !dup {
				seenKw[v] = struct{}{}
				kws = append(kws, v)
			}
		}
		for _, v := range sb.bucket.cidrs {
			if _, dup := seenCIDR[v]; !dup {
				seenCIDR[v] = struct{}{}
				cidrs = append(cidrs, v)
			}
		}
		placeGeoCN := sb.hasGeoIPCN && !geoIPCNPlaced
		if placeGeoCN {
			geoIPCNPlaced = true
		}
		if len(doms) == 0 && len(sufs) == 0 && len(kws) == 0 && len(cidrs) == 0 && !placeGeoCN {
			continue
		}

		addCount(sb.policy, len(doms)+len(sufs)+len(kws)+len(cidrs))

		if n := len(compact); n > 0 && compact[n-1].Policy == sb.policy {
			prev := compact[n-1]
			prev.Domains = append(prev.Domains, doms...)
			prev.Suffixes = append(prev.Suffixes, sufs...)
			prev.Keywords = append(prev.Keywords, kws...)
			prev.CIDRs = append(prev.CIDRs, cidrs...)
			if placeGeoCN {
				prev.HasGeoIPCN = true
			}
		} else {
			compact = append(compact, &RuleStage{
				Policy:     sb.policy,
				Domains:    doms,
				Suffixes:   sufs,
				Keywords:   kws,
				CIDRs:      cidrs,
				HasGeoIPCN: placeGeoCN,
			})
		}
	}

	stages := make([]RuleStage, 0, len(compact))
	for _, st := range compact {
		stages = append(stages, *st)
	}

	return CompiledRuleSet{
		Stages:        stages,
		GeoIPCNPolicy: rb.geoipCNPolicy,
		FinalPolicy:   rb.finalPolicy,
		Stats: RuleStats{
			DirectCount:         directCount,
			ProxyCount:          proxyCount,
			RejectCount:         rejectCount,
			RuleSetCount:        ruleSetCount,
			RuleSetSuccessCount: ruleSetSuccess,
			RuleSetFailedCount:  ruleSetFailed,
			HasGeoIPCN:          rb.geoipCNPolicy != "",
		},
	}
}

func expandRemoteRuleSets(tasks []remoteRuleSetTask, rb *ruleBuilder) (int, int) {
	client := &http.Client{Timeout: 10 * time.Second}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	var successCount atomic.Int64
	var failedCount atomic.Int64

	for _, t := range tasks {
		wg.Add(1)
		go func(task remoteRuleSetTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequest("GET", task.url, nil)
			if err != nil {
				failedCount.Add(1)
				return
			}
			req.Header.Set("User-Agent", "Shadowrocket/2000")
			resp, err := client.Do(req)
			if err != nil {
				failedCount.Add(1)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				failedCount.Add(1)
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetFetchBytes))
			if err != nil {
				failedCount.Add(1)
				return
			}
			successCount.Add(1)
			for _, rawLine := range strings.Split(string(body), "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
					continue
				}
				rb.addListRuleLine(line, task)
			}
		}(t)
	}
	wg.Wait()
	return int(successCount.Load()), int(failedCount.Load())
}

// MARK: - Compact Runtime Pre-Routing Engine (DecideRoute / LoadRulesFromFile)

type ipv4Range struct {
	start uint32
	end   uint32
}

type compiledRuntimeStage struct {
	policy     string
	domains    map[string]struct{}
	suffixes   map[string]struct{}
	keywords   []string
	prefixes   []netip.Prefix
	hasGeoIPCN bool
}

type compiledRuleEngine struct {
	stages        []compiledRuntimeStage
	geoipCNPolicy string
	finalPolicy   string
	hasAnyIPRules bool
}

type routeCacheEntry struct {
	policy    string
	expiresAt time.Time
}

var (
	cnIPOnce      sync.Once
	cnIPv4Ranges  []ipv4Range
	cnIPv6List    []netip.Prefix

	runtimeRulesMu sync.RWMutex
	runtimeEngine  *compiledRuleEngine

	domainRouteCacheMu sync.Mutex
	domainRouteCache   = make(map[string]routeCacheEntry)
)

// Verified Mainland China APNIC/CNNIC IPv6 blocks (never include broad 2400::/12,
// which contains Google 2404:6800::/32 and Cloudflare 2400:cb00::/32).
var embeddedCNIPv6CIDRs = []string{
	"2408:8000::/20", // China Unicom
	"2409:8000::/20", // China Mobile
	"240e::/18",      // China Telecom
	"2400:3200::/32", // Alibaba Cloud / AliDNS
	"2402:4e00::/32", // Tencent Cloud / DNSPod
	"2400:da00::/32", // Baidu Cloud
	"2001:da8::/32",  // CERNET
	"2001:250::/32",  // CERNET2
}

// High-frequency foreign domains that should go straight to proxy when not overridden
// by an explicit .conf rule (avoids domestic DNS probe on known blocked services).
var builtinKnownProxySuffixes = makeSuffixMap([]string{
	"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "1e100.net",
	"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com",
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"anthropic.com", "claude.ai",
	"github.com", "githubusercontent.com", "githubassets.com", "github.io",
	"x.com", "twitter.com", "twimg.com", "t.co",
	"telegram.org", "t.me", "tdesktop.com", "telegra.ph",
	"discord.com", "discordapp.com", "discordapp.net",
	"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
	"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "messenger.com",
	"whatsapp.com", "whatsapp.net", "threads.net",
	"netflix.com", "nflxvideo.net", "nflximg.net",
	"spotify.com", "scdn.co",
	"tiktokv.com", "tiktokcdn.com",
	"wikipedia.org", "wikimedia.org",
	"huggingface.co", "docker.io", "docker.com", "npmjs.org", "pypi.org",
	"medium.com", "substack.com", "nytimes.com", "wsj.com", "bbc.com", "bbc.co.uk",
	"reuters.com", "bloomberg.com", "cloudflare-dns.com", "dns.google",
})

// High-frequency Chinese portals, apps, banks, and major domestic CDNs missing from
// sr_top500_whitelist.conf, consulted only when GEOIP,CN is active and no explicit .conf
// domain rule matched.
var builtinCNDirectSuffixes = makeSuffixMap([]string{
	"cn", "xn--fiqs8s", "xn--55qx5d", "xn--io0a7i",
	"baidu.com", "bdstatic.com", "bdimg.com", "baidubce.com", "bcebos.com",
	"qq.com", "gtimg.com", "gtimg.cn", "myqcloud.com", "qcloud.com", "tencent.com",
	"tencent-cloud.net", "qpic.cn", "qlogo.cn", "servicewechat.com", "weiyun.com",
	"taobao.com", "tmall.com", "tbcdn.cn", "alicdn.com", "aliyuncs.com", "aliyun.com",
	"alibaba.com", "1688.com", "alipay.com", "alipayobjects.com", "amap.com",
	"autonavi.com", "dingtalk.com", "cainiao.com", "ucweb.com",
	"jd.com", "360buyimg.com", "jd.hk", "jcloudcs.com",
	"bilibili.com", "hdslb.com", "biliapi.net", "biliapi.com", "bilivideo.com",
	"bilivideo.cn", "acgvideo.com", "b23.tv",
	"zhihu.com", "zhimg.com",
	"xiaohongshu.com", "xhscdn.com",
	"douyin.com", "iesdouyin.com", "douyincdn.com", "douyinpic.com",
	"toutiao.com", "toutiaostatic.com", "pstatp.com", "byteimg.com", "bytedance.com",
	"snssdk.com", "zijieapi.com", "byteacctimg.com",
	"163.com", "126.com", "126.net", "127.net", "netease.com", "ydstatic.com", "lofter.com",
	"meituan.com", "meituan.net", "dianping.com", "dpfile.com", "sankuai.com",
	"pinduoduo.com", "yangkeduo.com", "pddpic.com",
	"ctrip.com", "c-ctrip.com", "qunar.com", "qunarzz.com", "fliggy.com",
	"kuaishou.com", "yximgs.com", "kwai.net",
	"iqiyi.com", "iqiyipic.com", "71.am", "youku.com", "ykimg.com",
	"mgtv.com", "hunantv.com", "ximalaya.com", "xmcdn.com",
	"douban.com", "doubanio.com", "weibo.com", "weibo.cn", "sina.com.cn", "sinaimg.cn",
	"sohu.com", "sohucs.com", "itc.cn", "ifeng.com", "hupu.com", "hoopchina.com.cn",
	"smzdm.com", "zdmimg.com", "ngabbs.com",
	"csdn.net", "csdnimg.cn", "gitee.com", "oschina.net", "cnblogs.com",
	"eastmoney.com", "dfcfw.com", "xueqiu.com", "imedao.com",
	"cmbchina.com", "ccb.com", "abchina.com", "bankcomm.com", "psbc.com",
	"pingan.com", "citicbank.com", "cebbank.com", "unionpay.com", "95516.com",
	"sf-express.com",
	"mi.com", "xiaomi.com", "miui.com", "xiaomi.net",
	"huawei.com", "vmall.com", "dbankcdn.com", "hicloud.com", "hihonor.com", "honor.com",
	"oppo.com", "oppomobile.com", "heytapimage.com", "vivo.com",
	"sogou.com", "sogoucdn.com", "qhimg.com", "360safe.com", "wandoujia.com", "tapimg.com",
})

func makeSuffixMap(list []string) map[string]struct{} {
	m := make(map[string]struct{}, len(list))
	for _, s := range list {
		s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "."))
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}

func initCNIPTables() {
	cnIPOnce.Do(func() {
		ranges := make([]ipv4Range, 0, 7600)
		rest := embeddedCNIPv4
		for rest != "" {
			var l string
			if nl := strings.IndexByte(rest, '\n'); nl != -1 {
				l = rest[:nl]
				rest = rest[nl+1:]
			} else {
				l = rest
				rest = ""
			}
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			p, err := netip.ParsePrefix(l)
			if err != nil {
				continue
			}
			p = p.Masked()
			if !p.Addr().Is4() {
				continue
			}
			b := p.Addr().As4()
			start := binary.BigEndian.Uint32(b[:])
			bits := p.Bits()
			var mask uint32
			if bits == 0 {
				mask = 0
			} else {
				mask = ^uint32(0) << uint(32-bits)
			}
			end := start | ^mask
			ranges = append(ranges, ipv4Range{start: start, end: end})
		}
		sort.Slice(ranges, func(i, j int) bool {
			if ranges[i].start != ranges[j].start {
				return ranges[i].start < ranges[j].start
			}
			return ranges[i].end < ranges[j].end
		})
		merged := ranges[:0]
		for _, r := range ranges {
			if len(merged) == 0 {
				merged = append(merged, r)
				continue
			}
			last := &merged[len(merged)-1]
			if r.start <= last.end || (last.end != ^uint32(0) && r.start == last.end+1) {
				if r.end > last.end {
					last.end = r.end
				}
			} else {
				merged = append(merged, r)
			}
		}
		cnIPv4Ranges = merged

		v6 := make([]netip.Prefix, 0, len(embeddedCNIPv6CIDRs))
		for _, raw := range embeddedCNIPv6CIDRs {
			if p, err := netip.ParsePrefix(raw); err == nil {
				v6 = append(v6, p.Masked())
			}
		}
		cnIPv6List = v6
	})
}

func isCNIP(addr netip.Addr) bool {
	initCNIPTables()
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		v := binary.BigEndian.Uint32(b[:])
		idx := sort.Search(len(cnIPv4Ranges), func(i int) bool {
			return cnIPv4Ranges[i].end >= v
		})
		return idx < len(cnIPv4Ranges) && cnIPv4Ranges[idx].start <= v
	}
	if addr.Is6() {
		for _, p := range cnIPv6List {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func isLocalOrReservedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b[0] >= 240 {
			return true
		}
		// 100.64.0.0/10 (CGNAT)
		if b[0] == 100 && (b[1]&0xC0) == 64 {
			return true
		}
		// 198.18.0.0/15 (Benchmark / FakeIP)
		if b[0] == 198 && (b[1]&0xFE) == 18 {
			return true
		}
	}
	return false
}

func matchSuffixSet(set map[string]struct{}, host string) bool {
	if len(set) == 0 || host == "" {
		return false
	}
	if _, ok := set[host]; ok {
		return true
	}
	for i := 0; i < len(host); i++ {
		if host[i] == '.' && i+1 < len(host) {
			if _, ok := set[host[i+1:]]; ok {
				return true
			}
		}
	}
	return false
}

func (s *compiledRuntimeStage) matchesDomain(host string) bool {
	if len(s.domains) > 0 {
		if _, ok := s.domains[host]; ok {
			return true
		}
	}
	if matchSuffixSet(s.suffixes, host) {
		return true
	}
	for _, kw := range s.keywords {
		if kw != "" && strings.Contains(host, kw) {
			return true
		}
	}
	return false
}

func (s *compiledRuntimeStage) matchesIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range s.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if s.hasGeoIPCN && isCNIP(addr) {
		return true
	}
	return false
}

func buildRuntimeEngineFromCompiled(rules *CompiledRuleSet) *compiledRuleEngine {
	makeStage := func(policy string, doms, sufs, kws, cidrs []string, geoCN bool) (compiledRuntimeStage, bool) {
		st := compiledRuntimeStage{
			policy:     policy,
			hasGeoIPCN: geoCN,
		}
		if len(doms) > 0 {
			st.domains = make(map[string]struct{}, len(doms))
			for _, d := range doms {
				if v := strings.ToLower(strings.TrimSpace(d)); v != "" {
					st.domains[v] = struct{}{}
				}
			}
		}
		if len(sufs) > 0 {
			st.suffixes = makeSuffixMap(sufs)
		}
		if len(kws) > 0 {
			st.keywords = make([]string, 0, len(kws))
			for _, k := range kws {
				if v := strings.ToLower(strings.TrimSpace(k)); v != "" {
					st.keywords = append(st.keywords, v)
				}
			}
		}
		if len(cidrs) > 0 {
			st.prefixes = make([]netip.Prefix, 0, len(cidrs))
			for _, raw := range cidrs {
				if norm, ok := normalizeCIDR(raw); ok {
					if p, err := netip.ParsePrefix(norm); err == nil {
						st.prefixes = append(st.prefixes, p.Masked())
					}
				}
			}
		}
		nonEmpty := len(st.domains) > 0 || len(st.suffixes) > 0 || len(st.keywords) > 0 || len(st.prefixes) > 0 || st.hasGeoIPCN
		return st, nonEmpty
	}

	eng := &compiledRuleEngine{
		geoipCNPolicy: rules.GeoIPCNPolicy,
		finalPolicy:   rules.FinalPolicy,
	}
	if eng.finalPolicy == "" {
		eng.finalPolicy = "proxy"
	}

	if len(rules.Stages) > 0 {
		for _, src := range rules.Stages {
			if st, ok := makeStage(src.Policy, src.Domains, src.Suffixes, src.Keywords, src.CIDRs, src.HasGeoIPCN); ok {
				if len(st.prefixes) > 0 || st.hasGeoIPCN {
					eng.hasAnyIPRules = true
				}
				eng.stages = append(eng.stages, st)
			}
		}
	} else {
		if st, ok := makeStage("reject", rules.RejectDomains, rules.RejectSuffixes, rules.RejectKeywords, rules.RejectCIDRs, rules.GeoIPCNPolicy == "reject"); ok {
			if len(st.prefixes) > 0 || st.hasGeoIPCN {
				eng.hasAnyIPRules = true
			}
			eng.stages = append(eng.stages, st)
		}
		if st, ok := makeStage("proxy", rules.ProxyDomains, rules.ProxySuffixes, rules.ProxyKeywords, rules.ProxyCIDRs, rules.GeoIPCNPolicy == "proxy"); ok {
			if len(st.prefixes) > 0 || st.hasGeoIPCN {
				eng.hasAnyIPRules = true
			}
			eng.stages = append(eng.stages, st)
		}
		if st, ok := makeStage("direct", rules.DirectDomains, rules.DirectSuffixes, rules.DirectKeywords, rules.DirectCIDRs, rules.GeoIPCNPolicy == "direct"); ok {
			if len(st.prefixes) > 0 || st.hasGeoIPCN {
				eng.hasAnyIPRules = true
			}
			eng.stages = append(eng.stages, st)
		}
	}
	return eng
}

// LoadRulesFromFile loads a compiled Shadowrocket rules JSON file directly in Go into the
// compact in-memory pre-routing engine. When compiledRulesPath is empty or missing, the
// embedded default ruleset is loaded instead.
func LoadRulesFromFile(compiledRulesPath string) error {
	var raw []byte
	path := strings.TrimSpace(compiledRulesPath)
	if path != "" {
		data, err := os.ReadFile(path)
		if err == nil && len(bytesTrimSpace(data)) > 0 {
			raw = data
		}
	}
	if len(raw) == 0 {
		defJSON, err := ParseShadowrocketConf("", false)
		if err != nil {
			return err
		}
		raw = []byte(defJSON)
	}
	var compiled CompiledRuleSet
	if err := json.Unmarshal(raw, &compiled); err != nil {
		return fmt.Errorf("invalid compiled rule JSON: %w", err)
	}
	raw = nil

	initCNIPTables()
	eng := buildRuntimeEngineFromCompiled(&compiled)
	compiled = CompiledRuleSet{}

	runtimeRulesMu.Lock()
	runtimeEngine = eng
	runtimeRulesMu.Unlock()

	clearDomainRouteCache()
	runtime.GC()
	debug.FreeOSMemory()
	return nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func getRuntimeRuleEngine() *compiledRuleEngine {
	runtimeRulesMu.RLock()
	eng := runtimeEngine
	runtimeRulesMu.RUnlock()
	if eng != nil {
		return eng
	}
	_ = LoadRulesFromFile("")
	runtimeRulesMu.RLock()
	eng = runtimeEngine
	runtimeRulesMu.RUnlock()
	if eng != nil {
		return eng
	}
	return &compiledRuleEngine{finalPolicy: "proxy"}
}

func clearDomainRouteCache() {
	domainRouteCacheMu.Lock()
	domainRouteCache = make(map[string]routeCacheEntry)
	domainRouteCacheMu.Unlock()
}

// TrimRouteCaches shrinks the runtime domain decision cache under memory pressure.
func TrimRouteCaches() {
	clearDomainRouteCache()
}

func lookupDomainRouteCache(host string) (string, bool) {
	domainRouteCacheMu.Lock()
	defer domainRouteCacheMu.Unlock()
	entry, ok := domainRouteCache[host]
	if !ok || time.Now().After(entry.expiresAt) {
		if ok {
			delete(domainRouteCache, host)
		}
		return "", false
	}
	return entry.policy, true
}

func storeDomainRouteCache(host, policy string) {
	domainRouteCacheMu.Lock()
	defer domainRouteCacheMu.Unlock()
	if len(domainRouteCache) >= 512 {
		domainRouteCache = make(map[string]routeCacheEntry)
	}
	domainRouteCache[host] = routeCacheEntry{
		policy:    policy,
		expiresAt: time.Now().Add(10 * time.Minute),
	}
}

func normalizeRouteHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 1 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		if idx := strings.IndexByte(h, ':'); idx > 0 {
			h = h[:idx]
		}
	}
	if zone := strings.IndexByte(h, '%'); zone != -1 {
		h = h[:zone]
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	return h
}

// DecideRoute returns "direct", "proxy", or "reject" for a host (domain or IP literal)
// using the loaded Shadowrocket ruleset, reverse DNS cache, CN IPv4/IPv6 tables, and
// a fast domestic DoH probe for long-tail unknown domains.
func DecideRoute(host string) string {
	clean := normalizeRouteHost(host)
	if clean == "" {
		return "direct"
	}

	eng := getRuntimeRuleEngine()

	// 1. IP literal branch (IPv4 / IPv6)
	if addr, err := netip.ParseAddr(clean); err == nil {
		addr = addr.Unmap()
		if isLocalOrReservedAddr(addr) {
			return "direct"
		}
		cachedDom := lookupIPDomain(addr)
		for i := range eng.stages {
			st := &eng.stages[i]
			if cachedDom != "" && st.matchesDomain(cachedDom) {
				return st.policy
			}
			if st.matchesIP(addr) {
				return st.policy
			}
		}
		if cachedDom != "" && eng.geoipCNPolicy != "" {
			if matchSuffixSet(builtinKnownProxySuffixes, cachedDom) {
				return eng.finalPolicy
			}
			if matchSuffixSet(builtinCNDirectSuffixes, cachedDom) {
				return eng.geoipCNPolicy
			}
		}
		return eng.finalPolicy
	}

	// 2. Domain branch
	if policy, ok := lookupDomainRouteCache(clean); ok {
		return policy
	}

	// Pass 1: Explicit Shadowrocket domain stages (exact top-to-bottom precedence)
	for i := range eng.stages {
		if eng.stages[i].matchesDomain(clean) {
			policy := eng.stages[i].policy
			storeDomainRouteCache(clean, policy)
			return policy
		}
	}

	// Pass 2: Built-in high-frequency proxy & CN direct suffix tables (only when GEOIP,CN is active)
	if eng.geoipCNPolicy != "" {
		if matchSuffixSet(builtinKnownProxySuffixes, clean) {
			storeDomainRouteCache(clean, eng.finalPolicy)
			return eng.finalPolicy
		}
		if matchSuffixSet(builtinCNDirectSuffixes, clean) {
			storeDomainRouteCache(clean, eng.geoipCNPolicy)
			return eng.geoipCNPolicy
		}
	}

	// Pass 3: Long-tail unknown domain -> fast domestic DoH A-record check for GEOIP,CN / IP-CIDR
	if eng.hasAnyIPRules {
		if ip, ok := probeDomesticA(clean); ok {
			for i := range eng.stages {
				if eng.stages[i].matchesIP(ip) {
					policy := eng.stages[i].policy
					storeDomainRouteCache(clean, policy)
					return policy
				}
			}
		}
	}

	storeDomainRouteCache(clean, eng.finalPolicy)
	return eng.finalPolicy
}
