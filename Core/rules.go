package approutecore

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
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
	maxRulesPerBucket    = 60000           // Safety cap for iOS 50MB NetworkExtension memory limit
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
	// 1. global:<nodeId> -> always proxy via <nodeId> (zero sniff overhead)
	// 2. action: "sniff" -> extract TLS SNI / HTTP Host for rule:* IP connections
	// 3. Ordered Shadowrocket rule stages (exact top-to-bottom precedence)
	// 4. FINAL policy for remaining rule:<nodeId> traffic
	routeRules := make([]map[string]any, 0, len(nodeIDs)*4+16)

	for _, id := range nodeIDs {
		routeRules = append(routeRules, map[string]any{
			"auth_user": []string{"global:" + id},
			"outbound":  id,
		})
	}

	routeRules = append(routeRules, map[string]any{
		"action": "sniff",
	})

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
