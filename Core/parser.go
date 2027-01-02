package approutecore

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ParsedNode is the JSON schema exchanged between Go and Swift.
type ParsedNode struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ProtocolType string `json:"protocolType"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	UDPDisabled  bool   `json:"udpDisabled,omitempty"`
	OutboundJSON string `json:"outboundJSON"`
}

// ParseSubscription parses Clash YAML, Base64 URI lists, or plain proxy URIs
// (vless://, trojan://, ss://, vmess://, hysteria2://, hy2://, socks5://, http://)
// and returns a JSON array of ParsedNode.
func ParseSubscription(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "[]", fmt.Errorf("empty subscription content")
	}

	var nodes []ParsedNode

	// 1. Try Clash YAML first if it looks like YAML with proxies:
	if strings.Contains(trimmed, "proxies:") {
		if clashNodes, err := parseClashYAML(trimmed); err == nil && len(clashNodes) > 0 {
			nodes = clashNodes
		}
	}

	// 2. Otherwise try URI lines (or base64-decoded URI lines)
	if len(nodes) == 0 {
		uriText := trimmed
		if !containsScheme(uriText) {
			if dec, ok := tryBase64Decode(uriText); ok && containsScheme(dec) {
				uriText = dec
			}
		}
		for _, line := range strings.Split(uriText, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if n, ok := parseSingleURI(line); ok {
				nodes = append(nodes, n)
			}
		}
	}

	if len(nodes) == 0 {
		return "[]", fmt.Errorf("未能识别任何有效节点（支持 Clash YAML / VLESS / Trojan / SS / VMess / Hysteria2）")
	}

	// Ensure unique IDs and tags
	seen := map[string]int{}
	for i := range nodes {
		baseID := makeStableID(nodes[i].Name, nodes[i].Host, nodes[i].Port, nodes[i].ProtocolType)
		seen[baseID]++
		if seen[baseID] > 1 {
			nodes[i].ID = fmt.Sprintf("%s-%d", baseID, seen[baseID])
		} else {
			nodes[i].ID = baseID
		}
		// Inject final tag == ID into outboundJSON so sing-box auth_user maps 1:1
		var m map[string]any
		if err := json.Unmarshal([]byte(nodes[i].OutboundJSON), &m); err == nil {
			m["tag"] = nodes[i].ID
			if b, err := json.Marshal(m); err == nil {
				nodes[i].OutboundJSON = string(b)
			}
		}
	}

	out, err := json.Marshal(nodes)
	if err != nil {
		return "[]", err
	}
	return string(out), nil
}

func makeStableID(name, host string, port int, proto string) string {
	h := sha1.Sum([]byte(fmt.Sprintf("%s|%s|%d|%s", proto, host, port, name)))
	return "n-" + hex.EncodeToString(h[:6])
}

func containsScheme(s string) bool {
	for _, p := range []string{"vless://", "trojan://", "ss://", "vmess://", "hysteria2://", "hy2://", "socks5://", "socks://", "http://", "https://"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func tryBase64Decode(s string) (string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(clean); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

// MARK: - Clash YAML Parser

type clashDoc struct {
	Proxies []map[string]any `yaml:"proxies"`
}

func parseClashYAML(text string) ([]ParsedNode, error) {
	var doc clashDoc
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	var out []ParsedNode
	for _, p := range doc.Proxies {
		if n, ok := clashProxyToNode(p); ok {
			out = append(out, n)
		}
	}
	return out, nil
}

func strVal(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				if t != "" {
					return t
				}
			case int, int64, float64, bool:
				return fmt.Sprintf("%v", t)
			}
		}
	}
	return ""
}

func intVal(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case int:
				return t
			case int64:
				return int(t)
			case float64:
				return int(t)
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func boolVal(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case bool:
				return t
			case string:
				return t == "true" || t == "1"
			case int:
				return t != 0
			}
		}
	}
	return false
}

func mapVal(m map[string]any, key string) map[string]any {
	if v, ok := m[key]; ok && v != nil {
		if sub, ok := v.(map[string]any); ok {
			return sub
		}
	}
	return nil
}

func sliceStrVal(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case []string:
		var out []string
		for _, s := range t {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range t {
			if s := strings.TrimSpace(fmt.Sprintf("%v", item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, part := range strings.Split(t, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	default:
		return nil
	}
}

func clashProxyToNode(p map[string]any) (ParsedNode, bool) {
	ptype := strings.ToLower(strVal(p, "type"))
	name := strVal(p, "name")
	server := strVal(p, "server")
	port := intVal(p, "port")
	if server == "" || port <= 0 {
		return ParsedNode{}, false
	}
	if name == "" {
		name = fmt.Sprintf("%s:%d", server, port)
	}

	ob := map[string]any{
		"server":      server,
		"server_port": port,
	}
	protoLabel := strings.ToUpper(ptype)

	switch ptype {
	case "ss":
		method := strVal(p, "cipher")
		if method == "" {
			return ParsedNode{}, false
		}
		ob["type"] = "shadowsocks"
		ob["method"] = method
		ob["password"] = strVal(p, "password")
		protoLabel = "SS"

	case "trojan":
		pass := strVal(p, "password")
		if pass == "" {
			return ParsedNode{}, false
		}
		ob["type"] = "trojan"
		ob["password"] = pass
		ob["tls"] = buildClashTLS(p, true)
		if tr := buildClashTransport(p); tr != nil {
			ob["transport"] = tr
		}
		protoLabel = "TROJAN"

	case "vless":
		uuid := strVal(p, "uuid")
		if uuid == "" {
			return ParsedNode{}, false
		}
		ob["type"] = "vless"
		ob["uuid"] = uuid
		if flow := strVal(p, "flow"); flow != "" {
			ob["flow"] = flow
		}
		if boolVal(p, "tls") || mapVal(p, "reality-opts") != nil {
			ob["tls"] = buildClashTLS(p, true)
		}
		if tr := buildClashTransport(p); tr != nil {
			ob["transport"] = tr
		}
		protoLabel = "VLESS"

	case "vmess":
		uuid := strVal(p, "uuid")
		if uuid == "" {
			return ParsedNode{}, false
		}
		ob["type"] = "vmess"
		ob["uuid"] = uuid
		ob["alter_id"] = intVal(p, "alterId", "alter_id")
		sec := strVal(p, "cipher")
		if sec == "" {
			sec = "auto"
		}
		ob["security"] = sec
		if boolVal(p, "tls") {
			ob["tls"] = buildClashTLS(p, true)
		}
		if tr := buildClashTransport(p); tr != nil {
			ob["transport"] = tr
		}
		protoLabel = "VMESS"

	case "hysteria2", "hy2":
		pass := strVal(p, "password", "auth")
		if pass == "" {
			return ParsedNode{}, false
		}
		ob["type"] = "hysteria2"
		ob["password"] = pass
		ob["tls"] = buildClashTLS(p, true)
		if obfs := strVal(p, "obfs"); obfs != "" && !strings.EqualFold(obfs, "none") {
			ob["obfs"] = map[string]any{
				"type":     obfs,
				"password": strVal(p, "obfs-password"),
			}
		}
		protoLabel = "HY2"

	case "socks5":
		ob["type"] = "socks"
		ob["version"] = "5"
		if u := strVal(p, "username"); u != "" {
			ob["username"] = u
			ob["password"] = strVal(p, "password")
		}
		protoLabel = "SOCKS5"

	case "http":
		ob["type"] = "http"
		if u := strVal(p, "username"); u != "" {
			ob["username"] = u
			ob["password"] = strVal(p, "password")
		}
		if boolVal(p, "tls") {
			ob["tls"] = buildClashTLS(p, true)
		}
		protoLabel = "HTTP"

	default:
		return ParsedNode{}, false
	}

	udpDisabled := false
	if rawUDP, exists := p["udp"]; exists && rawUDP != nil {
		if !boolVal(p, "udp") {
			udpDisabled = true
		}
	}

	b, err := json.Marshal(ob)
	if err != nil {
		return ParsedNode{}, false
	}
	return ParsedNode{
		Name:         name,
		ProtocolType: protoLabel,
		Host:         server,
		Port:         port,
		UDPDisabled:  udpDisabled,
		OutboundJSON: string(b),
	}, true
}

func buildClashTLS(p map[string]any, enabled bool) map[string]any {
	tls := map[string]any{
		"enabled":  enabled,
		"insecure": boolVal(p, "skip-cert-verify"),
	}
	if sni := strVal(p, "servername", "sni"); sni != "" {
		tls["server_name"] = sni
	}
	if alpn := sliceStrVal(p, "alpn"); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if fp := strVal(p, "client-fingerprint"); fp != "" {
		tls["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if ro := mapVal(p, "reality-opts"); ro != nil {
		if pubKey := strVal(ro, "public-key"); pubKey != "" {
			tls["reality"] = map[string]any{
				"enabled":    true,
				"public_key": pubKey,
				"short_id":   strVal(ro, "short-id"),
			}
			if _, hasUTLS := tls["utls"]; !hasUTLS {
				tls["utls"] = map[string]any{
					"enabled":     true,
					"fingerprint": "chrome",
				}
			}
		}
	}
	return tls
}

func buildClashTransport(p map[string]any) map[string]any {
	netType := strings.ToLower(strVal(p, "network"))
	switch netType {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if wo := mapVal(p, "ws-opts"); wo != nil {
			if path := strVal(wo, "path"); path != "" {
				tr["path"] = path
			}
			if hdrs := mapVal(wo, "headers"); hdrs != nil {
				tr["headers"] = hdrs
			}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if goOpts := mapVal(p, "grpc-opts"); goOpts != nil {
			if sn := strVal(goOpts, "grpc-service-name"); sn != "" {
				tr["service_name"] = sn
			}
		}
		return tr
	default:
		return nil
	}
}

// MARK: - Share URI Parser

func parseSingleURI(line string) (ParsedNode, bool) {
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESSURI(line)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanURI(line)
	case strings.HasPrefix(lower, "ss://"):
		return parseSSURI(line)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMessURI(line)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHy2URI(line)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks://"):
		return parseSocksURI(line)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseHTTPURI(line)
	default:
		return ParsedNode{}, false
	}
}

func parseVLESSURI(raw string) (ParsedNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
		return ParsedNode{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("VLESS %s:%d", u.Hostname(), port)
	}
	ob := map[string]any{
		"type":        "vless",
		"server":      u.Hostname(),
		"server_port": port,
		"uuid":        u.User.Username(),
	}
	if flow := q.Get("flow"); flow != "" {
		ob["flow"] = flow
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "tls" || sec == "reality" {
		tls := map[string]any{
			"enabled":  true,
			"insecure": q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
		}
		sni := q.Get("sni")
		if sni == "" {
			sni = q.Get("peer")
		}
		if sni != "" {
			tls["server_name"] = sni
		}
		if alpnRaw := q.Get("alpn"); alpnRaw != "" {
			var alpn []string
			for _, part := range strings.Split(alpnRaw, ",") {
				if p := strings.TrimSpace(part); p != "" {
					alpn = append(alpn, p)
				}
			}
			if len(alpn) > 0 {
				tls["alpn"] = alpn
			}
		}
		fp := q.Get("fp")
		if fp == "" && sec == "reality" {
			fp = "chrome"
		}
		if fp != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		if sec == "reality" {
			pbk := q.Get("pbk")
			if pbk == "" {
				return ParsedNode{}, false
			}
			tls["reality"] = map[string]any{
				"enabled":    true,
				"public_key": pbk,
				"short_id":   q.Get("sid"),
			}
		}
		ob["tls"] = tls
	}
	if tr := buildURITransport(q); tr != nil {
		ob["transport"] = tr
	}
	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "VLESS", Host: u.Hostname(), Port: port, OutboundJSON: string(b)}, true
}

func parseTrojanURI(raw string) (ParsedNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
		return ParsedNode{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("Trojan %s:%d", u.Hostname(), port)
	}
	tls := map[string]any{
		"enabled":  true,
		"insecure": q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni != "" {
		tls["server_name"] = sni
	}
	if alpnRaw := q.Get("alpn"); alpnRaw != "" {
		var alpn []string
		for _, part := range strings.Split(alpnRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				alpn = append(alpn, p)
			}
		}
		if len(alpn) > 0 {
			tls["alpn"] = alpn
		}
	}
	if fp := q.Get("fp"); fp != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	ob := map[string]any{
		"type":        "trojan",
		"server":      u.Hostname(),
		"server_port": port,
		"password":    u.User.Username(),
		"tls":         tls,
	}
	if tr := buildURITransport(q); tr != nil {
		ob["transport"] = tr
	}
	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "TROJAN", Host: u.Hostname(), Port: port, OutboundJSON: string(b)}, true
}

func parseHy2URI(raw string) (ParsedNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
		return ParsedNode{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("HY2 %s:%d", u.Hostname(), port)
	}
	pass := u.User.Username()
	if p, ok := u.User.Password(); ok && p != "" {
		pass = pass + ":" + p
	}
	tls := map[string]any{
		"enabled":  true,
		"insecure": q.Get("insecure") == "1" || q.Get("allowInsecure") == "1",
	}
	if sni := q.Get("sni"); sni != "" {
		tls["server_name"] = sni
	}
	if alpnRaw := q.Get("alpn"); alpnRaw != "" {
		var alpn []string
		for _, part := range strings.Split(alpnRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				alpn = append(alpn, p)
			}
		}
		if len(alpn) > 0 {
			tls["alpn"] = alpn
		}
	}
	ob := map[string]any{
		"type":        "hysteria2",
		"server":      u.Hostname(),
		"server_port": port,
		"password":    pass,
		"tls":         tls,
	}
	if obfs := q.Get("obfs"); obfs != "" && !strings.EqualFold(obfs, "none") {
		ob["obfs"] = map[string]any{
			"type":     obfs,
			"password": q.Get("obfs-password"),
		}
	}
	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "HY2", Host: u.Hostname(), Port: port, OutboundJSON: string(b)}, true
}

func parseSSURI(raw string) (ParsedNode, bool) {
	return parseSSURIDepth(raw, 0)
}

func parseSSURIDepth(raw string, depth int) (ParsedNode, bool) {
	if depth > 2 || len(raw) <= len("ss://") {
		return ParsedNode{}, false
	}
	body := raw[len("ss://"):]
	name := ""
	if idx := strings.Index(body, "#"); idx != -1 {
		if unescaped, err := url.PathUnescape(body[idx+1:]); err == nil {
			name = unescaped
		} else {
			name = body[idx+1:]
		}
		body = body[:idx]
	}
	if idx := strings.Index(body, "?"); idx != -1 {
		body = body[:idx]
	}

	var method, password, host string
	var port int

	if at := strings.LastIndex(body, "@"); at != -1 {
		userInfo := body[:at]
		hostPort := body[at+1:]
		if dec, ok := tryBase64Decode(userInfo); ok && strings.Contains(dec, ":") {
			userInfo = dec
		} else if unescaped, err := url.PathUnescape(userInfo); err == nil {
			userInfo = unescaped
		}
		parts := strings.SplitN(userInfo, ":", 2)
		if len(parts) != 2 {
			return ParsedNode{}, false
		}
		method, password = parts[0], parts[1]
		u, err := url.Parse("ss://" + hostPort)
		if err != nil {
			return ParsedNode{}, false
		}
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
	} else if dec, ok := tryBase64Decode(body); ok && strings.Contains(dec, "@") {
		return parseSSURIDepth("ss://"+dec+"#"+url.PathEscape(name), depth+1)
	}

	if host == "" || port <= 0 || method == "" {
		return ParsedNode{}, false
	}
	if name == "" {
		name = fmt.Sprintf("SS %s:%d", host, port)
	}
	ob := map[string]any{
		"type":        "shadowsocks",
		"server":      host,
		"server_port": port,
		"method":      method,
		"password":    password,
	}
	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "SS", Host: host, Port: port, OutboundJSON: string(b)}, true
}

func parseVMessURI(raw string) (ParsedNode, bool) {
	// Strip scheme case-insensitively
	body := raw[len("vmess://"):]
	fragName := ""
	if idx := strings.Index(body, "#"); idx != -1 {
		if unescaped, err := url.PathUnescape(body[idx+1:]); err == nil {
			fragName = unescaped
		} else {
			fragName = body[idx+1:]
		}
		body = body[:idx]
	}

	// Split optional query string (Shadowrocket / Xray URI style: vmess://<b64>?remarks=...&tls=1...)
	var q url.Values
	mainPart := body
	if qIdx := strings.Index(body, "?"); qIdx != -1 {
		mainPart = body[:qIdx]
		q, _ = url.ParseQuery(body[qIdx+1:])
	}

	// Format A: V2RayN Base64 JSON (vmess://base64({"add":...,"port":...,"id":...}))
	if dec, ok := tryBase64Decode(mainPart); ok {
		trimmedDec := strings.TrimSpace(dec)
		if strings.HasPrefix(trimmedDec, "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(trimmedDec), &m); err == nil {
				host := strVal(m, "add")
				port := intVal(m, "port")
				uuid := strVal(m, "id")
				if host != "" && port > 0 && uuid != "" {
					name := strVal(m, "ps")
					if name == "" {
						name = fragName
					}
					if name == "" {
						name = fmt.Sprintf("VMess %s:%d", host, port)
					}
					sec := strVal(m, "scy", "security")
					if sec == "" {
						sec = "auto"
					}
					ob := map[string]any{
						"type":        "vmess",
						"server":      host,
						"server_port": port,
						"uuid":        uuid,
						"alter_id":    intVal(m, "aid"),
						"security":    sec,
					}
					if strings.EqualFold(strVal(m, "tls"), "tls") || strVal(m, "tls") == "1" {
						tls := map[string]any{"enabled": true}
						if sni := strVal(m, "sni", "host"); sni != "" {
							tls["server_name"] = sni
						}
						ob["tls"] = tls
					}
					netType := strings.ToLower(strVal(m, "net"))
					if netType == "ws" {
						tr := map[string]any{"type": "ws"}
						if path := strVal(m, "path"); path != "" {
							tr["path"] = path
						}
						if h := strVal(m, "host"); h != "" {
							tr["headers"] = map[string]any{"Host": h}
						}
						ob["transport"] = tr
					} else if netType == "grpc" {
						tr := map[string]any{"type": "grpc"}
						if path := strVal(m, "path"); path != "" {
							tr["service_name"] = path
						}
						ob["transport"] = tr
					}
					b, _ := json.Marshal(ob)
					return ParsedNode{Name: name, ProtocolType: "VMESS", Host: host, Port: port, OutboundJSON: string(b)}, true
				}
			}
		}

		// Format B: Shadowrocket Base64 ("method:uuid@host:port") + ?remarks=...&obfs=...&tls=1
		if strings.Contains(trimmedDec, "@") {
			return parseShadowrocketVMess(trimmedDec, q, fragName)
		}
	}

	// Format C: Plain URI (vmess://uuid@host:port?...#name or vmess://method:uuid@host:port?...)
	if strings.Contains(mainPart, "@") {
		return parseShadowrocketVMess(mainPart, q, fragName)
	}

	return ParsedNode{}, false
}

func parseShadowrocketVMess(authHostPort string, q url.Values, fragName string) (ParsedNode, bool) {
	at := strings.LastIndex(authHostPort, "@")
	if at == -1 {
		return ParsedNode{}, false
	}
	authPart := authHostPort[:at]
	hostPortPart := authHostPort[at+1:]

	sec := "auto"
	uuid := authPart
	if colon := strings.Index(authPart, ":"); colon != -1 {
		sec = authPart[:colon]
		uuid = authPart[colon+1:]
	}
	u, err := url.Parse("vmess://" + hostPortPart)
	if err != nil {
		return ParsedNode{}, false
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if host == "" || port <= 0 || uuid == "" {
		return ParsedNode{}, false
	}

	name := fragName
	if q != nil {
		if r := q.Get("remarks"); r != "" {
			name = r
		}
	}
	if name == "" {
		name = fmt.Sprintf("VMess %s:%d", host, port)
	}

	aid := 0
	if q != nil {
		if a, err := strconv.Atoi(q.Get("alterId")); err == nil {
			aid = a
		}
	}

	ob := map[string]any{
		"type":        "vmess",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
		"alter_id":    aid,
		"security":    sec,
	}

	if q != nil {
		if q.Get("tls") == "1" || strings.EqualFold(q.Get("tls"), "true") || strings.EqualFold(q.Get("security"), "tls") {
			tls := map[string]any{
				"enabled":  true,
				"insecure": q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
			}
			sni := q.Get("peer")
			if sni == "" {
				sni = q.Get("sni")
			}
			if sni == "" {
				sni = q.Get("obfsParam")
			}
			if sni != "" {
				tls["server_name"] = sni
			}
			ob["tls"] = tls
		}
		obfs := strings.ToLower(q.Get("obfs"))
		netType := strings.ToLower(q.Get("type"))
		if obfs == "websocket" || obfs == "ws" || netType == "ws" {
			tr := map[string]any{"type": "ws"}
			if path := q.Get("path"); path != "" {
				tr["path"] = path
			}
			wsHost := q.Get("obfsParam")
			if wsHost == "" {
				wsHost = q.Get("host")
			}
			if wsHost != "" {
				tr["headers"] = map[string]any{"Host": wsHost}
			}
			ob["transport"] = tr
		} else if obfs == "grpc" || netType == "grpc" {
			tr := map[string]any{"type": "grpc"}
			sn := q.Get("serviceName")
			if sn == "" {
				sn = q.Get("path")
			}
			if sn != "" {
				tr["service_name"] = sn
			}
			ob["transport"] = tr
		}
	}

	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "VMESS", Host: host, Port: port, OutboundJSON: string(b)}, true
}

func parseSocksURI(raw string) (ParsedNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ParsedNode{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 1080
	}
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("SOCKS5 %s:%d", u.Hostname(), port)
	}
	ob := map[string]any{
		"type":        "socks",
		"version":     "5",
		"server":      u.Hostname(),
		"server_port": port,
	}
	if u.User != nil && u.User.Username() != "" {
		ob["username"] = u.User.Username()
		if p, ok := u.User.Password(); ok {
			ob["password"] = p
		}
	}
	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "SOCKS5", Host: u.Hostname(), Port: port, OutboundJSON: string(b)}, true
}

func parseHTTPURI(raw string) (ParsedNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ParsedNode{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else {
			port = 8080
		}
	}
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("HTTP %s:%d", u.Hostname(), port)
	}
	ob := map[string]any{
		"type":        "http",
		"server":      u.Hostname(),
		"server_port": port,
	}
	if strings.EqualFold(u.Scheme, "https") {
		ob["tls"] = map[string]any{"enabled": true}
	}
	if u.User != nil && u.User.Username() != "" {
		ob["username"] = u.User.Username()
		if p, ok := u.User.Password(); ok {
			ob["password"] = p
		}
	}
	b, _ := json.Marshal(ob)
	return ParsedNode{Name: name, ProtocolType: "HTTP", Host: u.Hostname(), Port: port, OutboundJSON: string(b)}, true
}

func buildURITransport(q url.Values) map[string]any {
	t := strings.ToLower(q.Get("type"))
	switch t {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if path := q.Get("path"); path != "" {
			tr["path"] = path
		}
		if host := q.Get("host"); host != "" {
			tr["headers"] = map[string]any{"Host": host}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if sn := q.Get("serviceName"); sn != "" {
			tr["service_name"] = sn
		}
		return tr
	default:
		return nil
	}
}
