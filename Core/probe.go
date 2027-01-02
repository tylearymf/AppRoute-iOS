package approutecore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// ExitProbeResult is returned as JSON to the Swift extension and main app.
type ExitProbeResult struct {
	OK          bool   `json:"ok"`
	Tag         string `json:"tag"`
	LatencyMs   int    `json:"latencyMs"`
	IP          string `json:"ip,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	Country     string `json:"country,omitempty"`
	City        string `json:"city,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ProbeOutbound tests a running sing-box outbound by performing an HTTPS request
// through that outbound and decoding an explicit-lookup IP/region response.
// tag == "" or "DIRECT" probes the direct path instead.
func ProbeOutbound(tag string, timeoutSeconds int) (string, error) {
	if timeoutSeconds < 3 {
		timeoutSeconds = 3
	}
	if timeoutSeconds > 20 {
		timeoutSeconds = 20
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds)*time.Second)
	defer cancel()

	var dialContext func(context.Context, string, string) (net.Conn, error)
	upperTag := strings.ToUpper(strings.TrimSpace(tag))
	if tag == "" || upperTag == "DIRECT" {
		dialer := &net.Dialer{Timeout: time.Duration(timeoutSeconds) * time.Second}
		dialContext = dialer.DialContext
	} else {
		mu.Lock()
		boxInstance := instance
		var outbound interface {
			DialContext(context.Context, string, M.Socksaddr) (net.Conn, error)
		}
		if boxInstance != nil {
			if found, ok := boxInstance.Outbound().Outbound(tag); ok {
				outbound = found
			}
		}
		mu.Unlock()

		if outbound == nil {
			out, _ := json.Marshal(ExitProbeResult{OK: false, Tag: tag, Error: "内核未运行或找不到对应出站，请先唤醒扩展并检查节点"})
			return string(out), nil
		}
		dialContext = func(ctx context.Context, network string, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portText)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid destination port %s", portText)
			}
			return outbound.DialContext(ctx, network, M.ParseSocksaddrHostPort(host, uint16(port)))
		}
	}

	transport := &http.Transport{
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   false,
		TLSHandshakeTimeout: time.Duration(timeoutSeconds) * time.Second,
		DialContext:         dialContext,
	}
	defer transport.CloseIdleConnections()

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/?fields=success,ip,country_code,country,city,message", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "AppRoute-ExitProbe/1.0")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		out, _ := json.Marshal(ExitProbeResult{OK: false, Tag: tag, LatencyMs: int(time.Since(start).Milliseconds()), Error: shortProbeError(err)})
		return string(out), nil
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	latencyMs := int(time.Since(start).Milliseconds())
	if latencyMs < 1 {
		latencyMs = 1
	}
	if readErr != nil {
		out, _ := json.Marshal(ExitProbeResult{OK: false, Tag: tag, LatencyMs: latencyMs, Error: shortProbeError(readErr)})
		return string(out), nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		out, _ := json.Marshal(ExitProbeResult{OK: false, Tag: tag, LatencyMs: latencyMs, Error: fmt.Sprintf("出口检测服务返回 HTTP %d", resp.StatusCode)})
		return string(out), nil
	}

	var payload struct {
		Success     *bool  `json:"success"`
		IP          string `json:"ip"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		City        string `json:"city"`
		Message     string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.IP == "" {
		msg := "出口检测响应格式异常"
		if payload.Message != "" {
			msg = payload.Message
		}
		out, _ := json.Marshal(ExitProbeResult{OK: false, Tag: tag, LatencyMs: latencyMs, Error: msg})
		return string(out), nil
	}

	out, err := json.Marshal(ExitProbeResult{
		OK: true, Tag: tag, LatencyMs: latencyMs, IP: payload.IP,
		CountryCode: payload.CountryCode, Country: payload.Country, City: payload.City,
	})
	return string(out), err
}

func shortProbeError(err error) string {
	if err == nil {
		return "未知错误"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	return err.Error()
}

// SubscriptionFetchResult is returned as JSON when fetching a subscription via a running outbound.
type SubscriptionFetchResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"statusCode"`
	UserAgent  string `json:"userAgent,omitempty"`
	UserInfo   string `json:"userInfo,omitempty"`
	Title      string `json:"title,omitempty"`
	Body       string `json:"body,omitempty"`
	Error      string `json:"error,omitempty"`
}

// FetchSubscriptionViaOutbound fetches a subscription URL through a running sing-box outbound
// (or direct if tag == "" / "DIRECT"), cycling through Shadowrocket / ClashMeta / Quantumult X / Safari
// User-Agents so geo-blocked or GFW-blocked subscription endpoints can still be imported when a proxy is active.
func FetchSubscriptionViaOutbound(urlStr string, tag string, timeoutSeconds int) (string, error) {
	trimmedURL := strings.TrimSpace(urlStr)
	parsedURL, err := url.Parse(trimmedURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		out, _ := json.Marshal(SubscriptionFetchResult{OK: false, Error: "订阅链接格式无效"})
		return string(out), nil
	}
	if timeoutSeconds < 5 {
		timeoutSeconds = 5
	}
	if timeoutSeconds > 30 {
		timeoutSeconds = 30
	}

	var dialContext func(context.Context, string, string) (net.Conn, error)
	upperTag := strings.ToUpper(strings.TrimSpace(tag))
	if tag == "" || upperTag == "DIRECT" {
		dialer := &net.Dialer{Timeout: time.Duration(timeoutSeconds) * time.Second}
		dialContext = dialer.DialContext
	} else {
		mu.Lock()
		boxInstance := instance
		var outbound interface {
			DialContext(context.Context, string, M.Socksaddr) (net.Conn, error)
		}
		if boxInstance != nil {
			if found, ok := boxInstance.Outbound().Outbound(tag); ok {
				outbound = found
			}
		}
		mu.Unlock()

		if outbound == nil {
			out, _ := json.Marshal(SubscriptionFetchResult{OK: false, Error: "代理内核未运行或当前出站节点不可用"})
			return string(out), nil
		}
		dialContext = func(ctx context.Context, network string, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portText)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid destination port %s", portText)
			}
			return outbound.DialContext(ctx, network, M.ParseSocksaddrHostPort(host, uint16(port)))
		}
	}

	transport := &http.Transport{
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: time.Duration(timeoutSeconds) * time.Second,
		DialContext:           dialContext,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSeconds) * time.Second,
	}

	userAgents := []string{
		"Shadowrocket/2075 CFNetwork/1568.300.101 Darwin/24.2.0",
		"ClashMeta/1.18.10",
		"Quantumult%20X/1.5.2 (iPhone16,2; iOS 18.2)",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
	}

	lastStatus := 0
	lastErr := ""
	for _, ua := range userAgents {
		req, reqErr := http.NewRequest(http.MethodGet, trimmedURL, nil)
		if reqErr != nil {
			lastErr = reqErr.Error()
			break
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "*/*")

		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = shortProbeError(doErr)
			break
		}
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode
		if readErr != nil {
			lastErr = shortProbeError(readErr)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		bodyText := strings.TrimSpace(string(bodyBytes))
		if bodyText == "" {
			lastErr = "响应内容为空"
			continue
		}
		if _, parseErr := ParseSubscription(bodyText); parseErr != nil {
			lastErr = parseErr.Error()
			continue
		}
		out, _ := json.Marshal(SubscriptionFetchResult{
			OK:         true,
			StatusCode: resp.StatusCode,
			UserAgent:  ua,
			UserInfo:   resp.Header.Get("Subscription-Userinfo"),
			Title:      resp.Header.Get("Profile-Title"),
			Body:       bodyText,
		})
		return string(out), nil
	}

	if lastErr == "" {
		lastErr = "拉取订阅失败"
	}
	out, _ := json.Marshal(SubscriptionFetchResult{
		OK:         false,
		StatusCode: lastStatus,
		Error:      lastErr,
	})
	return string(out), nil
}
