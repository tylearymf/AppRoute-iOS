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
