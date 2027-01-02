package approutecore

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeOutboundMissingOutboundReturnsStructuredFailure(t *testing.T) {
	Stop()
	out, err := ProbeOutbound("nonexistent-test-tag", 3)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var result ExitProbeResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.OK || result.Error == "" {
		t.Fatalf("expected structured failure, got %+v", result)
	}
}

func TestFetchSubscriptionViaOutboundCyclesUserAgentsPast403(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		if ua == "clash.meta" || strings.HasPrefix(ua, "Shadowrocket/") {
			if ua == "clash.meta" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if !strings.HasPrefix(ua, "ClashMeta/") {
			http.Error(w, "forbidden for "+ua, http.StatusForbidden)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=1024; download=2048; total=10737418240")
		payload := base64.StdEncoding.EncodeToString([]byte("trojan://secret@s2.trojanflare.one:443?peer=s2.trojanflare.one#HK-01\n"))
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	out, err := FetchSubscriptionViaOutbound(srv.URL+"/subscribe?token=abc", "DIRECT", 5)
	if err != nil {
		t.Fatalf("FetchSubscriptionViaOutbound returned error: %v", err)
	}
	var res SubscriptionFetchResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal SubscriptionFetchResult failed: %v", err)
	}
	if !res.OK || res.StatusCode != 200 || !strings.HasPrefix(res.UserAgent, "ClashMeta/") {
		t.Fatalf("expected fallback to ClashMeta UA after 403, got %+v", res)
	}
	if _, parseErr := AnalyzeSubscription(res.Body); parseErr != nil {
		t.Fatalf("expected fetched body to analyze cleanly: %v", parseErr)
	}
}
