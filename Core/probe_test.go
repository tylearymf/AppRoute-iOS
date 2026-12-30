package approutecore

import (
	"encoding/json"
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
