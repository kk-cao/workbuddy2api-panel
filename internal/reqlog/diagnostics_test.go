package reqlog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticWindowsAndPrivacy(t *testing.T) {
	now := time.Now()
	var h history
	record := func(minutes int, uid string, hit, miss int64, expected string) {
		e := Event{Account: "display", Model: "cn:model", Status: 200, OK: true, CacheHitTokens: hit, CacheMissTokens: miss}
		h.observe(&e, now.Add(-time.Duration(minutes)*time.Minute), "private-session", uid, 30*time.Minute)
		if e.CacheReason != expected {
			t.Fatalf("%d want %q got %q", minutes, expected, e.CacheReason)
		}
	}
	record(9*24*60, "private-a", 2000, 0, "")
	record(48*60, "private-a", 0, 2000, "long_gap")
	record(8*60, "private-a", 2000, 5, "")
	record(95, "private-a", 0, 1600, "long_gap")
	record(58, "private-b", 0, 5000, "account_changed")
	record(55, "private-b", 0, 1700, "same_account")
	record(50, "private-b", 900, 20, "")
	e := Event{Account: "display", Model: "cn:model", Status: 499, OK: false}
	h.observe(&e, now.Add(-time.Minute), "private-session", "private-a", 30*time.Minute)
	if e.Problem != "cancelled" {
		t.Fatal("cancellation not distinguished")
	}
	for _, tc := range []struct{ hours, want int }{{1, 4}, {6, 5}, {24, 6}, {168, 7}} {
		d := summarize(h.samples, now.Add(-3*24*time.Hour), now, time.Duration(tc.hours)*time.Hour)
		if d.Totals.Requests != tc.want || d.Totals.Failures != 1 || d.Problems["cancelled"] != 1 || len(d.Accounts) != 1 || len(d.Models) != 1 {
			t.Fatalf("window=%d %+v", tc.hours, d.Totals)
		}
		if d.Partial != (tc.hours == 168) {
			t.Fatalf("wrong coverage %v", d)
		}
		if tc.hours == 1 && (d.Models[0].LongestHitGapSec != 300 || d.Reasons["account_changed"] != 1 || d.Reasons["same_account"] != 1) {
			t.Fatalf("missing attribution %+v", d)
		}
		n := 0
		for _, bin := range d.Trend {
			n += bin.Requests
		}
		if n != tc.want {
			t.Fatalf("trend=%d", n)
		}
		data, _ := json.Marshal(d)
		if strings.Contains(string(data), "private-") {
			t.Fatal("raw context in analytics")
		}
	}
}

func TestDiagnosticBoundsAndReasons(t *testing.T) {
	r := New(Config{})
	defer r.Close()
	for i := 0; i < maxSamples+2; i++ {
		r.RecordWithContext(Event{Model: "cn:demo", Status: 200, OK: true, CacheMissTokens: 2000}, fmt.Sprint(i), "fixture-account", time.Minute)
	}
	d := r.Diagnostics(24 * time.Hour)
	if len(r.history.contexts) > maxContexts || len(r.history.samples) != maxSamples || d.Totals.Requests != maxSamples || d.Reasons["no_history"] != maxSamples || !d.Partial {
		t.Fatal("incorrect retention or sample counts")
	}
	r.Record(Event{Model: "cn:demo", Status: 200, OK: true, CacheMissTokens: 4000})
	r.Record(Event{Model: "cn:demo", Status: 200, OK: true, PromptTokens: 9000})
	if got := r.Diagnostics(time.Hour).Reasons["no_session"]; got != 1 {
		t.Fatalf("missing unobserved distinction %d", got)
	}
	for code, want := range map[string]string{"model_blocked": "model", "account_fault": "account", "tool_mismatch": "request", "upstream_timeout": "upstream", "pool_busy": "gateway"} {
		if Problem(Event{Status: 503}, code) != want {
			t.Errorf("category %s", code)
		}
	}
}
