package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestCatalogRetainsOnlyRecentSuccessfulSnapshot(t *testing.T) {
	reset := func(ids []upstream.ModelInfo, fetched time.Time) {
		dynamicModelsCache.Lock()
		defer dynamicModelsCache.Unlock()
		dynamicModelsCache.ids, dynamicModelsCache.fetched, dynamicModelsCache.lastFail = ids, fetched, time.Time{}
	}
	defer reset(nil, time.Time{})
	seed := []upstream.ModelInfo{{ID: "old", ContextWindow: 2048}}
	reset(seed, time.Now().Add(-dynamicModelsTTL-time.Minute))
	var calls atomic.Int32
	up := newFakeUpstream(t, func(string) (int, string, bool) { calls.Add(1); return 500, "temporary failure", false })
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "test", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up})
	if got := h.fetchDynamicModels(); len(got) != 1 || got[0].ID != "old" || got[0].ContextWindow != 2048 {
		t.Fatalf("first failure: %+v", got)
	}
	n := calls.Load()
	if got := h.fetchDynamicModels(); len(got) != 1 || n == 0 || calls.Load() != n {
		t.Fatalf("cooldown: %v calls=%d/%d", got, n, calls.Load())
	}
	if cachedModelsSnapshot() != nil {
		t.Fatal("stale directory used for request hints")
	}
	dynamicModelsCache.Lock()
	dynamicModelsCache.fetched = time.Now().Add(-modelsMaxAge - time.Second)
	dynamicModelsCache.Unlock()
	if got := h.fetchDynamicModels(); len(got) != 0 || calls.Load() != n {
		t.Fatalf("snapshot exceeded max age: %v", got)
	}
	reset(seed, time.Now())
	p.SetMaxInFlight(1)
	if !p.Acquire("u1") {
		t.Fatal("expected one available slot")
	}
	for _, age := range []time.Duration{time.Minute, dynamicModelsTTL + time.Minute, modelsMaxAge + time.Minute} {
		reset(seed, time.Now().Add(-age))
		want := 1
		if age >= modelsMaxAge {
			want = 0
		}
		if got := h.fetchDynamicModels(); len(got) != want || calls.Load() != n {
			t.Fatalf("busy pool with snapshot age %v: %v, probes=%d", age, got, calls.Load())
		}
	}
	p.Release("u1")
	reset(seed, time.Now())
	p.Disable("u1", "test")
	if got := h.fetchDynamicModels(); len(got) != 0 {
		t.Fatalf("disabled account advertised models: %v", got)
	}
}

func TestLogicalFailureAfterWireSuccess(t *testing.T) {
	for _, tc := range []struct {
		status  int
		outcome string
		ok      bool
	}{
		{503, "", false}, {502, reqlog.OutcomeStreamError, false}, {200, reqlog.OutcomeInterrupted, false}, {200, reqlog.OutcomeSuccess, true},
	} {
		tr := requestTrace{start: time.Now(), stat: &chatStat{status: tc.status, outcome: tc.outcome}}
		ev := tr.event(200)
		if ev.Status != tc.status || ev.OK != tc.ok {
			t.Fatalf("bad event %+v", ev)
		}
	}
}

func TestChatTerminalResults(t *testing.T) {
	const broken = `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"save","arguments":"{"}}]}}]}

data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}],"usage":{"completion_tokens":3,"total_tokens":8}}

data: [DONE]

`
	const partial = `data: {"choices":[{"index":0,"delta":{"content":"part"}}]}

`
	type scenario struct {
		name              string
		stream            bool
		sse, reason, want string
	}
	cases := []scenario{
		{"partial_tool_with_usage", true, broken, "tool_calls", reqlog.OutcomeInterrupted},
		{"eof_without_terminal", true, partial, "", reqlog.OutcomeInterrupted},
		{"valid_tool", true, strings.Replace(broken, `"arguments":"{"`, `"arguments":"{}"`, 1), "tool_calls", reqlog.OutcomeSuccess},
	}
	for _, stream := range []bool{false, true} {
		for _, reason := range []string{"stop", "length", "abort", "aborted", "network_error", "error"} {
			want := reqlog.OutcomeStreamError
			if reason == "stop" || reason == "length" {
				want = reqlog.OutcomeSuccess
			}
			cases = append(cases, scenario{fmt.Sprintf("%s_stream_%t", reason, stream), stream, sseWithFinishReason(reason), reason, want})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := newFakeUpstream(t, func(string) (int, string, bool) { return 200, tc.sse, true })
			p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "test", ExpiresAt: 9999999999})
			rl := reqlog.New(reqlog.Config{})
			defer rl.Close()
			h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: rl})
			req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"glm-5.2","stream":%t,"messages":[{"role":"user","content":"hi"}]}`, tc.stream)))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			rows := rl.Snapshot().Recent
			if rec.Code != 200 || len(rows) != 1 {
				t.Fatalf("unexpected result %d rows=%d", rec.Code, len(rows))
			}
			ev := rows[0]
			if ev.Outcome != tc.want || ev.FinishReason != tc.reason || ev.OK != (tc.want == reqlog.OutcomeSuccess) || ev.RequestID == "" || ev.RequestID != rec.Header().Get("X-Request-Id") {
				t.Fatalf("got %+v want %s reason %q", ev, tc.want, tc.reason)
			}
			if tc.stream && strings.Count(rec.Body.String(), "data: [DONE]") != 1 {
				t.Fatal("bad terminal count")
			}
			st, _ := p.Status("u1")
			if st.Disabled || st.Cooling || st.ConsecutiveFails != 0 {
				t.Fatal("unexpected account penalty")
			}
		})
	}
}
