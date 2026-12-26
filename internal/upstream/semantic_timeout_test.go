package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChatPolicySignals(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		header  http.Header
		stop    bool
		seconds float64
	}{
		{`{"error":{"error":{"data":{"retry_policy":{"retry":" false ","retry_after":"125.25"}}}}}`, nil, true, 125.25},
		{`{"retry_policy":{"retry":false},"error":{"retry_policy":{"retry":true}}}`, nil, true, 0},
		{`{"msg":"retry: false","metadata":{"retry_policy":{"retry":false}}}`, nil, false, 0},
		{`{"data":{"retry_after":125}}`, http.Header{"Retry-After": {"1"}}, false, 125},
		{`{"retry_policy":{"retry_after":"12"}}`, http.Header{"Retry-After": {"10800"}}, false, 10800},
		{`{}`, http.Header{"X-Should-Retry": {"false"}, "Retry-After-Ms": {"1250"}}, true, 1.25},
	} {
		var e Error
		e.readChatPolicy(tc.header, []byte(tc.raw))
		if e.NoRetry != tc.stop || e.RetryAfter != time.Duration(tc.seconds*float64(time.Second)) {
			t.Fatal("policy mismatch", tc.raw, e.NoRetry, e.RetryAfter)
		}
	}
}

const textDelta = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"text\"}}]}\n\n"
const finalDelta = "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"
const reasoningDelta = "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"thinking\"}}]}\n\n"

// A real blocking pipe remains open and keeps sending SSE comments after
// the supplied frames. The downstream deadline is only a test fail-safe.
func liveFixture(t *testing.T, prefix string, periodic string, first, idle, tail time.Duration) *idleMonitoringBody {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	rd, wr := io.Pipe()
	m := monitorBody(rd, idle, cancel).(*idleMonitoringBody)
	m.firstLimit = first
	m.tailLimit = tail
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer wr.Close()
		if prefix != "" {
			if _, err := io.WriteString(wr, prefix); err != nil {
				return
			}
		}
		tick := time.NewTicker(12 * time.Millisecond)
		defer tick.Stop()
		for i := 0; ; i++ {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				frame := ": ping\n\n"
				if periodic != "" {
					frame = periodic
					if i == 14 {
						frame = finalDelta + "data: [DONE]\n\n"
					}
				}
				if _, err := io.WriteString(wr, frame); err != nil {
					return
				}
				if periodic != "" && i == 14 {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { _ = m.Close(); cancel(); <-done })
	return m
}
func TestHeartbeatDoesNotRenewProgress(t *testing.T) {
	for _, tc := range []struct{ label, prefix string }{
		{"comments", ""},
		{"role_only", "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n"},
		{"stalled_text", textDelta},
		{"stalled_tools", "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"test\",\"function\":{\"name\":\"write\",\"arguments\":\"{\"}}]}}]}\n\n"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			for _, stream := range []bool{true, false} {
				b := liveFixture(t, tc.prefix, "", 75*time.Millisecond, 115*time.Millisecond, 0)
				start := time.Now()
				var err error
				if stream {
					err = StreamHint(httptest.NewRecorder(), b, nil, WithStreamReport(&StreamReport{ExplicitErrors: true}))
				} else {
					_, err = AggregateChecked(b, nil, nil, nil)
				}
				if !errors.Is(err, ErrStreamIdle) || time.Since(start) > time.Second {
					t.Fatalf("stream %t idle not detected: %v %s", stream, err, time.Since(start))
				}
				_ = b.Close()
			}
		})
	}
}

func TestTailWaitKeepsCompletedAnswer(t *testing.T) {
	for _, stream := range []bool{true, false} {
		b := liveFixture(t, textDelta+finalDelta, "", time.Second, time.Second, 60*time.Millisecond)
		start := time.Now()
		if stream {
			w := httptest.NewRecorder()
			if err := StreamHint(w, b, nil, WithStreamReport(&StreamReport{ExplicitErrors: true})); err != nil || strings.Count(w.Body.String(), "[DONE]") != 1 || !strings.Contains(w.Body.String(), `"content":"text"`) || strings.Contains(w.Body.String(), `"error":`) {
				t.Fatalf("%v %s", err, w.Body)
			}
		} else {
			result, err := AggregateChecked(b, nil, nil, nil)
			if err != nil || result["usage"] != nil || result["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"] != "text" {
				t.Fatalf("bad answer: %v %v", err, result)
			}
		}
		if time.Since(start) > time.Second || time.Since(start) < 45*time.Millisecond {
			t.Fatal("incorrect tail wait", time.Since(start))
		}
		_ = b.Close()
	}
}
func TestSemanticActiveButLongReply(t *testing.T) {
	for _, frame := range []string{textDelta, reasoningDelta, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"a\"}}]}}]}\n\n"} {
		b := liveFixture(t, "", frame, 110*time.Millisecond, 110*time.Millisecond, 0)
		w := httptest.NewRecorder()
		if err := StreamHint(w, b, nil); err != nil || !strings.Contains(w.Body.String(), "[DONE]") {
			t.Fatal("active reply timed out", err)
		}
		_ = b.Close()
	}
}

func TestChatPolicyLateReset(t *testing.T) {
	e := Error{}
	e.readChatPolicy(http.Header{"X-Ratelimit-Reset": {fmt.Sprint(time.Now().Add(3 * time.Hour).UnixMilli())}}, nil)
	if e.RetryAfter < 3*time.Hour-time.Second || e.RetryAfter > 3*time.Hour {
		t.Fatal("lost server reset", e.RetryAfter)
	}
}
