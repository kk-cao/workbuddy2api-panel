package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
)

func TestHonorUpstreamWait(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			name, body, ms, want string
			upStatus, status     int
		}{
			{"queue_long", `{"code":6020,"msg":"queue.waiting.title","data":{"retry_after":125}}`, "", "125", 429, 503},
			{"queue_no_hint", `{"code":6021,"msg":"queue.full.title"}`, "", "", 429, 503},
			{"throttled", `{"error":{"message":"rate limit exceeded"}}`, "1201", "2", 429, 429},
			{"maintenance", "maintenance", "125000", "125", 503, 503},
		} {
			t.Run(realm+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				up := newFakeUpstream(t, func(string) (int, string, bool) { calls.Add(1); return tc.upStatus, tc.body, false })
				if tc.ms != "" {
					setQueueWaitHint(up, tc.ms)
				}
				up.GlobalEnabled = true
				domain := "www.codebuddy.cn"
				if realm == "global" {
					domain = "www.workbuddy.ai"
				}
				p := testPoolWith(&auth.Auth{UID: "q1", Domain: domain, AccessToken: "test", ExpiresAt: 9999999999}, &auth.Auth{UID: "q2", Domain: domain, AccessToken: "test", ExpiresAt: 9999999999})
				defer p.Close()
				h := NewHandler(Config{Pool: p, Upstream: up, MaxRotate: 3, GlobalEnabled: true})
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"%s:glm-5.2","messages":[{"role":"user","content":"hello"}]}`, realm))).WithContext(ctx)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if calls.Load() != 1 || rec.Code != tc.status || rec.Header().Get("Retry-After") != tc.want {
					t.Fatalf("calls=%d status=%d retry=%q body=%s", calls.Load(), rec.Code, rec.Header().Get("Retry-After"), rec.Body)
				}
				for _, uid := range []string{"q1", "q2"} {
					if st, _ := p.Status(uid); st.InFlight != 0 || st.Disabled {
						t.Fatal("leaked lease or disabled account")
					}
				}
			})
		}
	}
}

func TestQueueWaitCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, 1)
	var calls atomic.Int32
	up := newFakeUpstream(t, func(string) (int, string, bool) {
		if calls.Add(1) == 1 {
			started <- struct{}{}
		}
		return 429, `{"code":6020,"msg":"queue.waiting.title","data":{"retry_after":5}}`, false
	})
	p := testPoolWith(&auth.Auth{UID: "q1", AccessToken: "test", ExpiresAt: 9999999999})
	defer p.Close()
	r := reqlog.New(reqlog.Config{})
	defer r.Close()
	h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: r})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"test"}]}`)).WithContext(ctx)
	done := make(chan struct{})
	go func() { defer close(done); h.ServeHTTP(rec, req) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no upstream attempt")
	}
	deadline := time.Now().Add(time.Second)
	for {
		st, _ := p.Status("q1")
		if st.InFlight == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot held while waiting")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wait did not stop")
	}
	if rec.Code != 499 || calls.Load() != 1 || r.Diagnostics(time.Hour).Problems["cancelled"] != 1 {
		t.Fatal("cancel misclassified", rec.Code, calls.Load())
	}
	if st, _ := p.Status("q1"); st.InFlight != 0 || st.Cooling || st.Disabled {
		t.Fatal("queue wait penalized the account")
	}
}
