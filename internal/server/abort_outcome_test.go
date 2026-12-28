package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func sseWithFinishReason(reason string) string {
	return "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hi\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"" + reason + "\"}]}\n\n" +
		"data: [DONE]\n\n"
}

func TestStreamFinishReasonAbortOutcome(t *testing.T) {
	cases := []struct {
		name         string
		reason       string
		cancelClient bool
		wantOutcome  string
	}{
		{"abort_active", "abort", false, reqlog.OutcomeStreamError},
		{"aborted_active", "aborted", false, reqlog.OutcomeStreamError},
		{"abort_canceled", "abort", true, reqlog.OutcomeInterrupted},
		{"stop_ok", "stop", false, reqlog.OutcomeSuccess},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawSSE := sseWithFinishReason(tc.reason)
			p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999})
			rl := reqlog.New(reqlog.Config{})
			defer rl.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			up := &upstream.Client{
				HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if tc.cancelClient {
						cancel()
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
						Body:       io.NopCloser(strings.NewReader(rawSSE)),
					}, nil
				})},
				ChatBaseCN:    "https://fake.example",
				BillingBaseCN: "https://fake.example",
			}
			h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: rl})
			req := httptest.NewRequest("POST", "/v1/chat/completions",
				strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`)).WithContext(ctx)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d want 200 body=%s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"finish_reason":"`+tc.reason+`"`) {
				t.Fatalf("stream bytes altered: %s", rec.Body.String())
			}
			snap := rl.Snapshot()
			if len(snap.Recent) != 1 {
				t.Fatalf("recent len=%d want 1", len(snap.Recent))
			}
			ev := snap.Recent[0]
			if ev.Outcome != tc.wantOutcome || ev.FinishReason != tc.reason {
				t.Fatalf("event=%+v want outcome=%s finish_reason=%s", ev, tc.wantOutcome, tc.reason)
			}
			st, _ := p.Status("u1")
			if st.Cooling || st.Disabled || st.ErrTotal != 0 || st.ConsecutiveFails != 0 {
				t.Fatalf("abort should not penalize account: %+v", st)
			}
		})
	}
}

func TestModelPoolLimit14024AlwaysPerModel(t *testing.T) {
	t.Run("without_reset_time", func(t *testing.T) {
		p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999})
		h := NewHandler(Config{Pool: p, Upstream: upstream.New(), SoftCooldown: 2 * time.Minute})
		body := `{"code":14024,"msg":"model pool usage limit reached"}`
		h.applyErrorPolicy(h.cfg.Pool.LoginAttempt(h.cfg.Pool.AuthByUID("u1")), upstream.ErrSoftRate, body, "glm-5.2", &upstream.Error{Kind: upstream.ErrSoftRate, Status: 429, Msg: body})

		st, _ := p.Status("u1")
		if st.Cooling {
			t.Fatalf("14024 should not cool entire account: %+v", st)
		}
		if len(st.RateLimitedModels) != 1 || st.RateLimitedModels[0].Model != "glm-5.2" || st.RateLimitedModels[0].Reason != "14024 model pool limit" {
			t.Fatalf("expected model cooldown for glm-5.2, got %+v", st.RateLimitedModels)
		}
	})

	t.Run("with_reset_time", func(t *testing.T) {
		p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999})
		h := NewHandler(Config{Pool: p, Upstream: upstream.New(), SoftCooldown: 2 * time.Minute})
		future := time.Now().Add(30 * time.Minute).Format("2006-01-02 15:04:05")
		body := `{"code":14024,"msg":"model pool usage limit reached，将在 ` + future + ` 重置"}`
		h.applyErrorPolicy(h.cfg.Pool.LoginAttempt(h.cfg.Pool.AuthByUID("u1")), upstream.ErrSoftRate, body, "glm-5.2", &upstream.Error{Kind: upstream.ErrSoftRate, Status: 429, Msg: body})

		st, _ := p.Status("u1")
		if st.Cooling {
			t.Fatalf("14024 with reset should not cool entire account: %+v", st)
		}
		if len(st.RateLimitedModels) != 1 || st.RateLimitedModels[0].Model != "glm-5.2" || st.RateLimitedModels[0].Reason != "14024 model pool limit" {
			t.Fatalf("expected model cooldown for glm-5.2, got %+v", st.RateLimitedModels)
		}
	})
}

func TestModelParamInvalid11133RetriesSameAccountOnce(t *testing.T) {
	origWait := paramInvalidRetryWait
	paramInvalidRetryWait = 0
	t.Cleanup(func() { paramInvalidRetryWait = origWait })

	t.Run("succeeds_on_retry_keeps_sticky_and_maxrotate", func(t *testing.T) {
		p := testPoolWith(
			&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
			&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
		)
		sess := session.New(session.Config{TTL: time.Minute, Available: p.AvailableUIDs})
		sess.Bind("conv-1", "u1")

		var mu sync.Mutex
		var seenAuth []string
		up := newFakeUpstream(t, func(authz string) (int, string, bool) {
			mu.Lock()
			seenAuth = append(seenAuth, authz)
			n := len(seenAuth)
			mu.Unlock()
			if n == 1 {
				return http.StatusBadRequest, `{"code":11133,"msg":"model_param_invalid: transient"}`, false
			}
			return http.StatusOK, sseOK, true
		})

		h := NewHandler(Config{Pool: p, Upstream: up, Session: sess, MaxRotate: 1})
		rec := httptest.NewRecorder()
		body := `{"model":"glm-5.2","stream":false,"conversation_id":"conv-1","messages":[{"role":"user","content":"hi"}]}`
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body)))

		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d want 200 body=%s", rec.Code, rec.Body.String())
		}
		if len(seenAuth) != 2 || seenAuth[0] != "Bearer at1" || seenAuth[1] != "Bearer at1" {
			t.Fatalf("expected 2 attempts pinned to u1, got %v", seenAuth)
		}
		st, _ := p.Status("u1")
		if st.Cooling || st.ErrTotal != 0 || st.ConsecutiveFails != 0 {
			t.Fatalf("11133 retry must not penalize u1: %+v", st)
		}
		if uid, ok := sess.LookupForModel("conv-1", "glm-5.2"); !ok || uid != "u1" {
			t.Fatalf("sticky binding should remain u1, got uid=%q ok=%v", uid, ok)
		}
	})

	t.Run("fails_twice_returns_400_without_penalty", func(t *testing.T) {
		var calls atomic.Int32
		p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
		up := newFakeUpstream(t, func(authz string) (int, string, bool) {
			calls.Add(1)
			return http.StatusBadRequest, `{"code":11133,"msg":"model_param_invalid: persistent"}`, false
		})
		h := NewHandler(Config{Pool: p, Upstream: up, MaxRotate: 1})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","stream":false,"messages":[{"role":"user","content":"hi"}]}`)))

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want 400 body=%s", rec.Code, rec.Body.String())
		}
		if calls.Load() != 2 {
			t.Fatalf("calls=%d want 2 (initial + 1 retry)", calls.Load())
		}
		st, _ := p.Status("u1")
		if st.Cooling || st.ErrTotal != 0 || st.ConsecutiveFails != 0 {
			t.Fatalf("persistent 11133 must not penalize u1: %+v", st)
		}
	})
}

func TestOrphanMarkupReturns502WithoutPenalty(t *testing.T) {
	const orphanClose = "</\uFF5C\uFF5CDSML\uFF5C\uFF5C calls>"
	orphanJSON, _ := json.Marshal(orphanClose)
	orphanSSE := "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":" + string(orphanJSON) + "}}]}\n\n" +
		"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
		"data: [DONE]\n\n"

	for _, stream := range []bool{true, false} {
		name := "non_stream"
		wantOutcome := reqlog.OutcomeHTTPError
		if stream {
			name = "stream"
			wantOutcome = reqlog.OutcomeStreamError
		}
		t.Run(name, func(t *testing.T) {
			withChatLog(t)
			p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
			rl := reqlog.New(reqlog.Config{})
			defer rl.Close()
			up := newFakeUpstream(t, func(authz string) (int, string, bool) {
				return http.StatusOK, orphanSSE, true
			})
			h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: rl})
			streamStr := "false"
			if stream {
				streamStr = "true"
			}
			rec := httptest.NewRecorder()
			rowOut := captureStdout(t, func() {
				h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
					strings.NewReader(`{"model":"glm-5.2","stream":`+streamStr+`,"messages":[{"role":"user","content":"hi"}]}`)))
			})

			snap := rl.Snapshot()
			if len(snap.Recent) != 1 {
				t.Fatalf("recent len=%d want 1", len(snap.Recent))
			}
			ev := snap.Recent[0]
			if stream {
				if ev.Outcome != wantOutcome || ev.OK || !strings.Contains(rowOut, "| 502 |") || !strings.Contains(rec.Body.String(), `"upstream_parse"`) {
					t.Fatalf("stream event=%+v rowOut=%q body=%s want outcome=%s ok=false table=502 sse=upstream_parse", ev, rowOut, rec.Body.String(), wantOutcome)
				}
			} else {
				if rec.Code != http.StatusBadGateway || ev.Status != http.StatusBadGateway || ev.Outcome != wantOutcome || ev.OK {
					t.Fatalf("non-stream event=%+v http=%d body=%s want status=502 outcome=%s", ev, rec.Code, rec.Body.String(), wantOutcome)
				}
			}
			st, _ := p.Status("u1")
			if st.Cooling || st.Disabled || st.ErrTotal != 0 || st.ConsecutiveFails != 0 {
				t.Fatalf("orphan markup must not penalize account: %+v", st)
			}
		})
	}
}

func TestPolicyRefusalStopsBeforeSecondStream(t *testing.T) {
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	var calls atomic.Int32
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		if calls.Add(1) == 1 {
			return http.StatusBadRequest, `{"code":11128,"msg":"blocked by security policy"}`, false
		}
		return http.StatusOK, sseWithFinishReason("abort"), true
	})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough"})
	body := `{"model":"glm-5.2","stream":true,"messages":[{"role":"system","content":"First sentence. Second sentence."},{"role":"user","content":"hi"}]}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body)))
	if calls.Load() != 1 || rec.Code != 400 || rec.Header().Get("X-Should-Retry") != "false" {
		t.Fatalf("calls=%d status=%d retry=%q", calls.Load(), rec.Code, rec.Header().Get("X-Should-Retry"))
	}
}

func TestModelParamInvalid11133CancelWaitKeepsSticky(t *testing.T) {
	origWait := paramInvalidRetryWait
	paramInvalidRetryWait = 200 * time.Millisecond
	t.Cleanup(func() { paramInvalidRetryWait = origWait })

	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	sess := session.New(session.Config{TTL: time.Minute, Available: p.AvailableUIDs})
	sess.Bind("conv-cancel", "u1")
	rl := reqlog.New(reqlog.Config{})
	defer rl.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		calls.Add(1)
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		return http.StatusBadRequest, `{"code":11133,"msg":"model_param_invalid: transient"}`, false
	})

	h := NewHandler(Config{Pool: p, Upstream: up, Session: sess, RequestLog: rl, MaxRotate: 2})
	req := httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":false,"user":"conv-cancel","messages":[{"role":"user","content":"hi"}]}`)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1 (wait canceled)", calls.Load())
	}
	if uid, ok := sess.LookupForModel("conv-cancel", "glm-5.2"); !ok || uid != "u1" {
		t.Fatalf("cancel during 11133 wait must keep sticky u1, got uid=%q ok=%v", uid, ok)
	}
	snap := rl.Snapshot()
	if len(snap.Recent) != 1 || snap.Recent[0].Status != 499 || snap.Recent[0].Outcome != reqlog.OutcomeInterrupted {
		t.Fatalf("expected 499/interrupted event, got %+v", snap.Recent)
	}
}

func TestModelParamInvalid11133ReentryUnavailableReturnsOriginal400NoRotation(t *testing.T) {
	origWait := paramInvalidRetryWait
	paramInvalidRetryWait = 40 * time.Millisecond
	t.Cleanup(func() { paramInvalidRetryWait = origWait })

	p := testPoolWith(
		&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
	)
	p.SetCreditFloors(0, 100)
	p.NoteModelCost("u1", "glm-5.2", 2.0, 1000)
	p.NoteModelCost("u2", "glm-5.2", 2.0, 1000)
	p.SetCredits("u1", 150, 0)
	p.SetCredits("u2", 50, 0) // 首跳不可选，确保命中 u1

	var u1Calls, u2Calls atomic.Int32
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		if authz == "Bearer at2" {
			u2Calls.Add(1)
			return http.StatusOK, sseOK, true
		}
		u1Calls.Add(1)
		// 等待期间把 u1 压进软线区间并让 u2 恢复可用；若重入误换号则会打到 u2。
		p.SetCredits("u1", 60, 0)
		p.SetCredits("u2", 500, 0)
		return http.StatusBadRequest, `{"code":11133,"msg":"model_param_invalid: original-u1"}`, false
	})

	h := NewHandler(Config{Pool: p, Upstream: up, MaxRotate: 3})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":false,"messages":[{"role":"user","content":"hi"}]}`)))

	if u1Calls.Load() != 1 || u2Calls.Load() != 0 {
		t.Fatalf("expected no rotation (u1=1, u2=0), got u1=%d u2=%d", u1Calls.Load(), u2Calls.Load())
	}
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "original-u1") {
		t.Fatalf("expected original 11133 400, got status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHandlerBidirectionalRedactScopedPerRequest(t *testing.T) {
	upstream.SetRedact(true, []string{"SECRET_ALPHA_99"}, nil)
	t.Cleanup(func() { upstream.SetRedact(false, nil, nil) })

	var lastPlaceholder string
	var mu sync.Mutex
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			bodyStr := string(raw)
			if strings.Contains(bodyStr, "SECRET_ALPHA_99") {
				t.Errorf("outbound body leaked raw secret: %s", bodyStr)
			}
			var reqObj struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.Unmarshal(raw, &reqObj)
			var echoed string
			for _, m := range reqObj.Messages {
				if strings.Contains(m.Content, "{{") {
					echoed = m.Content
				}
			}
			mu.Lock()
			if echoed != "" {
				lastPlaceholder = echoed
			} else {
				echoed = lastPlaceholder
			}
			mu.Unlock()
			enc, _ := json.Marshal(echoed)
			sse := "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":" + string(enc) + "}}]}\n\n" +
				"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n"
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(sse)),
			}, nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}

	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up})

	// 1. 流式请求：出站脱敏，响应无损还原。
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"token=SECRET_ALPHA_99"}]}`)))
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "SECRET_ALPHA_99") {
		t.Fatalf("stream redact restore failed: code=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// 2. 非流式请求：同样无损还原。
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":false,"messages":[{"role":"user","content":"token=SECRET_ALPHA_99"}]}`)))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "SECRET_ALPHA_99") {
		t.Fatalf("sync redact restore failed: code=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// 3. 另一请求未携带该敏感词，上游回显上一个请求的占位符，绝不可跨请求还原明文！
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hello world"}]}`)))
	if rec3.Code != http.StatusOK || strings.Contains(rec3.Body.String(), "SECRET_ALPHA_99") {
		t.Fatalf("cross-request leak! rec3 body=%s", rec3.Body.String())
	}
}
