package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func captureStdLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	oldOut := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
	}()
	fn()
	return buf.String()
}

type failingReader struct {
	prefix []byte
	err    error
	sent   bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent && len(f.prefix) > 0 {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.err
}

func (f *failingReader) Close() error { return nil }

func TestChatStatsReaderToolCallsAndFinishReason(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{}\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"
	r := newChatStatsReaderSince(strings.NewReader(sse), time.Now())
	_, _ = io.Copy(io.Discard, r)
	if !r.SawToolCalls() {
		t.Fatal("SawToolCalls()=false want true")
	}
	if got := r.FinishReason(); got != "tool_calls" {
		t.Fatalf("FinishReason()=%q want tool_calls", got)
	}
	if r.HasUsage() {
		t.Fatal("HasUsage()=true want false")
	}

	emptyTC := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[]}}]}\n\ndata: [DONE]\n\n"
	r2 := newChatStatsReaderSince(strings.NewReader(emptyTC), time.Now())
	_, _ = io.Copy(io.Discard, r2)
	if r2.SawToolCalls() {
		t.Fatal("empty tool_calls array must not set SawToolCalls")
	}
}

func TestToolCallStreamMissingUsageMarksInterrupted(t *testing.T) {
	const toolSSE = "data: {\"id\":\"chatcmpl-tc1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"run_cmd\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}]}}]}\n\n" +
		"data: {\"id\":\"chatcmpl-tc1\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"

	up := newFakeUpstream(t, func(string) (int, string, bool) {
		return 200, toolSSE, true
	})
	uid := "toolacct1234567890"
	p := testPoolWith(&auth.Auth{UID: uid, Nickname: "工具号", AccessToken: "at1", ExpiresAt: 9999999999})
	reqLog := reqlog.New(reqlog.Config{})
	h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: reqLog})

	var rec *httptest.ResponseRecorder
	logs := captureStdLog(t, func() {
		rec = httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		h.ServeHTTP(rec, req)
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200, body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"tool_calls"`) || !strings.Contains(rec.Body.String(), "data: [DONE]") {
		t.Fatalf("outbound SSE altered unexpectedly: %s", rec.Body.String())
	}
	snap := reqLog.Snapshot()
	if len(snap.Recent) != 1 {
		t.Fatalf("recent=%+v", snap.Recent)
	}
	ev := snap.Recent[0]
	if ev.Outcome != reqlog.OutcomeInterrupted || ev.OK {
		t.Fatalf("event=%+v, want outcome=interrupted ok=false", ev)
	}
	if !strings.Contains(logs, "WARN:") || !strings.Contains(logs, "finish_reason=tool_calls") {
		t.Fatalf("expected WARN with finish_reason=tool_calls, got:\n%s", logs)
	}
	if strings.Contains(logs, uid) {
		t.Fatalf("full uid leaked in WARN log:\n%s", logs)
	}
	st, ok := p.Status(uid)
	if !ok || st.Cooling || st.Disabled || st.ErrTotal != 0 {
		t.Fatalf("account should not be penalized: %+v", st)
	}
}

func TestToolCallStreamIncludeUsageFalseNotMisclassified(t *testing.T) {
	const toolSSE = "data: {\"id\":\"chatcmpl-tc2\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"run_cmd\",\"arguments\":\"{}\"}}]}}]}\n\n" +
		"data: {\"id\":\"chatcmpl-tc2\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"

	up := newFakeUpstream(t, func(string) (int, string, bool) {
		return 200, toolSSE, true
	})
	p := testPoolWith(&auth.Auth{UID: "u-no-usage-opt", AccessToken: "at1", ExpiresAt: 9999999999})
	reqLog := reqlog.New(reqlog.Config{})
	h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: reqLog})

	logs := captureStdLog(t, func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","stream":true,"stream_options":{"include_usage":false},"messages":[{"role":"user","content":"hi"}]}`))
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d want 200", rec.Code)
		}
	})
	snap := reqLog.Snapshot()
	if len(snap.Recent) != 1 || snap.Recent[0].Outcome != reqlog.OutcomeSuccess || !snap.Recent[0].OK {
		t.Fatalf("event=%+v want success/ok when include_usage=false", snap.Recent)
	}
	if strings.Contains(logs, "tool-call stream ended before final usage frame") {
		t.Fatalf("unexpected tool-call missing usage WARN:\n%s", logs)
	}
}

func TestToolCallStreamWithUsageStaysSuccess(t *testing.T) {
	const toolSSEWithUsage = "data: {\"id\":\"chatcmpl-tc3\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"run_cmd\",\"arguments\":\"{}\"}}]}}]}\n\n" +
		"data: {\"id\":\"chatcmpl-tc3\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n" +
		"data: [DONE]\n\n"

	up := newFakeUpstream(t, func(string) (int, string, bool) {
		return 200, toolSSEWithUsage, true
	})
	p := testPoolWith(&auth.Auth{UID: "u-tc-usage", AccessToken: "at1", ExpiresAt: 9999999999})
	reqLog := reqlog.New(reqlog.Config{})
	h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: reqLog})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	snap := reqLog.Snapshot()
	if len(snap.Recent) != 1 || snap.Recent[0].Outcome != reqlog.OutcomeSuccess || !snap.Recent[0].OK {
		t.Fatalf("event=%+v want success/ok", snap.Recent)
	}
}

func TestEmptyModelFallsBackToAuto(t *testing.T) {
	cases := []struct {
		name      string
		reqBody   string
		wantModel string
	}{
		{name: "missing_model", reqBody: `{"stream":false,"messages":[{"role":"user","content":"hi"}]}`, wantModel: "auto"},
		{name: "empty_model", reqBody: `{"model":"","stream":false,"messages":[{"role":"user","content":"hi"}]}`, wantModel: "auto"},
		{name: "blank_model", reqBody: `{"model":"   ","stream":false,"messages":[{"role":"user","content":"hi"}]}`, wantModel: "auto"},
		{name: "explicit_model", reqBody: `{"model":"glm-5.2","stream":false,"messages":[{"role":"user","content":"hi"}]}`, wantModel: "glm-5.2"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotModel string
			up := &upstream.Client{
				HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					raw, _ := io.ReadAll(r.Body)
					var obj map[string]any
					if err := json.Unmarshal(raw, &obj); err != nil {
						t.Errorf("upstream body invalid json: %v", err)
					}
					gotModel, _ = obj["model"].(string)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
						Body:       io.NopCloser(strings.NewReader(sseOK)),
					}, nil
				})},
				ChatBaseCN:    "https://fake.example",
				BillingBaseCN: "https://fake.example",
			}
			p := testPoolWith(&auth.Auth{UID: "u-auto", AccessToken: "at1", ExpiresAt: 9999999999})
			reqLog := reqlog.New(reqlog.Config{})
			h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: reqLog})

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(tc.reqBody)))
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if gotModel != tc.wantModel {
				t.Fatalf("upstream model=%q want %q", gotModel, tc.wantModel)
			}
			snap := reqLog.Snapshot()
			if len(snap.Recent) != 1 || snap.Recent[0].Model != tc.wantModel {
				t.Fatalf("reqlog model=%+v want %q", snap.Recent, tc.wantModel)
			}
		})
	}
}

func TestMidFlightUpstreamAbortVsClientCancel(t *testing.T) {
	firstFrame := []byte("data: {\"id\":\"chatcmpl-mid\",\"object\":\"chat.completion.chunk\",\"created\":1753600000,\"model\":\"glm-5.2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello\"}}]}\n\n")

	t.Run("upstream_abort_502_stream_error_no_penalty", func(t *testing.T) {
		withChatLog(t)
		up := &upstream.Client{
			HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       &failingReader{prefix: firstFrame, err: io.ErrUnexpectedEOF},
				}, nil
			})},
			ChatBaseCN:    "https://fake.example",
			BillingBaseCN: "https://fake.example",
		}
		uid := "u-mid-abort"
		p := testPoolWith(&auth.Auth{UID: uid, AccessToken: "at1", ExpiresAt: 9999999999})
		reqLog := reqlog.New(reqlog.Config{})
		h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: reqLog})

		var logs string
		rowOut := captureStdout(t, func() {
			logs = captureStdLog(t, func() {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest("POST", "/v1/chat/completions",
					strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
				h.ServeHTTP(rec, req)
			})
		})
		snap := reqLog.Snapshot()
		if len(snap.Recent) != 1 {
			t.Fatalf("recent=%+v", snap.Recent)
		}
		ev := snap.Recent[0]
		if ev.Outcome != reqlog.OutcomeStreamError || ev.OK {
			t.Fatalf("event=%+v want outcome=stream_error ok=false", ev)
		}
		if !strings.Contains(rowOut, "| 502 |") {
			t.Fatalf("chat table row should record 502 status:\n%s", rowOut)
		}
		if !strings.Contains(logs, "WARN:") || !strings.Contains(logs, "aborted mid-flight") {
			t.Fatalf("expected WARN log for mid-flight abort, got:\n%s", logs)
		}
		st, ok := p.Status(uid)
		if !ok || st.Cooling || st.Disabled || st.ErrTotal != 0 || st.ConsecutiveFails != 0 || st.BreakerFails != 0 {
			t.Fatalf("account must not be penalized on mid-flight stream abort: %+v", st)
		}
	})

	t.Run("client_cancel_marks_interrupted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var once sync.Once
		up := &upstream.Client{
			HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body: io.NopCloser(readerFunc(func(p []byte) (int, error) {
						var n int
						once.Do(func() {
							n = copy(p, firstFrame)
						})
						if n > 0 {
							return n, nil
						}
						cancel()
						return 0, context.Canceled
					})),
				}, nil
			})},
			ChatBaseCN:    "https://fake.example",
			BillingBaseCN: "https://fake.example",
		}
		uid := "u-client-cancel"
		p := testPoolWith(&auth.Auth{UID: uid, AccessToken: "at1", ExpiresAt: 9999999999})
		reqLog := reqlog.New(reqlog.Config{})
		h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: reqLog})

		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","stream":true,"messages":[{"role":"user","content":"hi"}]}`)).WithContext(ctx)
		h.ServeHTTP(rec, req)

		snap := reqLog.Snapshot()
		if len(snap.Recent) != 1 || snap.Recent[0].Outcome != reqlog.OutcomeInterrupted || snap.Recent[0].OK {
			t.Fatalf("event=%+v want outcome=interrupted ok=false", snap.Recent)
		}
		st, ok := p.Status(uid)
		if !ok || st.Cooling || st.Disabled || st.ErrTotal != 0 {
			t.Fatalf("account should remain healthy on client cancel: %+v", st)
		}
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestPureInFlightFullReturns429PoolBusy(t *testing.T) {
	p := testPoolWith(
		&auth.Auth{UID: "cn-1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "cn-2", AccessToken: "at2", ExpiresAt: 9999999999},
		// 无关域禁用号不应干扰 CN 域纯在途占满判定。
		&auth.Auth{UID: "g-dead", Domain: "www.workbuddy.ai", AccessToken: "at3", ExpiresAt: 9999999999},
	)
	p.Disable("g-dead", "unrelated realm dead")
	p.SetMaxInFlight(1)
	if !p.Acquire("cn-1") || !p.Acquire("cn-2") {
		t.Fatal("failed to acquire in-flight slots")
	}
	defer p.Release("cn-1")
	defer p.Release("cn-2")

	h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
	var rec *httptest.ResponseRecorder
	logs := captureStdLog(t, func() {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d want 429, body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After=%q want 5", got)
	}
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("invalid json response: %v body=%s", err, rec.Body.String())
	}
	if errResp.Error.Code != "pool_busy" {
		t.Fatalf("error.code=%q want pool_busy, body=%s", errResp.Error.Code, rec.Body.String())
	}
	if !strings.Contains(logs, "全池在途占满，账号本身没有故障") {
		t.Fatalf("expected pool_busy log message, got:\n%s", logs)
	}
}

func TestPureInFlightFullIgnoresAuditOnlyAndRespectsClientCancel(t *testing.T) {
	t.Run("audit_only_rate_limit_does_not_mask_pool_busy", func(t *testing.T) {
		p := testPoolWith(&auth.Auth{UID: "u-audit", AccessToken: "at1", ExpiresAt: 9999999999})
		// 写入仅用于展示的 AuditOnly 限流项（不参与路由拦截），随后账号健康且占满在途。
		p.RecordModelRateLimitAudit("u-audit", "glm-5.2", modelRateLimitAuditReason)
		p.SetMaxInFlight(1)
		if !p.Acquire("u-audit") {
			t.Fatal("failed to acquire slot")
		}
		defer p.Release("u-audit")

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status=%d want 429 (AuditOnly must not block pool_busy), body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Retry-After"); got != "5" {
			t.Fatalf("Retry-After=%q want 5", got)
		}
		if !strings.Contains(rec.Body.String(), `"pool_busy"`) {
			t.Fatalf("want pool_busy, body=%s", rec.Body.String())
		}
	})

	t.Run("client_cancel_does_not_report_pool_busy", func(t *testing.T) {
		p := testPoolWith(&auth.Auth{UID: "u-cancel", AccessToken: "at1", ExpiresAt: 9999999999})
		p.SetMaxInFlight(1)
		if !p.Acquire("u-cancel") {
			t.Fatal("failed to acquire slot")
		}
		defer p.Release("u-cancel")

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		var rec *httptest.ResponseRecorder
		logs := captureStdLog(t, func() {
			rec = httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/v1/chat/completions",
				strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)).WithContext(ctx)
			h.ServeHTTP(rec, req)
		})
		if rec.Code == http.StatusTooManyRequests || strings.Contains(rec.Body.String(), `"pool_busy"`) {
			t.Fatalf("cancelled client must not be reported as 429 pool_busy: status=%d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Retry-After"); got != "" {
			t.Fatalf("Retry-After=%q want empty on client cancel", got)
		}
		if strings.Contains(logs, "全池在途占满，账号本身没有故障") {
			t.Fatalf("unexpected pool_busy WARN on client cancel:\n%s", logs)
		}
	})
}

func TestMixedBlockingReasonsStay503NoHealthyAccount(t *testing.T) {
	t.Run("in_flight_plus_cooling", func(t *testing.T) {
		p := testPoolWith(
			&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
			&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
		)
		p.SetMaxInFlight(1)
		p.Acquire("u1")
		defer p.Release("u1")
		p.Cooldown("u2", pool.CoolHard, time.Hour, "余额不足")

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d want 503, body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"no_healthy_account"`) {
			t.Fatalf("want no_healthy_account, body=%s", rec.Body.String())
		}
		if got := rec.Header().Get("Retry-After"); got != "" {
			t.Fatalf("Retry-After=%q want empty", got)
		}
	})

	t.Run("in_flight_plus_disabled", func(t *testing.T) {
		p := testPoolWith(
			&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
			&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
		)
		p.SetMaxInFlight(1)
		p.Acquire("u1")
		defer p.Release("u1")
		p.Disable("u2", "session dead")

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"no_healthy_account"`) {
			t.Fatalf("status=%d body=%s want 503 no_healthy_account", rec.Code, rec.Body.String())
		}
	})

	t.Run("in_flight_plus_paused", func(t *testing.T) {
		p := testPoolWith(
			&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
			&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
		)
		p.SetMaxInFlight(1)
		p.Acquire("u1")
		defer p.Release("u1")
		p.Pause("u2")

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"no_healthy_account"`) {
			t.Fatalf("status=%d body=%s want 503 no_healthy_account", rec.Code, rec.Body.String())
		}
	})

	t.Run("in_flight_plus_credit_floor", func(t *testing.T) {
		p := testPoolWith(&auth.Auth{UID: "poor", AccessToken: "at1", ExpiresAt: 9999999999})
		p.SetCreditFloor(100)
		p.SetCredits("poor", 20, 0)
		p.NoteModelCost("poor", "paid-model", 2.0, 1000)
		p.SetMaxInFlight(1)
		p.Acquire("poor")
		defer p.Release("poor")

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"paid-model","messages":[{"role":"user","content":"hi"}]}`)))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"no_healthy_account"`) {
			t.Fatalf("status=%d body=%s want 503 no_healthy_account", rec.Code, rec.Body.String())
		}
	})

	t.Run("in_flight_plus_partial_model_cooldown", func(t *testing.T) {
		p := testPoolWith(
			&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
			&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
		)
		p.SetMaxInFlight(1)
		p.Acquire("u1")
		p.Acquire("u2")
		defer p.Release("u1")
		defer p.Release("u2")
		p.CooldownSoftForModel("u2", time.Minute, time.Now().Add(time.Hour), "glm-5.2", "6004 model rate limit")

		h := NewHandler(Config{Pool: p, Upstream: upstream.New()})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"no_healthy_account"`) {
			t.Fatalf("status=%d body=%s want 503 no_healthy_account", rec.Code, rec.Body.String())
		}
	})
}

func TestPreRefreshRenewDeadLogsRefreshDeadKind(t *testing.T) {
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "refresh") || strings.Contains(r.URL.Path, "token") {
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"code":12153,"msg":"refresh token revoked"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(sseOK)),
			}, nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}

	// ExpiresAt 距今 2 分钟：小于 RefreshSkew(10m) 触发 pre-refresh，但未过期满足 SessionDeadButUsable。
	acct := &auth.Auth{
		UID:          "u-renew-dead",
		Nickname:     "续期失效号",
		AccessToken:  "at-still-valid",
		RefreshToken: "rt-revoked",
		ExpiresAt:    time.Now().Add(2 * time.Minute).Unix(),
	}
	p := testPoolWith(acct)
	h := NewHandler(Config{
		Pool:        p,
		Upstream:    up,
		RefreshSkew: 10 * time.Minute,
	})

	var rec *httptest.ResponseRecorder
	logs := captureStdLog(t, func() {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","stream":false,"messages":[{"role":"user","content":"hi"}]}`)))
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 (fallback to valid AT), body=%s", rec.Code, rec.Body.String())
	}
	st, ok := p.Status(acct.UID)
	if !ok || !st.RenewDead {
		t.Fatalf("expected account marked RenewDead=true, got %+v", st)
	}
	if !strings.Contains(logs, "reason=revoked") {
		t.Fatalf("expected pre-refresh log to contain reason=revoked, got:\n%s", logs)
	}
}

func TestUsageRequestedHelper(t *testing.T) {
	if !usageRequested([]byte(`{"model":"m","stream":true}`)) {
		t.Error("default should be true")
	}
	if !usageRequested([]byte(`{"stream_options":{}}`)) {
		t.Error("missing include_usage should be true")
	}
	if !usageRequested([]byte(`{"stream_options":{"include_usage":true}}`)) {
		t.Error("include_usage=true should be true")
	}
	if usageRequested([]byte(`{"stream_options":{"include_usage":false}}`)) {
		t.Error("include_usage=false should be false")
	}
	if !usageRequested([]byte(`not json`)) {
		t.Error("invalid json should default to true")
	}
}
