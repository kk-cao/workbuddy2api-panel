package server

import (
	"fmt"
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
)

// All inputs and tool calls are synthetic. No executor is connected.
func guardedTestHandler(t *testing.T, n int, respond func(int) (int, string, bool)) (*Handler, *atomic.Int32) {
	t.Helper()
	count := new(atomic.Int32)
	up := newFakeUpstream(t, func(string) (int, string, bool) { return respond(int(count.Add(1))) })
	up.GlobalEnabled = true
	p := testPoolWith()
	t.Cleanup(p.Close)
	for _, realm := range []string{"cn", "global"} {
		for i := 0; i < n; i++ {
			domain := "www.codebuddy.cn"
			if realm == "global" {
				domain = "www.workbuddy.ai"
			}
			a := &auth.Auth{Domain: domain, UID: fmt.Sprintf("%s-%d", realm, i), AccessToken: "fixture", ExpiresAt: 9999999999}
			a.BackfillRealm()
			p.Add(a)
			p.SetCredits(a.UID, 1000, 0)
		}
	}
	recorder := reqlog.New(reqlog.Config{})
	t.Cleanup(recorder.Close)
	return NewHandler(Config{Pool: p, RequestLog: recorder, Upstream: up, MaxRotate: n, GlobalEnabled: true, PromptMode: "passthrough"}), count
}

func protectedChat(h *Handler, model, identity string, stream bool, history string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"%s","stream":%t,"messages":[{"role":"user","content":"hello"}%s]}`, model, stream, history)))
	if identity != "" {
		req.Header.Set("Idempotency-Key", identity)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

const receiptHistory = `,{"role":"assistant","tool_calls":[{"id":"call-981","type":"function","function":{"name":"write","arguments":"{\"n\": 1}"}}]},{"role":"tool","tool_call_id":"call-981","content":"done"}`
const receiptStream = `data: {"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call-981","type":"function","function":{"name":"write","arguments":"{\"n\":"}}]}}]}

data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"total_tokens":4,"credit":0.2}}

data: [DONE]

`

func TestCompletedToolReplayIsolation(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, stream := range []bool{true, false} {
			for _, tc := range []struct {
				name, history, sse string
				block              bool
			}{
				{"same_acked_call", receiptHistory, receiptStream, true},
				{"different_args", receiptHistory, strings.Replace(receiptStream, `"1}"`, `"2}"`, 1), false},
				{"different_id", receiptHistory, strings.ReplaceAll(receiptStream, "call-981", "call-982"), false},
				{"different_function", receiptHistory, strings.Replace(receiptStream, `"write"`, `"other"`, 1), false},
				{"new_turn", receiptHistory + `,{"role":"user","content":"do this again"}`, receiptStream, false},
				{"no_receipt", "", receiptStream, false},
			} {
				t.Run(fmt.Sprintf("%s/%t/%s", realm, stream, tc.name), func(t *testing.T) {
					h, calls := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, tc.sse, true })
					rec := protectedChat(h, realm+":glm-5.2", "", stream, tc.history)
					b := rec.Body.String()
					if calls.Load() != 1 {
						t.Fatal("replayed upstream", calls.Load())
					}
					if tc.block {
						if !strings.Contains(b, "tool_replay_blocked") || strings.Contains(b, `"arguments"`) || strings.Contains(b, "call-981") {
							t.Fatalf("duplicate leaked: %d %s", rec.Code, b)
						}
						if rec.Code != 409 && (!stream || rec.Code != 200 || strings.Count(b, "data: [DONE]") != 1) {
							t.Fatal("missing conflict or stream error")
						}
					} else if rec.Code != 200 || !strings.Contains(b, `"arguments"`) || strings.Contains(b, "tool_replay_blocked") {
						t.Fatalf("valid tool lost: %d %s", rec.Code, b)
					}
					if st, _ := h.cfg.Pool.Status(realm + "-0"); st.InFlight != 0 || st.Cooling || st.Disabled {
						t.Fatal("leaked lease or penalized account")
					}
				})
			}
		}
	}
}
func TestToolTicketAndDistinctRequests(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, stream := range []bool{true, false} {
			h, calls := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, receiptStream, true })
			call := func(id, history string) *httptest.ResponseRecorder {
				return protectedChat(h, realm+":glm-5.2", id, stream, history)
			}
			if call("x", "").Code != 200 {
				t.Fatal("first failed")
			}
			blocked := call("x", "")
			if blocked.Code != 409 || calls.Load() != 1 || blocked.Header().Get("X-Should-Retry") != "false" || !strings.Contains(blocked.Body.String(), "tool_replay_blocked") {
				t.Fatal("duplicate allowed", blocked.Code, calls.Load())
			}
			if call("y", "").Code != 200 || call("x", `,{"role":"user","content":"another"}`).Code != 200 || calls.Load() != 3 {
				t.Fatal("independent call blocked")
			}
		}
	}
}

func TestDispatchWindowAndConcurrentAdmission(t *testing.T) {
	var d dispatchState
	now := time.Now()
	headers := http.Header{"X-Conversation-Request-Id": {"test-id"}}
	body := []byte("fixture")
	var won atomic.Int32
	var wg sync.WaitGroup
	var first requestTicket
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticket, err := d.begin(headers, body, now)
			if err == nil {
				if won.Add(1) == 1 {
					first = ticket
				}
			} else if err.code != "request_in_progress" {
				t.Error(err.code)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatal("multiple simultaneous requests")
	}
	first.finish(&chatStat{attempts: 3, status: 503}, false, now)
	next, err := d.begin(headers, body, now)
	if err != nil || next.used != 3 {
		t.Fatal("failed attempts lost")
	}
	next.finish(&chatStat{attempts: 2, status: 503}, false, now)
	if _, err = d.begin(headers, body, now); err == nil || err.code != "retry_budget_exhausted" {
		t.Fatal("unlimited retries")
	}
	retry, err := d.begin(headers, body, now.Add(retryWindow))
	if err != nil || retry.used != 0 {
		t.Fatal("budget never reopened")
	}
	retry.finish(&chatStat{}, true, now.Add(retryWindow))
	if _, err = d.begin(headers, body, now.Add(retryWindow+toolReplayWindow)); err != nil {
		t.Fatal("tool guard never expired")
	}
}
func TestModelPauseIsolation(t *testing.T) {
	var d dispatchState
	now := time.Now()
	for i := 0; i < 3; i++ {
		d.loadFailure("cn", "A", 429, 0, now)
	}
	d.success("cn", "A", now)
	if d.paused("cn", "a", now) == nil || d.paused("global", "A", now) != nil || d.paused("cn", "B", now) != nil {
		t.Fatal("incorrect cooldown scope")
	}
	if d.paused("cn", "a", now.Add(21*time.Second)) != nil {
		t.Fatal("pause never ended")
	}
	d.loadFailure("cn", "A", 503, 0, now.Add(time.Minute))
	d.loadFailure("cn", "A", 503, 0, now.Add(time.Minute))
	d.success("cn", "A", now.Add(time.Minute))
	d.loadFailure("cn", "A", 503, 0, now.Add(time.Minute))
	if d.paused("cn", "A", now.Add(time.Minute)) != nil {
		t.Fatal("healthy response did not clear streak")
	}
}
func TestDispatchMaxAttempts(t *testing.T) {
	old := rotateBackoffBase
	rotateBackoffBase = 0
	t.Cleanup(func() { rotateBackoffBase = old })
	for _, realm := range []string{"cn", "global"} {
		h, calls := guardedTestHandler(t, 8, func(int) (int, string, bool) { return 500, `{"msg":"server unavailable"}`, false })
		got := protectedChat(h, realm+":glm-5.2", "test-attempts", true, "")
		if got.Code != 503 || calls.Load() != maxChatAttempts {
			t.Fatalf("status %d attempts %d", got.Code, calls.Load())
		}
		got = protectedChat(h, realm+":glm-5.2", "test-attempts", true, "")
		if got.Code != 429 || calls.Load() != maxChatAttempts || got.Header().Get("Retry-After") == "" {
			t.Fatal("repeated request was dispatched")
		}
	}
}

func TestHeldToolDoesNotLockRetry(t *testing.T) {
	const partial = `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"write","arguments":"{"}}]}}]}

`
	h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
		if n == 1 {
			return 200, partial, true
		}
		return 200, sseOK, true
	})
	first := protectedChat(h, "cn:glm-5.2", "interrupted", true, receiptHistory)
	if strings.Contains(first.Body.String(), `"arguments"`) || !strings.Contains(first.Body.String(), "upstream_stream_interrupted") {
		t.Fatal("incomplete operation escaped", first.Body.String())
	}
	next := protectedChat(h, "cn:glm-5.2", "interrupted", true, receiptHistory)
	if calls.Load() != 2 || next.Code != 200 || !strings.Contains(next.Body.String(), "你好") {
		t.Fatal("unseen tool blocked retry", next.Code, next.Body.String())
	}
}

func TestEmbeddedOverloadIsolation(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, stream := range []bool{true, false} {
			for _, tc := range []struct {
				code    int
				message string
				count   int
				status  int
			}{
				{6020, "queue.waiting.title", 1, 503}, {6021, "queue.full.title", 3, 503}, {6004, "rate limit exceeded", 3, 429},
			} {
				t.Run(fmt.Sprintf("%s/%t/%d", realm, stream, tc.code), func(t *testing.T) {
					extra := ""
					if tc.code == 6020 {
						extra = `,"data":{"retry_after":125}`
					}
					sse := fmt.Sprintf("data: {\"error\":{\"code\":%d,\"message\":%q%s}}\n\ndata: [DONE]\n\n", tc.code, tc.message, extra)
					h, calls := guardedTestHandler(t, 5, func(int) (int, string, bool) { return 200, sse, true })
					for j := 0; j < tc.count; j++ {
						got := protectedChat(h, realm+":glm-5.2", "", stream, "")
						if !strings.Contains(got.Body.String(), "error") || (!stream && got.Code != tc.status) {
							t.Fatal("embedded error lost", got.Code, got.Body.String())
						}
					}
					got := protectedChat(h, realm+":glm-5.2", "", stream, "")
					if got.Code != tc.status || calls.Load() != int32(tc.count) || !strings.Contains(got.Body.String(), "upstream_cooldown") {
						t.Fatalf("model not paused after %d events: calls %d, status %d %s", tc.count, calls.Load(), got.Code, got.Body)
					}
					if tc.code == 6020 && got.Header().Get("Retry-After") != "125" {
						t.Fatal("wait not propagated")
					}
					if h.dispatch.paused(otherRealm(realm), "glm-5.2", time.Now()) != nil || h.dispatch.paused(realm, "other", time.Now()) != nil {
						t.Fatal("pause leaked to unrelated routes")
					}
				})
			}
		}
	}
}
func TestLongerCooldownWins(t *testing.T) {
	var d dispatchState
	now := time.Now()
	for _, delay := range []time.Duration{20, 125, 10} {
		d.loadFailure("global", "demo", 503, delay*time.Second, now)
	}
	if paused := d.paused("global", "demo", now); paused == nil || paused.wait != 125*time.Second {
		t.Fatal("longer deadline lost", paused)
	}
}

func TestGatewayLoopbackToolAndCooldown(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			var hits atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer r.Body.Close()
				_, _ = io.Copy(io.Discard, r.Body)
				switch hits.Add(1) {
				case 1:
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, receiptStream)
				case 2:
					w.Header().Set("Retry-After", "125")
					http.Error(w, "maintenance", 503)
				default:
					t.Error("unexpected extra dispatch")
					http.Error(w, "unexpected", 500)
				}
			}))
			defer backend.Close()
			h, _ := guardedTestHandler(t, 2, func(int) (int, string, bool) { panic("unused") })
			h.cfg.Upstream.HTTP = backend.Client()
			h.cfg.Upstream.ChatBaseCN = backend.URL
			h.cfg.Upstream.ChatBaseGlobal = backend.URL
			h.cfg.Upstream.IdleTimeout = 2 * time.Second
			h.cfg.Upstream.HeaderTimeout = 2 * time.Second
			defer h.cfg.Upstream.CloseIdleConnections()
			gateway := httptest.NewServer(h)
			defer gateway.Close()
			client := gateway.Client()
			client.Timeout = 3 * time.Second
			post := func(id, msg string) (int, string, http.Header) {
				body := fmt.Sprintf(`{"model":"%s:glm-5.2","stream":true,"messages":[{"role":"user","content":%q}]}`, realm, msg)
				req, err := http.NewRequest("POST", gateway.URL+"/v1/chat/completions", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Conversation-Request-ID", id)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				return resp.StatusCode, string(b), resp.Header
			}
			if status, b, _ := post("turn-one", "sample"); status != 200 || !strings.Contains(b, "call-981") || strings.Count(b, "data: [DONE]") != 1 {
				t.Fatalf("tool: %d %s", status, b)
			}
			if status, b, _ := post("turn-one", "sample"); status != 409 || !strings.Contains(b, "tool_replay_blocked") {
				t.Fatalf("duplicate: %d %s", status, b)
			}
			if status, _, hdr := post("turn-two", "next"); status != 503 || hdr.Get("Retry-After") != "125" {
				t.Fatalf("maintenance: %d %s", status, hdr.Get("Retry-After"))
			}
			if status, b, _ := post("turn-three", "later"); status != 503 || !strings.Contains(b, "upstream_cooldown") || hits.Load() != 2 {
				t.Fatalf("cooldown: %d %d %s", status, hits.Load(), b)
			}
		})
	}
}
