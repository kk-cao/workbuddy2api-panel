package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicyStopsBeforeRetry(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			name        string
			status      int
			body, delay string
			want        int
		}{
			{"permission", 403, `{"code":11142,"msg":"Access denied"}`, "", 403},
			{"unknownDenied", 403, `{"message":"not authorized"}`, "", 403},
			{"nested", 429, `{"error":{"data":{"retry_policy":{"retry":"FALSE"}},"message":"rate limit"}}`, "", 429},
			{"bodyWait", 503, `{"data":{"retry_policy":{"retry":false,"retry_after":"125"}}}`, "125", 503},
			{"queueVeto", 429, `{"code":6020,"data":{"retry_after":1},"retry_policy":{"retry":false}}`, "1", 503},
			{"throttled", 429, `{"code":6006,"msg":"rate limited"}`, "", 429},
			{"topLevelNoRetry", 500, `{"retry":false}`, "", 500},
			{"noRetry", 500, `{"retry_policy":{"retry":false}}`, "", 500},
			{"nestedVeto", 503, `{"retry_policy":{"retry":true},"error":{"error":{"retry_policy":{"retry":false}}}}`, "", 503},
		} {
			t.Run(realm+"/"+tc.name, func(t *testing.T) {
				h, n := guardedTestHandler(t, 3, func(int) (int, string, bool) { return tc.status, tc.body, false })
				resp := protectedChat(h, realm+":glm-5.2", "x", false, "")
				if n.Load() != 1 || resp.Code != tc.want || resp.Header().Get("Retry-After") != tc.delay || resp.Header().Get("X-Should-Retry") != "false" {
					t.Fatalf("got calls=%d status=%d wait=%q flag=%q", n.Load(), resp.Code, resp.Header().Get("Retry-After"), resp.Header().Get("X-Should-Retry"))
				}
				for i := 0; i < 3; i++ {
					s, _ := h.cfg.Pool.Status(fmt.Sprintf("%s-%d", realm, i))
					if s.Disabled || s.InFlight != 0 {
						t.Fatal("unexpected disable or slot leak")
					}
				}
			})
		}
	}
}

func TestOneIncidentPerRequest(t *testing.T) {
	old := rotateBackoffBase
	rotateBackoffBase = 0
	t.Cleanup(func() { rotateBackoffBase = old })
	for _, realm := range []string{"cn", "global"} {
		h, n := guardedTestHandler(t, 3, func(k int) (int, string, bool) {
			if k <= 3 {
				return 503, `{"msg":"maintenance"}`, false
			}
			return 200, sseOK, true
		})
		first := protectedChat(h, realm+":glm-5.2", "one", true, "")
		second := protectedChat(h, realm+":glm-5.2", "two", true, "")
		if first.Code != 503 || second.Code != 200 || n.Load() != 4 {
			t.Fatal("one failure paused unrelated request", first.Code, second.Code, n.Load())
		}
	}
}
func TestSingleRecoveryProbe(t *testing.T) {
	var d dispatchState
	now := time.Now()
	d.loadFailure("cn", "A", 503, time.Second, now)
	at := now.Add(2 * time.Second)
	p, refusal := d.acquireProbe("cn", "a", at)
	if p == nil || refusal != nil {
		t.Fatal("first probe refused")
	}
	if _, refusal = d.acquireProbe("cn", "a", at); refusal == nil {
		t.Fatal("parallel probe allowed")
	}
	if p2, r := d.acquireProbe("global", "a", at); p2 != nil || r != nil {
		t.Fatal("unrelated route blocked")
	}
	d.loadFailure("cn", "a", 503, 0, at)
	d.releaseProbe(p, true)
	if d.paused("cn", "a", at) == nil {
		t.Fatal("late success erased pause")
	}
	p, r := d.acquireProbe("cn", "a", at.Add(30*time.Second))
	if p == nil || r != nil {
		t.Fatal("next probe rejected")
	}
	d.releaseProbe(p, true)
	if p, r := d.acquireProbe("cn", "a", at.Add(31*time.Second)); p != nil || r != nil {
		t.Fatal("probe did not reopen route")
	}
}

func TestOperationIdentityPreservesRealDifferences(t *testing.T) {
	hdr := http.Header{"Idempotency-Key": {"example"}}
	a := `{"model":"cn:demo","stream":true,"messages":[{"role":"user","content":"two  words"}],"stream_options":{"include_usage":true},"seed":9007199254740993}`
	b := `{ "seed":9007199254740993, "messages": [{"content":"two  words","role":"user"}], "stream":false,"model":"cn:demo"}`
	key, _ := requestIdentity(hdr, []byte(a))
	if other, _ := requestIdentity(hdr, []byte(b)); key != other {
		t.Fatal("transport changed identity")
	}
	for _, changed := range []string{strings.Replace(b, "two  words", "two words", 1), strings.Replace(b, "cn:", "global:", 1), strings.Replace(b, "993", "992", 1)} {
		if other, _ := requestIdentity(hdr, []byte(changed)); key == other {
			t.Fatal("different operation conflated")
		}
	}
	if _, ok := requestIdentity(nil, []byte(a)); ok {
		t.Fatal("unidentified request guessed")
	}
}

func TestVerifiedToolsAcrossModes(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, stream := range []bool{false, true} {
			for _, tc := range []struct {
				label, receipt, code string
				status               int
			}{
				{"success", "done", "tool_replay_blocked", 409},
				{"neverRan", "Tool execution denied. No changes made.", "", 200},
				{"structured", `{\"executed\":false}`, "", 200},
				{"unknown", "", "tool_result_unknown", 409},
				{"timeout", "Timeout after sending request", "tool_result_unknown", 409},
			} {
				t.Run(fmt.Sprintf("%s/%t/%s", realm, stream, tc.label), func(t *testing.T) {
					h, n := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, receiptStream, true })
					history := strings.Replace(receiptHistory, "done", tc.receipt, 1)
					first := protectedChat(h, realm+":glm-5.2", "key", stream, history)
					if first.Code != tc.status || !strings.Contains(first.Body.String(), tc.code) || strings.Contains(first.Body.String(), `"arguments"`) != (tc.status == 200) {
						t.Fatal("wrong decision", first.Code, first.Body.String())
					}
					if tc.label == "unknown" || tc.label == "timeout" {
						return
					}
					second := protectedChat(h, realm+":glm-5.2", "key", !stream, history+" ")
					if n.Load() != 1 || second.Code != 409 || strings.Contains(second.Body.String(), `"arguments"`) {
						t.Fatal("duplicate upstream retry", n.Load(), second.Code)
					}
				})
			}
		}
	}
}

func TestLongToolReleaseAfterIdentification(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, id := range []string{"other", "call-981"} {
			data := "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"value\\\":\\\"\"}}]}}]}\n\n"
			data += fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":%q,\"function\":{\"arguments\":\"z\"}}]}}]}\n\n", id)
			data += strings.Repeat("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"x\"}}]}}]}\n\n", 2100)
			data += "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"total_tokens\":3000}}\n\ndata: [DONE]\n\n"
			h, calls := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, data, true })
			history := receiptHistory
			if id == "call-981" {
				history = strings.Replace(history, `{\"n\": 1}`, `{\"value\":\"`+strings.Repeat("y", 8192)+`\"}`, 1)
			}
			out := protectedChat(h, realm+":glm-5.2", "fresh", true, history)
			if out.Code != 200 || calls.Load() != 1 || strings.Count(out.Body.String(), `"arguments":"x"`) != 2100 || strings.Count(out.Body.String(), "[DONE]") != 1 || strings.Contains(out.Body.String(), `"error"`) {
				t.Fatalf("valid long operation lost %s %s, status=%d", realm, id, out.Code)
			}
		}
	}
}

func TestProbeDoesNotRotateOrKeepTrying(t *testing.T) {
	h, n := guardedTestHandler(t, 3, func(int) (int, string, bool) { return 503, "maintenance", false })
	h.dispatch.loadFailure("cn", "glm-5.2", 503, time.Second, time.Now().Add(-2*time.Second))
	resp := protectedChat(h, "cn:glm-5.2", "first", false, "")
	if n.Load() != 1 || resp.Code != 503 || h.dispatch.paused("cn", "glm-5.2", time.Now()) == nil {
		t.Fatal("probe retry or missing cooldown", n.Load(), resp.Code)
	}
}

func TestEmbeddedNoRetry(t *testing.T) {
	for _, stream := range []bool{false, true} {
		h, calls := guardedTestHandler(t, 2, func(int) (int, string, bool) {
			return 200, "data: {\"error\":{\"code\":6020,\"message\":\"queue.waiting.title\"},\"retry_policy\":{\"retry\":false,\"retry_after\":120}}\n\ndata: [DONE]\n\n", true
		})
		req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"cn:glm-5.2","stream":%t,"messages":[{"role":"user","content":"hi"}]}`, stream)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if calls.Load() != 1 || w.Result().Header.Get("X-Should-Retry") != "false" || w.Result().Header.Get("Retry-After") != "120" {
			t.Fatal("embedded restriction missed", stream, w.Result().Header)
		}
	}
}

func TestAnonymousFailureDoesNotSuppressNewRequests(t *testing.T) {
	old := rotateBackoffBase
	rotateBackoffBase = 0
	t.Cleanup(func() { rotateBackoffBase = old })
	for _, region := range []string{"cn", "global"} {
		h, n := guardedTestHandler(t, 3, func(i int) (int, string, bool) {
			if i <= 4 {
				return 500, "maintenance", false
			}
			return 200, sseOK, true
		})
		for i, want := range []int32{3, 4, 5} {
			r := protectedChat(h, region+":glm-5.2", "", true, "")
			if n.Load() != want || i == 2 && r.Code != 200 {
				t.Fatal("anonymous retry blocked or amplified", region, i, n.Load(), r.Code)
			}
		}
	}
}

func TestTruncatedErrorDoesNotRetry(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, status := range []int{403, 429, 503} {
			h, _ := guardedTestHandler(t, 3, func(int) (int, string, bool) { panic("unexpected") })
			var n atomic.Int32
			h.cfg.Upstream.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n.Add(1)
				return &http.Response{StatusCode: status, Header: http.Header{"X-Should-Retry": {"false"}, "Retry-After": {"125"}}, Body: &failingReader{prefix: []byte(`{"code":11140,"msg":"unusual activity`), err: io.ErrUnexpectedEOF}}, nil
			})}
			first := protectedChat(h, realm+":glm-5.2", "op", true, "")
			second := protectedChat(h, realm+":glm-5.2", "op", false, " ")
			if n.Load() != 1 || first.Code != status || second.Code != status || first.Header().Get("Retry-After") != "125" || first.Header().Get("X-Should-Retry") != "false" || !strings.Contains(second.Body.String(), "upstream_retry_forbidden") {
				t.Fatalf("status %d: %d %d calls %d", status, first.Code, second.Code, n.Load())
			}
			if strings.Contains(first.Body.String(), "unusual activity") {
				t.Fatal("partial body leaked")
			}
			for i := 0; i < 3; i++ {
				st, _ := h.cfg.Pool.Status(fmt.Sprintf("%s-%d", realm, i))
				if st.Disabled || st.Cooling || st.InFlight != 0 {
					t.Fatal("partial diagnostic penalized account")
				}
			}
		}
	}
}

func TestVetoAcrossTransportAndNewTurn(t *testing.T) {
	for _, status := range []int{403, 503} {
		h, n := guardedTestHandler(t, 3, func(k int) (int, string, bool) {
			if k == 1 {
				return status, `{"error":{"data":{"retry_policy":{"retry":false}}}}`, false
			}
			return 200, sseOK, true
		})
		r1 := protectedChat(h, "cn:glm-5.2", "op", true, "")
		r2 := protectedChat(h, "cn:glm-5.2", "op", false, " ")
		r3 := protectedChat(h, "cn:glm-5.2", "op", false, `,{"role":"user","content":"a separate question"}`)
		if r1.Code != status || r2.Code != status || r3.Code != 200 || n.Load() != 2 || !strings.Contains(r2.Body.String(), "upstream_retry_forbidden") {
			t.Fatal("veto scope incorrect", status, r1.Code, r2.Code, r3.Code, n.Load())
		}
	}
}

func TestFullQueueWithDelayDoesNotSubmitAgain(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		h, n := guardedTestHandler(t, 2, func(int) (int, string, bool) {
			return 429, `{"code":6021,"msg":"queue.full.title","data":{"retry_after":1}}`, false
		})
		r := protectedChat(h, realm+":glm-5.2", "one", true, "")
		if r.Code != 503 || n.Load() != 1 || r.Header().Get("Retry-After") != "1" {
			t.Fatal("full queue resubmitted", r.Code, n.Load())
		}
	}
}
