package server

import (
	"context"
	"fmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCNTimeoutAndCancellation(t *testing.T) {
	for _, mode := range []string{"cancel-before-response", "idle-stream", "idle-sync", "idle-before-frame"} {
		t.Run(mode, func(t *testing.T) {
			p := testPoolWith(&auth.Auth{UID: "fixture", AccessToken: "dummy", ExpiresAt: 9999999999})
			sess := session.New(session.Config{TTL: time.Minute, Available: p.AvailableUIDs})
			sess.Bind("conv-check", "fixture")
			rl := reqlog.New(reqlog.Config{})
			defer rl.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			n := 0
			up := &upstream.Client{
				ChatBaseCN: "https://fake.example", BillingBaseCN: "https://fake.example",
				IdleTimeout: 30 * time.Millisecond,
				HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					n++
					if mode == "cancel-before-response" {
						cancel()
						return nil, context.Canceled
					}
					pr, pw := io.Pipe()
					go func() {
						if mode != "idle-before-frame" {
							_, _ = io.WriteString(pw, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n")
						}
						<-r.Context().Done()
						_ = pw.CloseWithError(r.Context().Err())
					}()
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: pr}, nil
				})},
			}
			h := NewHandler(Config{Pool: p, Upstream: up, Session: sess, RequestLog: rl, MaxRotate: 1})
			body := fmt.Sprintf(`{"model":"glm-5.2","stream":%t,"conversation_id":"conv-check","messages":[{"role":"user","content":"hello"}]}`, mode != "idle-sync")
			req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body)).WithContext(ctx)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			events := rl.Snapshot().Recent
			if len(events) != 1 || n != 1 {
				t.Fatalf("events=%d calls=%d", len(events), n)
			}
			ev := events[0]
			_, bound := sess.LookupForModel("conv-check", "glm-5.2")
			a, _ := p.Status("fixture")
			if !bound || a.ConsecutiveFails != 0 || a.InFlight != 0 {
				t.Fatalf("binding=%v failures=%d inFlight=%d", bound, a.ConsecutiveFails, a.InFlight)
			}
			if ev.OK {
				t.Fatal("incomplete response counted as success")
			}
			content := rec.Body.String()
			switch mode {
			case "cancel-before-response":
				if ev.Status != 499 || ev.Outcome != reqlog.OutcomeInterrupted {
					t.Fatalf("got %d %s", ev.Status, ev.Outcome)
				}
			case "idle-stream":
				if rec.Code != 200 || ev.Status != 502 || ev.Outcome != reqlog.OutcomeStreamError || strings.Count(content, "[DONE]") != 1 || strings.Count(content, "upstream_timeout") != 1 || !strings.Contains(content, "partial") {
					t.Fatalf("mid-stream: %+v %s", ev, content)
				}
			default:
				if rec.Code != 503 || ev.Status != 503 || !strings.Contains(content, "upstream_timeout") || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") || strings.Contains(content, "[DONE]") {
					t.Fatalf("pre-output: %+v %s", ev, content)
				}
			}
		})
	}
}

func TestCNRealHandlersOutcomes(t *testing.T) {
	const partial = `data: {"choices":[{"delta":{"content":"partial"}}]}

`
	for _, tc := range []struct {
		name       string
		upStatus   int
		body       string
		wantStatus int
		problem    string
	}{
		{"early_eof", 200, partial, 502, "upstream"},
		{"terminal_without_done", 200, partial + `data: {"choices":[{"delta":{},"finish_reason":"stop"}]}

`, 200, ""},
		{"done_only", 200, partial + "data: [DONE]\n\n", 200, ""},
		{"expired_session", 401, `{"code":12153,"msg":"Offline user session not found"}`, 503, "account"},
		{"limited", 429, `{"code":14003,"msg":"rate limited"}`, 429, "account"},
		{"pool_busy", 0, "", 429, "gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPoolWith(&auth.Auth{UID: "fake-cn", AccessToken: "test", ExpiresAt: 9999999999})
			if tc.upStatus == 0 {
				p.SetMaxInFlight(1)
				if !p.Acquire("fake-cn") {
					t.Fatal("missing slot")
				}
				defer p.Release("fake-cn")
			}
			up := newFakeUpstream(t, func(string) (int, string, bool) { return tc.upStatus, tc.body, tc.upStatus == 200 })
			rl := reqlog.New(reqlog.Config{})
			defer rl.Close()
			h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: rl, MaxRotate: 1, APIKey: "original-inference", AdminKey: "new-admin"})
			for _, key := range []string{"new-admin", "original-inference"} {
				req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"cn:glm-5.2","messages":[{"role":"user","content":"hello"}]}`))
				req.Header.Set("Authorization", "Bearer "+key)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if key == "new-admin" {
					if rec.Code != 401 {
						t.Fatal("admin key allowed inference")
					}
					continue
				}
				ev := rl.Snapshot().Recent[0]
				if rec.Code != tc.wantStatus || ev.Problem != tc.problem || ev.OK != (tc.wantStatus == 200) {
					t.Fatalf("wire=%d outcome=%s problem=%s want %d/%s", rec.Code, ev.Outcome, ev.Problem, tc.wantStatus, tc.problem)
				}
				if tc.name == "early_eof" && (!strings.Contains(rec.Body.String(), "upstream_stream_interrupted") || strings.Contains(rec.Body.String(), "partial")) {
					t.Fatal("partial reply returned as a normal response")
				}
				if tc.problem != "" && rl.Diagnostics(time.Hour).Problems[tc.problem] < 1 {
					t.Fatal("diagnostic category missing")
				}
			}
		})
	}
}
