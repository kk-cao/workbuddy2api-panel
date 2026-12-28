package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// A denial belongs to a single operation. Never fan it out across the
// remaining accounts. A second request with its own identity is a new call.
func TestAuthStopOneRequest(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			name     string
			status   int
			body     string
			pre      bool
			disabled bool
		}{
			{"gateway", 401, gatewayUnauthorized, false, false},
			{"session", 401, `{"code":12153,"msg":"Offline user session not found"}`, false, true},
			{"expired-token", 401, gatewayUnauthorized, true, false},
			{"dead-refresh", 401, `{"code":12153,"msg":"Offline user session not found"}`, true, true},
			{"pre-refresh-unknown", 502, "gateway failure", true, false},
		} {
			t.Run(realm+"/"+tc.name, func(t *testing.T) {
				h, calls := guardedTestHandler(t, 3, func(int) (int, string, bool) { return tc.status, tc.body, false })
				h.cfg.Upstream.Maintenance = h
				if tc.pre {
					for _, st := range h.cfg.Pool.List() {
						a := h.cfg.Pool.AuthByUID(st.UID)
						a.Lock()
						a.RefreshToken = "fixture-" + a.UID
						a.ExpiresAt = 1
						a.Unlock()
					}
				}
				for i := range 2 {
					rec := protectedChat(h, realm+":glm-5.2", "same-operation", i == 1, "")
					if calls.Load() != 1 || rec.Code < 400 || rec.Header().Get("X-Should-Retry") != "false" {
						t.Fatalf("response %d, attempts %d, retry flag %q", rec.Code, calls.Load(), rec.Header().Get("X-Should-Retry"))
					}
				}
				disabled := 0
				for _, s := range h.cfg.Pool.List() {
					if s.Disabled {
						disabled++
					}
					if s.InFlight != 0 || s.UpstreamRestricted {
						t.Error("lease leaked or false restriction")
					}
				}
				if (tc.disabled && disabled != 1) || (!tc.disabled && disabled != 0) {
					t.Fatalf("disabled=%d", disabled)
				}
			})
		}
	}
}

func TestAuthStopBurstAndRecovery(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		t.Run(region, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
					if n == 1 {
						return 401, gatewayUnauthorized, false
					}
					return 200, sseOK, true
				})
				h.cfg.Upstream.Maintenance = h
				for i := range 20 {
					rec := protectedChat(h, region+":glm-5.2", fmt.Sprint(i), i%2 == 1, "")
					if rec.Code < 400 || rec.Header().Get("Retry-After") == "" || rec.Header().Get("X-Should-Retry") != "false" {
						t.Fatalf("request %d status=%d headers=%v", i, rec.Code, rec.Header())
					}
					time.Sleep(100 * time.Millisecond)
				}
				a := h.cfg.Pool.AuthByUID(region + "-0")
				if calls.Load() != 1 || h.AllowMaintenance(a) || h.BeforeSend(a, "") == nil {
					t.Fatalf("dispatch not held, attempts=%d", calls.Load())
				}
				time.Sleep(time.Minute)
				w := protectedChat(h, region+":glm-5.2", "later", false, "")
				if calls.Load() != 2 || w.Code != 200 {
					t.Fatalf("normal new call did not recover: %d hits=%d", w.Code, calls.Load())
				}
				if st, _ := h.cfg.Pool.Status(a.UID); st.Disabled || st.Cooling || st.ConsecutiveFails != 0 {
					t.Fatal("healthy login did not recover")
				}
			})
		})
	}
}

func TestAuthStopSearch(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		for _, cancelled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/cancelled=%v", region, cancelled), func(t *testing.T) {
				h, calls := guardedTestHandler(t, 3, func(int) (int, string, bool) { return 401, gatewayUnauthorized, false })
				h.cfg.Upstream.Maintenance = h
				for _, st := range h.cfg.Pool.List() {
					a := h.cfg.Pool.AuthByUID(st.UID)
					if a.Realm() != region {
						h.cfg.Pool.Pause(st.UID)
						continue
					}
					if cancelled {
						a.Lock()
						a.ExpiresAt = 1
						a.RefreshToken = "rt-" + st.UID
						a.Unlock()
					}
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if cancelled {
					cancel()
				}
				_, failure := h.runSearch(ctx, "example search", 1, upstream.ChatMeta{})
				if failure == nil || cancelled && calls.Load() != 0 || !cancelled && (calls.Load() != 1 || failure.stop == nil || !failure.stop.NoRetry) {
					t.Fatalf("calls=%d failure=%v", calls.Load(), failure)
				}
				for _, st := range h.cfg.Pool.List() {
					if st.InFlight != 0 {
						t.Fatal("leaked search slot")
					}
				}
			})
		}
	}
}

func TestAuthStopDelayedSuccessCannotClearWait(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		t.Run(region, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var n atomic.Int32
				block := make(chan struct{})
				h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, sseOK, true })
				h.cfg.Pool.SetMaxInFlight(3)
				h.cfg.Pool.SetMaxInFlightGlobal(3)
				h.cfg.Upstream.Maintenance = h
				h.cfg.Upstream.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					status, body, ct := 401, gatewayUnauthorized, "text/html"
					hdr := make(http.Header)
					if n.Add(1) == 1 {
						<-block
						status, body, ct = 200, sseOK, "text/event-stream"
					} else {
						hdr.Set("Retry-After", "10800")
					}
					hdr.Set("Content-Type", ct)
					return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
				})
				done := make(chan int, 1)
				go func() { done <- protectedChat(h, region+":glm-5.2", "slow", false, "").Code }()
				synctest.Wait()
				w := protectedChat(h, region+":glm-5.2", "bad", false, "")
				close(block)
				if <-done != 200 || w.Header().Get("Retry-After") != "10800" {
					t.Fatal("lost success or explicit wait")
				}
				time.Sleep(2 * time.Minute)
				a := h.cfg.Pool.AuthByUID(region + "-0")
				if h.AllowMaintenance(a) || h.BeforeSend(a, "") == nil || h.cfg.Pool.RetryAfter(region, "glm-5.2") < 177*time.Minute {
					t.Error("late success cleared explicit hold")
				}
				w = protectedChat(h, region+":glm-5.2", "other", false, "")
				if w.Code < 400 || n.Load() != 2 {
					t.Fatalf("sent after wait: %d", n.Load())
				}
			})
		})
	}
}
