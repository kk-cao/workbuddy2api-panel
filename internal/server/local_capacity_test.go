package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Real HTTP handler, fake transport and virtual time. No timing guesses
// about when the waiting request has entered the pool.
func TestLocalChatBusyHTTP(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, scenario := range []string{"cancel", "timeout", "pause_resume", "401", "release", "6020_retry"} {
			t.Run(realm+"/"+scenario, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
						if scenario == "6020_retry" && n == 1 {
							return 429, `{"code":6020,"msg":"queue.waiting.title"}`, false
						}
						return 200, markupUpstreamSSE("ok"), true
					})
					h.cfg.LocalQueueWait = 8 * time.Second
					p := h.cfg.Pool
					p.SetMaxInFlight(1)
					uid := realm + "-0"
					if scenario == "6020_retry" {
						setQueueWaitHint(h.cfg.Upstream, "100")
					} else if !p.Acquire(uid) {
						t.Fatal("could not prefill slot")
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					rec := httptest.NewRecorder()
					done := make(chan struct{})
					go func() {
						defer close(done)
						req := httptest.NewRequestWithContext(ctx, "POST", "/v1/chat/completions", strings.NewReader(`{"model":"`+realm+`:deepseek-v4.1-flash","messages":[{"role":"user","content":"hello"}]}`))
						h.ServeHTTP(rec, req)
					}()
					synctest.Wait()
					began := time.Now()
					select {
					case <-done:
						t.Fatal("request did not wait")
					default:
					}
					want, attempts := 409, int32(0)
					switch scenario {
					case "cancel":
						cancel()
						want = 499
					case "timeout":
						want = 429
					case "pause_resume":
						p.Pause(uid)
						p.Resume(uid)
					case "401":
						p.HoldUnauthorized(p.LoginAttempt(p.AuthByUID(uid)), 0)
					case "release":
						p.Release(uid)
						want = 200
						attempts = 1
					case "6020_retry":
						if !p.Acquire(uid) {
							t.Fatal("upstream wait did not release slot")
						}
						want = 429
						attempts = 1
					}
					select {
					case <-done:
					case <-time.After(9 * time.Second):
						t.Fatal("handler stuck")
					}
					if scenario == "6020_retry" && time.Since(began) > time.Second {
						t.Fatal("retried request re-entered local queue")
					}
					if rec.Code != want || calls.Load() != attempts {
						t.Fatalf("status %d, attempts %d; want %d,%d", rec.Code, calls.Load(), want, attempts)
					}
					if want == 409 && (rec.Header().Get("X-Should-Retry") != "false" || !strings.Contains(rec.Body.String(), "dispatch_changed")) {
						t.Fatal("interruption could cause retries")
					}
					if want == 429 && (!strings.Contains(rec.Body.String(), "pool_busy") || rec.Header().Get("Retry-After") == "") {
						t.Fatal("missing busy response")
					}
					if scenario != "release" {
						p.Release(uid)
					}
				})
			})
		}
	}
}

// All slots are initially occupied. The local deadline must still cover
// successive waves of calls. The synthetic clock advances without sleeping.
func TestLocalChatFullPoolBurst(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, calls := guardedTestHandler(t, 5, func(_ int) (int, string, bool) {
					time.Sleep(3 * time.Second)
					return http.StatusOK, markupUpstreamSSE("accepted"), true
				})
				h.cfg.LocalQueueWait = DefaultLocalQueueWait
				p := h.cfg.Pool
				p.SetMaxInFlight(3)
				p.SetMaxInFlightGlobal(1)
				for i := 2; i < 5; i++ {
					p.Disable(fmt.Sprintf("%s-%d", realm, i), "test")
				}
				slots := 6
				if realm == "global" {
					slots = 2
				}
				done := make(chan int, slots+15)
				send := func(i int) {
					done <- protectedChat(h, realm+":deepseek-v4.1-flash", fmt.Sprintf("id-%d", i), i%2 == 0, "").Code
				}
				for i := 0; i < slots; i++ {
					go send(i)
				}
				synctest.Wait()
				if int(calls.Load()) != slots {
					t.Fatal("expected all slots to be in use")
				}
				for i := slots; i < slots+15; i++ {
					go send(i)
				}
				synctest.Wait()
				if int(calls.Load()) != slots {
					t.Fatal("burst raised the concurrency limit")
				}
				for range slots + 15 {
					if status := <-done; status != 200 {
						t.Fatalf("status %d", status)
					}
				}
				if int(calls.Load()) != slots+15 {
					t.Fatal("lost or duplicated request")
				}
			})
		})
	}
}

// Two active accounts, three disabled. No external network or real credentials.
func TestBurstWithRetiredAccounts(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			const n = 15
			var active, peak atomic.Int32
			h, calls := guardedTestHandler(t, 5, func(_ int) (int, string, bool) {
				now := active.Add(1)
				defer active.Add(-1)
				for old := peak.Load(); old < now && !peak.CompareAndSwap(old, now); old = peak.Load() {
				}
				time.Sleep(70 * time.Millisecond)
				return http.StatusOK, markupUpstreamSSE("accepted"), true
			})
			h.cfg.LocalQueueWait = DefaultLocalQueueWait
			p := h.cfg.Pool
			p.SetMaxInFlight(3)
			p.SetMaxInFlightGlobal(1)
			for j := 2; j < 5; j++ {
				p.Disable(fmt.Sprintf("%s-%d", realm, j), "test")
			}
			limit := int32(6)
			if realm == "global" {
				limit = 2
			}
			start := make(chan struct{})
			statuses := make(chan int, n)
			for i := range n {
				go func() {
					<-start
					w := protectedChat(h, realm+":deepseek-v4.1-flash", fmt.Sprintf("call-%d", i), i%2 == 0, "")
					if w.Code == 200 && !strings.Contains(w.Body.String(), "accepted") {
						statuses <- 0
						return
					}
					statuses <- w.Code
				}()
			}
			close(start)
			result := map[int]int{}
			for range n {
				result[<-statuses]++
			}
			t.Logf("status=%v attempts=%d peak=%d limit=%d", result, calls.Load(), peak.Load(), limit)
			if result[200] != n || calls.Load() != n || peak.Load() > limit {
				t.Error("burst should complete within existing limits")
			}
			for _, s := range p.List() {
				if s.InFlight != 0 || s.ConsecutiveFails != 0 {
					t.Fatal("lease or penalty after burst")
				}
			}
		})
	}
}
