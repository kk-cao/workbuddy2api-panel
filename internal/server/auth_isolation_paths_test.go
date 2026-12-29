package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// Each test simulates a single real transport response, including cases
// where both the scheduler and the HTTP handler observe the same denial.
func TestAuthIsolationAcrossServices(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, kind := range []string{"manual-balance", "periodic", "compensation", "auxiliary-http", "auxiliary-frame", "search", "localized-balance", "localized-search", "localized-aux-frame", "stream-localized", "stream-401"} {
			t.Run(realm+"/"+kind, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					explicit := strings.Contains(kind, "localized")
					h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
						if n > 1 {
							return 401, gatewayUnauthorized, false
						}
						body := "unauthorized"
						if explicit {
							body = localSessionRefusal
						}
						if strings.Contains(kind, "frame") || strings.HasPrefix(kind, "stream") {
							if !explicit {
								body = `{"error":{"code":"401","message":"blocked"}}`
							}
							return 200, "data: " + body + "\n\ndata: [DONE]\n\n", true
						}
						return 401, body, false
					})
					p, up := h.cfg.Pool, h.cfg.Upstream
					up.Maintenance = h
					h.cfg.LocalQueueWait = DefaultLocalQueueWait
					a := p.AuthByUID(realm + "-0")
					a.Lock()
					a.RefreshToken = "synthetic"
					a.Unlock()
					for _, st := range p.List() {
						if st.UID != a.UID {
							p.Pause(st.UID)
						}
					}
					s := scheduler.New(scheduler.Config{Pool: p, Upstream: up})
					switch kind {
					case "manual-balance", "localized-balance":
						_, _, _, _, _, _, _ = up.UserResourceSnapshot(a, time.Hour)
					case "periodic":
						s.RunBalanceRefreshNow()
					case "compensation":
						_, _ = up.GetCompensationStatus(a)
					case "search", "localized-search":
						_, _ = h.runSearch(context.Background(), "local", 1, upstream.ChatMeta{})
					case "stream-localized", "stream-401":
						_ = protectedChat(h, realm+":glm-5.2", "stream", true, "")
					default:
						r, _, _, err := up.ChatStream(a, []byte(`{"model":"glm-5.2","messages":[]}`), "", upstream.ChatMeta{})
						if err == nil {
							defer r.Close()
							_, err = up.CheckAuxiliaryStream(a, r)
						}
						if err == nil {
							t.Fatal("auxiliary denial lost")
						}
					}
					st, _ := p.Status(a.UID)
					if calls.Load() != 1 || st.Paused != explicit || !explicit && st.ConsecutiveFails != 1 || st.Disabled || st.RenewDead {
						t.Fatalf("first result: calls=%d pause=%t failures=%d", calls.Load(), st.Paused, st.ConsecutiveFails)
					}
					time.Sleep(3 * time.Minute)
					s.RunBalanceRefreshNow()
					s.RunKeepaliveNow()
					_, _ = up.GetCompensationStatus(a)
					if calls.Load() != 1 {
						t.Fatalf("background probe after rejection: %d", calls.Load())
					}
					w := protectedChat(h, realm+":glm-5.2", "other-user-input", false, "")
					if w.Code == http.StatusOK {
						t.Fatal("refusal hidden")
					}
					time.Sleep(time.Hour)
					want := int32(2)
					if explicit {
						want = 1
					}
					st, _ = p.Status(a.UID)
					if calls.Load() != want || st.Disabled || st.RenewDead || !st.Paused || !st.LoginVerificationRequired || p.CanMaintain(a) || p.DispatchStillAllowed(a) {
						t.Fatalf("final: calls=%d paused=%v disabled=%v fails=%d", calls.Load(), st.Paused, st.Disabled, st.ConsecutiveFails)
					}
				})
			})
		}
	}
}

func TestAuthIsolationOneConcurrentRecovery(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				wake := make(chan struct{})
				var in atomic.Int32
				h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
					if n > 1 {
						in.Add(1)
						<-wake
					}
					return 401, gatewayUnauthorized, false
				})
				h.cfg.Upstream.Maintenance = h
				h.cfg.LocalQueueWait = DefaultLocalQueueWait
				h.cfg.Pool.SetMaxInFlight(3)
				_ = protectedChat(h, realm+":glm-5.2", "one", true, "")
				time.Sleep(61 * time.Second)
				const total = 15
				done := make(chan int, total)
				for n := range total {
					go func() {
						w := protectedChat(h, realm+":glm-5.2", fmt.Sprintf("different-%d", n), false, "")
						done <- w.Code
					}()
				}
				synctest.Wait()
				actual := in.Load()
				close(wake)
				results := map[int]int{}
				for range total {
					results[<-done]++
				}
				if calls.Load() != 2 || actual != 1 || results[409] != total-1 || results[503] != 1 {
					t.Fatalf("outgoing %d during recovery, requests=%d replies=%v", actual, calls.Load(), results)
				}
				st, _ := h.cfg.Pool.Status(realm + "-0")
				if !st.Paused || st.InFlight != 0 || st.ConsecutiveFails != 2 {
					t.Fatal("wrong final state")
				}
			})
		})
	}
}

func TestAuthIsolationSearchProof(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			name, body string
			valid      bool
		}{
			{"null", "null", false}, {"empty", "{}", false}, {"wrong", `{"status":"ok"}`, false},
			{"empty-result", `{"query":"example","results":[],"total_results":0}`, true},
			{"omitted-array", `{"query":"example","type":"text2text","total_results":0}`, true},
			{"valid", `{"query":"example","results":[{"title":"test","url":"https://example.invalid/"}]}`, true},
		} {
			t.Run(realm+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
						if n == 2 {
							return 200, tc.body, false
						}
						return 401, gatewayUnauthorized, false
					})
					h.cfg.Upstream.Maintenance = h
					p := h.cfg.Pool
					a := p.AuthByUID(realm + "-0")
					for _, s := range p.List() {
						if s.UID != a.UID {
							p.Pause(s.UID)
						}
					}
					_ = protectedChat(h, realm+":glm-5.2", "first", false, "")
					time.Sleep(61 * time.Second)
					_, failed := h.runSearch(t.Context(), "example", 1, upstream.ChatMeta{})
					if (failed == nil) != tc.valid || p.CanMaintain(a) != tc.valid {
						t.Fatal("unconfirmed search changed the login or a valid search was rejected")
					}
					_ = protectedChat(h, realm+":glm-5.2", "next", false, "")
					st, _ := p.Status(a.UID)
					if st.Paused == tc.valid || calls.Load() != 3 {
						t.Fatalf("streak wrong: paused=%v calls=%d", st.Paused, calls.Load())
					}
				})
			})
		}
	}
}

func TestAuthIsolationSearchLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		finish := make(chan struct{})
		h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) {
			close(started)
			<-finish
			return 200, `{"query":"example","results":[]}`, false
		})
		p := h.cfg.Pool
		p.Pause("global-0")
		p.SetMaxInFlight(3)
		b := &auth.Auth{UID: "cn-0", Domain: "www.workbuddy.cn", AccessToken: "account-b", RefreshToken: "refresh-b", ExpiresAt: 9999999999}
		original := p.AuthByUID("cn-0")
		p.AddLogin(b)
		p.NoteGateway401(p.LoginAttempt(b))
		time.Sleep(61 * time.Second)
		p.AddLogin(original)
		done := make(chan struct{})
		go func() { defer close(done); _, _ = h.runSearch(t.Context(), "example", 1, upstream.ChatMeta{}) }()
		<-started
		p.Remove(original.UID)
		p.AddLogin(b)
		lease := p.AcquireChat(t.Context(), "cn", "glm-5.2", "", 0)
		if lease.Account != b {
			close(finish)
			t.Fatal("missing new lease")
		}
		defer lease.Release()
		close(finish)
		<-done
		if p.Acquire(b.UID) || p.CanMaintain(b) {
			t.Fatal("old search released replacement lease or cleared its first denial")
		}
	})
}

func TestAuthIsolationMaintenanceOldReply(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				unblock := make(chan struct{})
				h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) { <-unblock; return 401, localSessionRefusal, false })
				up, p := h.cfg.Upstream, h.cfg.Pool
				up.Maintenance = h
				a := p.AuthByUID(realm + "-0")
				done := make(chan struct{})
				go func() { _, _, _, _, _, _, _ = up.UserResourceSnapshot(a, time.Minute); close(done) }()
				synctest.Wait()
				if err := a.CommitRotation("fixture", "", auth.Rotation{Access: "new", Refresh: "next", ExpiresAt: 9999999999}); err != nil {
					t.Fatal(err)
				}
				close(unblock)
				<-done
				if !p.CanMaintain(a) || !p.DispatchStillAllowed(a) {
					t.Fatal("old background response blocked new login")
				}
			})
		})
	}
}
