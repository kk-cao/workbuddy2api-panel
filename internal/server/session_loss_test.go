package server

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestSessionLossGate(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, mode := range []string{"http", "sse", "refresh"} {
			t.Run(realm+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const body = `{"code":12153,"msg":"refresh token revoked"}`
					h, n := guardedTestHandler(t, 3, func(i int) (int, string, bool) {
						if i <= 2 {
							if mode == "sse" {
								return 200, "data: " + body + "\n\n", true
							}
							return 401, body, false
						}
						return 200, sseOK, true
					})
					h.cfg.Upstream.Maintenance = h
					h.cfg.LocalQueueWait = DefaultLocalQueueWait
					p := h.cfg.Pool
					if mode == "refresh" {
						for i := range 3 {
							a := p.AuthByUID(fmt.Sprintf("%s-%d", realm, i))
							a.Lock()
							a.RefreshToken = fmt.Sprintf("fixture-%s-%d", realm, i)
							a.ExpiresAt = 1
							a.Unlock()
						}
					}
					for i := range 2 {
						protectedChat(h, realm+":glm-5.2", fmt.Sprint(i), i == 1, "")
						if int(n.Load()) != i+1 {
							t.Fatalf("request %d made %d calls", i, n.Load())
						}
						if i == 0 {
							if p.SessionLossWait(realm) != 0 {
								t.Fatal("single session paused the region")
							}
							time.Sleep(59 * time.Second)
						}
					}
					if wait := p.SessionLossWait(realm); wait != 2*time.Minute {
						t.Fatalf("hold=%s", wait)
					}
					if len(p.AvailableUIDsForRealm(realm)) != 1 {
						t.Fatal("expected two isolated logins")
					}
					a := p.AuthByUID(p.AvailableUIDsForRealm(realm)[0])
					if h.AllowMaintenance(a) || h.BeforeSend(a, upstream.OpSearch) == nil || h.BeforeSend(a, upstream.OpRefresh) == nil {
						t.Fatal("background/transport not held")
					}
					if mode == "refresh" {
						a.Lock()
						a.ExpiresAt = 9999999999
						a.Unlock()
					}
					time.Sleep(time.Minute)
					w := protectedChat(h, realm+":glm-5.2", "held", true, "")
					if w.Code != 503 || !strings.Contains(w.Body.String(), "session_dead_circuit_open") || w.Header().Get("Retry-After") != "60" || n.Load() != 2 {
						t.Fatalf("status=%d headers=%v calls=%d", w.Code, w.Header(), n.Load())
					}
					if w := protectedChat(h, otherRealm(realm)+":glm-5.2", "other", false, ""); w.Code != 200 || n.Load() != 3 {
						t.Fatal("other region affected")
					}
					time.Sleep(time.Minute)
					if w := protectedChat(h, realm+":glm-5.2", "after", false, ""); w.Code != 200 || n.Load() != 4 || len(p.AvailableUIDsForRealm(realm)) != 1 {
						t.Fatalf("wrong recovery %d %d", w.Code, n.Load())
					}
				})
			})
		}
	}
}

func TestSessionLossEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := guardedTestHandler(t, 8, func(int) (int, string, bool) { t.Error("unexpected network"); return 400, "", false })
		p := h.cfg.Pool
		hit := func(i int) {
			h.stopAuth(p.LoginAttempt(p.AuthByUID(fmt.Sprint("cn-", i))), &upstream.Error{Kind: upstream.ErrSessionDead, Code: 12153, Status: 401})
		}
		a := p.AuthByUID("cn-0")
		old := p.LoginAttempt(a)
		a.Lock()
		a.AccessToken = "rotated"
		a.Unlock()
		p.NoteSessionLoss(old)
		h.stopAuth(p.LoginAttempt(p.AuthByUID("cn-1")), &upstream.Error{Kind: upstream.ErrClient, Status: 401})
		h.stopAuth(p.LoginAttempt(p.AuthByUID("cn-2")), &upstream.Error{Kind: upstream.ErrSessionDead, Status: 401})
		p.Disable("cn-3", "manual")
		hit(3)
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() { hit(4) })
		}
		wg.Wait()
		if p.SessionLossWait("cn") != 0 {
			t.Fatal("stale, duplicate or generic denial counted")
		}
		time.Sleep(time.Minute + time.Nanosecond)
		hit(5)
		if p.SessionLossWait("cn") != 0 {
			t.Fatal("expired evidence counted")
		}
		time.Sleep(time.Minute)
		hit(6)
		if p.SessionLossWait("cn") != 2*time.Minute {
			t.Fatal("boundary missed")
		}
		time.Sleep(10 * time.Second)
		hit(7)
		if p.SessionLossWait("cn") != 110*time.Second {
			t.Fatal("late response extended gate")
		}
	})
}

func TestSessionLossSearch(t *testing.T) {
	h, n := guardedTestHandler(t, 3, func(int) (int, string, bool) { return 401, `{"code":12153}`, false })
	h.cfg.Upstream.Maintenance = h
	for i := range 3 {
		h.cfg.Pool.Disable(fmt.Sprint("global-", i), "manual")
	}
	for range 2 {
		h.runSearch(context.Background(), "test", 1, upstream.ChatMeta{})
	}
	if n.Load() != 2 || h.cfg.Pool.SessionLossWait("cn") <= 0 {
		t.Fatalf("calls=%d, hold=%s", n.Load(), h.cfg.Pool.SessionLossWait("cn"))
	}
	_, failure := h.runSearch(context.Background(), "test", 1, upstream.ChatMeta{})
	if failure == nil || failure.stop == nil || failure.status != 503 || failure.stop.RetryAfter <= 0 || n.Load() != 2 {
		t.Fatalf("unprotected search %v calls=%d", failure, n.Load())
	}
}

// Mirror the deployed per-account limits with four synthetic accounts.
// No real time, service, credentials or background scheduling required.
func TestSessionLossQueue(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				h, n := guardedTestHandler(t, 4, func(i int) (int, string, bool) {
					<-release
					return 200, sseOK, true
				})
				h.cfg.Upstream.Maintenance = h
				h.cfg.LocalQueueWait = DefaultLocalQueueWait
				p := h.cfg.Pool
				p.SetMaxInFlight(3)
				p.SetMaxInFlightGlobal(1)
				slots := 12
				if realm == "global" {
					slots = 4
				}
				result := make(chan int, slots+1)
				send := func(i int) { result <- protectedChat(h, realm+":glm-5.2", fmt.Sprint(i), true, "").Code }
				for i := range slots {
					go send(i)
				}
				synctest.Wait()
				go send(slots)
				synctest.Wait()
				if int(n.Load()) != slots {
					close(release)
					t.Fatalf("unexpected concurrency %d", n.Load())
				}
				for i := range 2 {
					a := p.AuthByUID(fmt.Sprintf("%s-%d", realm, i))
					p.NoteSessionLoss(p.LoginAttempt(a))
				}
				synctest.Wait()
				close(release)
				if status := <-result; status != 409 {
					t.Fatalf("queued request not interrupted: %d", status)
				}
				for range slots {
					if code := <-result; code != 200 {
						t.Errorf("in-flight response interrupted: %d", code)
					}
				}
				if int(n.Load()) != slots || p.SessionLossWait(realm) == 0 {
					t.Fatalf("calls=%d hold=%v", n.Load(), p.SessionLossWait(realm))
				}
			})
		})
	}
}

func TestSessionLossSearchRegions(t *testing.T) {
	for _, paused := range []string{"cn", "global"} {
		t.Run(paused, func(t *testing.T) {
			h, n := guardedTestHandler(t, 3, func(int) (int, string, bool) { return 200, `{"results":[]}`, false })
			h.cfg.Upstream.Maintenance = h
			p := h.cfg.Pool
			for i := range 2 {
				p.NoteSessionLoss(p.LoginAttempt(p.AuthByUID(fmt.Sprint(paused, "-", i))))
			}
			for range 8 {
				if a := p.PickExcluding(nil); a == nil || a.Realm() == paused {
					t.Fatal("selected a paused region")
				}
				if _, fail := h.runSearch(context.Background(), "test", 1, upstream.ChatMeta{}); fail != nil {
					t.Fatalf("unaffected search unavailable: %v", fail)
				}
			}
			if n.Load() != 8 {
				t.Fatalf("unexpected search calls %d", n.Load())
			}
		})
	}
}
