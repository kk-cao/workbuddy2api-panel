package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func maintenanceFixture(t *testing.T, global bool, fn http.HandlerFunc) (*Handler, *scheduler.Scheduler, *auth.Auth) {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	a := &auth.Auth{UID: "fixture", AccessToken: "local", RefreshToken: "test", ExpiresAt: 9999999999}
	if global {
		a.Domain = "www.workbuddy.ai"
	}
	p := pool.New("")
	t.Cleanup(p.Close)
	p.Add(a)
	up := &upstream.Client{HTTP: srv.Client(), ChatHTTP: srv.Client(), BillingBaseCN: srv.URL, ChatBaseCN: srv.URL, WebBaseCN: srv.URL, BillingBaseGlobal: srv.URL, ChatBaseGlobal: srv.URL, GlobalEnabled: true}
	h := NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true})
	up.Maintenance = h
	return h, scheduler.New(scheduler.Config{Pool: p, Upstream: up}), a
}

func TestMaintenanceRefusalStopsFollowups(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, tc := range []struct {
			name                string
			status              int
			body, header, value string
			disable             bool
		}{
			{"account", 403, `{"code":11140,"msg":"request illegal"}`, "", "", true},
			{"account-envelope", 200, `{"code":11140,"msg":"unusual activity"}`, "", "", true},
			{"unrecognized-11140", 403, `{"code":11140,"msg":"rate limit"}`, "", "", false},
			{"forbidden", 403, `{"msg":"permission denied"}`, "", "", false},
			{"limited", 429, `{"msg":"quota exceeded"}`, "Retry-After", "15000", false},
			{"truncated", 429, "{", "Content-Length", "40", false},
			{"explicit-wait", 503, "busy", "Retry-After", "120", false},
			{"explicit-stop", 500, `{"code":10000,"data":{"retry_policy":{"retry":false}}}`, "", "", false},
			{"stop-auth", 401, "expired", "X-Should-Retry", "false", false},
			{"stop-404", 404, "no route", "X-Should-Retry", "false", false},
			{"limit-envelope", 200, `{"code":6004,"msg":"rate limit"}`, "", "", false},
			{"business-429", 200, `{"code":429,"msg":"busy"}`, "", "", false},
			{"business-403", 200, `{"code":403,"msg":"denied"}`, "", "", false},
			{"nested-account", 200, `{"error":{"code":11140,"message":"unusual activity"}}`, "", "", true},
			{"data-account", 200, `{"code":0,"data":{"error":{"code":"11140","message":"unusual activity"}}}`, "", "", true},
			{"text-code", 200, `{"code":"429","retry_policy":{"retry":false}}`, "", "", false},
			{"nested-wait", 200, `{"error":{"code":"429","retry_after":7200}}`, "", "", false},
		} {
			t.Run(fmt.Sprintf("US=%t/%s", global, tc.name), func(t *testing.T) {
				var hits atomic.Int32
				h, s, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					if tc.header != "" {
						w.Header().Set(tc.header, tc.value)
					}
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				})
				s.RunBalanceRefreshNow()
				if tc.name == "forbidden" || tc.name == "business-403" {
					s.RunBalanceRefreshNow()
					_, _, _, _ = h.cfg.Upstream.CreditPackages(a)
					if hits.Load() != 1 || !h.AllowMaintenance(a) || h.OperationWait(a, upstream.OpBalance) < 5*time.Hour {
						t.Fatal("permission refusal must pause only the affected service")
					}
					return
				}
				s.RunCheckinNow()
				s.RunKeepaliveNow()
				s.RunBalanceRefreshNow()
				_, _ = h.cfg.Upstream.ListTasks(a)
				_, _, _, _ = h.cfg.Upstream.CreditPackages(a)
				if hits.Load() != 1 || h.AllowMaintenance(a) {
					t.Fatalf("requests=%d allowed=%t", hits.Load(), h.AllowMaintenance(a))
				}
				st, _ := h.cfg.Pool.Status(a.UID)
				if tc.name == "stop-auth" {
					if !st.Cooling || st.Paused || st.Disabled || st.ConsecutiveFails != 1 || h.cfg.Pool.PickByUID(a.UID) != nil {
						t.Fatal("401 did not put the active login on its first hold")
					}
					return
				}
				if st.Disabled != tc.disable || st.Cooling || st.CheckinDone || st.SessionDeadFails != 0 {
					t.Fatalf("disabled=%t cooling=%t checked-in=%t session-dead=%d", st.Disabled, st.Cooling, st.CheckinDone, st.SessionDeadFails)
				}
				if !tc.disable && h.cfg.Pool.PickByUID(a.UID) == nil {
					t.Fatal("single endpoint refusal disabled normal foreground use")
				}
			})
		}
	}
}

func TestMaintenanceRechecksBeforeNextRPC(t *testing.T) {
	for _, global := range []bool{false, true} {
		var hits atomic.Int32
		var pl atomic.Pointer[pool.Pool]
		h, s, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			pl.Load().Pause("fixture")
			fmt.Fprint(w, `{"code":0,"data":{"active":true,"today_checked_in":false}}`)
		})
		pl.Store(h.cfg.Pool)
		s.RunCheckinNow()
		s.RunKeepaliveNow()
		if h.AllowMaintenance(a) || hits.Load() != 1 {
			t.Fatalf("global=%t, calls after pause=%d", global, hits.Load())
		}
	}
}

func TestMaintenanceRealmAndDisabledUS(t *testing.T) {
	var n atomic.Int32
	h, _, us := maintenanceFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(403)
		fmt.Fprint(w, `{"code":11140,"msg":"request illegal"}`)
	})
	for _, uid := range []string{"a", "b", "c"} {
		a := &auth.Auth{UID: uid, AccessToken: "test", ExpiresAt: 9999999999}
		h.cfg.Pool.Add(a)
		_, _ = h.cfg.Upstream.ListTasks(a)
	}
	if n.Load() != 2 || !h.AllowMaintenance(us) {
		t.Fatalf("CN gate did not isolate a restriction wave, requests=%d", n.Load())
	}
	h.cfg.GlobalEnabled = false
	previous := auth.GlobalEnabled()
	auth.SetGlobalEnabled(false)
	defer auth.SetGlobalEnabled(previous)
	_, _, _ = h.cfg.Upstream.UserResource(us)
	if n.Load() != 2 || h.AllowMaintenance(us) {
		t.Fatal("disabled US leaked to CN")
	}
}

func TestChatFirewallAndAccountRateStopBackground(t *testing.T) {
	for _, status := range []int{403, 429} {
		var hits atomic.Int32
		h, s, a := maintenanceFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(status)
			fmt.Fprint(w, "access denied")
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`)))
		s.RunCheckinNow()
		s.RunBalanceRefreshNow()
		if hits.Load() != 1 || rec.Code != status || h.AllowMaintenance(a) {
			t.Fatalf("HTTP %d: response=%d calls=%d", status, rec.Code, hits.Load())
		}
	}
}

func TestTemporaryMaintenanceHoldExpires(t *testing.T) {
	h, _, a := maintenanceFixture(t, false, func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected network") })
	h.MaintenanceRefused(a, &upstream.Error{Status: 429, RetryAfter: 30 * time.Millisecond}, false)
	if h.AllowMaintenance(a) {
		t.Fatal("server wait ignored")
	}
	time.Sleep(55 * time.Millisecond)
	if !h.AllowMaintenance(a) {
		t.Fatal("maintenance did not resume")
	}
}

func TestMaintenanceAfterRefreshRestriction(t *testing.T) {
	for _, path := range []string{"chat", "search"} {
		t.Run(path, func(t *testing.T) {
			var hits, forward atomic.Int32
			h, _, a := maintenanceFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				switch {
				case strings.HasSuffix(r.URL.Path, "/token/refresh"):
					fmt.Fprint(w, `{"code":0,"data":{"accessToken":"fresh","expiresIn":3600}}`)
				case r.URL.Path == "/console/account":
					w.WriteHeader(403)
					fmt.Fprint(w, `{"code":11140,"msg":"unusual activity"}`)
				default:
					forward.Add(1)
					w.WriteHeader(500)
				}
			})
			a.ExpiresAt = time.Now().Unix() + 30
			if path == "chat" {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"user","content":"test"}]}`)))
				if rec.Code != 403 {
					t.Errorf("unexpected chat status %d", rec.Code)
				}
			} else {
				_, fail := h.runSearch(t.Context(), "test", 1, upstream.ChatMeta{})
				if fail == nil || fail.status != 403 {
					t.Errorf("unexpected search result %v", fail)
				}
			}
			st, _ := h.cfg.Pool.Status(a.UID)
			if !st.Disabled || st.InFlight != 0 || hits.Load() != 2 || forward.Load() != 0 || a.AccessTokenValue() != "fresh" {
				t.Fatalf("disabled=%v busy=%d calls=%d unexpected=%d", st.Disabled, st.InFlight, hits.Load(), forward.Load())
			}
		})
	}
}

func TestKeepaliveRefusalWithTruncatedBody(t *testing.T) {
	var hits atomic.Int32
	h, s, a := maintenanceFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !strings.HasSuffix(r.URL.Path, "/token/refresh") {
			fmt.Fprint(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[]}}}}`)
			return
		}
		w.Header().Set("Content-Length", "100")
		w.Header().Set("Retry-After", "7200")
		w.WriteHeader(429)
		fmt.Fprint(w, `{"code":11140,"msg":"unusual activity"`)
	})
	s.RunKeepaliveNow()
	s.RunKeepaliveNow()
	s.RunBalanceRefreshNow()
	st, _ := h.cfg.Pool.Status(a.UID)
	// A truncated response carries a wait, but cannot confirm the token
	// outcome or an account restriction. Stop until a new login is available.
	if hits.Load() != 1 || st.Disabled || !st.Paused || h.AllowMaintenance(a) || h.OperationWait(a, upstream.OpRefresh) < 119*time.Minute {
		t.Fatalf("truncated body: calls=%d disabled=%v", hits.Load(), st.Disabled)
	}
}
