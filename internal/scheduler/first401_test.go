package scheduler

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestPreventFirst401BalancePreflight(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, realm := range []string{"cn", "global"} {
		for _, scenario := range []string{"expired", "unknown", "expired-revoked", "missing-refresh", "server-wait", "balance-wait", "refresh-wait", "paused", "unverified", "busy", "fresh-denied", "concurrent", "cancelled", "denied-after-refresh", "revoked-after-refresh", "session-after-refresh", "keepalive-first", "cancel-waiter", "cancel-before-recovery"} {
			t.Run(realm+"/"+scenario, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					p := pool.New("")
					defer p.Close()
					domain := "www.workbuddy.cn"
					if realm == "global" {
						domain = "www.workbuddy.ai"
					}
					a := &auth.Auth{UID: "fixture", Domain: domain, AccessToken: "old", RefreshToken: "one", ExpiresAt: time.Now().Add(-time.Minute).Unix()}
					if scenario == "unknown" {
						a.ExpiresAt = 0
					}
					if scenario == "missing-refresh" {
						a.RefreshToken = ""
					}
					if scenario == "fresh-denied" || scenario == "cancel-before-recovery" {
						a.ExpiresAt = time.Now().Add(2 * time.Minute).Unix()
					}
					a.BackfillRealm()
					p.Add(a)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					switch scenario {
					case "server-wait":
						p.CooldownSoftRate(a.UID, time.Minute, time.Now().Add(time.Hour), "test")
					case "balance-wait":
						p.HoldOperation(a, upstream.OpBalance, time.Hour)
					case "refresh-wait":
						p.HoldOperation(a, upstream.OpRefresh, time.Hour)
					case "paused":
						p.Pause(a.UID)
					case "unverified":
						p.CheckDeniedSession(p.LoginAttempt(a), "", 0)
					case "busy":
						if !p.Acquire(a.UID) {
							t.Fatal("no lease")
						}
						defer p.Release(a.UID)
					case "cancelled":
						cancel()
					}
					var calls, renewed, profiles, billing, invalid atomic.Int32
					started, release := make(chan struct{}), make(chan struct{})
					client := &http.Client{Transport: renewalRoundTrip(func(r *http.Request) (*http.Response, error) {
						calls.Add(1)
						body, code := "{}", 200
						switch {
						case strings.HasSuffix(r.URL.Path, "/token/refresh"):
							if renewed.Add(1) == 1 && (scenario == "concurrent" || scenario == "keepalive-first" || scenario == "cancel-waiter") {
								close(started)
								<-release
							}
							body = `{"code":0,"data":{"accessToken":"valid-new","refreshToken":"next","expiresIn":86400}}`
							if scenario == "expired-revoked" {
								code = 401
								body = `{"code":12153,"msg":"refresh token revoked"}`
							}
						case strings.HasSuffix(r.URL.Path, "/account"):
							profiles.Add(1)
							body = `{"code":0,"data":{"uid":"fixture"}}`
						default:
							billing.Add(1)
							if r.Header.Get("Authorization") != "Bearer valid-new" && scenario != "fresh-denied" && scenario != "cancel-before-recovery" {
								invalid.Add(1)
								code = 401
							}
							body = `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CapacitySize":100,"CapacityRemain":45}]}},"Packages":[{"PackageCode":"paid","CycleTotalCapacity":100,"CycleRemainCapacity":45}]}}`
							switch scenario {
							case "fresh-denied", "denied-after-refresh":
								code = 401
								body = "unauthorized"
							case "revoked-after-refresh":
								code = 401
								body = `{"code":12153,"msg":"Offline user session not found"}`
							case "session-after-refresh":
								code = 401
								body = `{"error":"invalid_token","error_description":"session expired or invalid"}`
							case "cancel-before-recovery":
								cancel()
								code = 401
								body = "unauthorized"
							}
						}
						return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
					})}
					up := &upstream.Client{HTTP: client, GlobalEnabled: true, ChatBaseCN: "https://example.invalid", ChatBaseGlobal: "https://example.invalid", BillingBaseCN: "https://example.invalid", BillingBaseGlobal: "https://example.invalid", WebBaseCN: "https://example.invalid"}
					s := New(Config{Pool: p, Upstream: up})
					if scenario == "keepalive-first" || scenario == "cancel-waiter" {
						var wg sync.WaitGroup
						wg.Go(s.RunKeepaliveNow)
						<-started
						done := make(chan struct{})
						wg.Go(func() { defer close(done); s.refreshBalances(ctx, false) })
						synctest.Wait()
						if scenario == "cancel-waiter" {
							cancel()
							synctest.Wait()
							select {
							case <-done:
							default:
								t.Error("cancelled waiter still blocked")
							}
						}
						close(release)
						wg.Wait()
					} else if scenario == "concurrent" {
						var wg sync.WaitGroup
						wg.Go(s.RunBalanceRefreshNow)
						<-started
						for range 8 {
							wg.Go(s.RunBalanceRefreshNow)
							wg.Go(s.RunKeepaliveNow)
						}
						synctest.Wait()
						close(release)
						wg.Wait()
					} else {
						s.refreshBalances(ctx, false)
					}
					st, _ := p.Status(a.UID)
					if invalid.Load() != 0 {
						t.Fatal("expired bearer sent to a resource endpoint")
					}
					switch scenario {
					case "expired", "unknown", "concurrent", "fresh-denied", "keepalive-first":
						if renewed.Load() != 1 || profiles.Load() != 1 || billing.Load() < 1 || st.Disabled || st.Paused {
							t.Fatalf("renewals=%d profile=%d resource=%d pause=%t", renewed.Load(), profiles.Load(), billing.Load(), st.Paused)
						}
						if scenario != "fresh-denied" && (st.Credits != 45 || s.BalanceRefreshedAt().IsZero()) {
							t.Errorf("missing balance after exchange, credits=%d", st.Credits)
						}
						if scenario == "expired" || scenario == "unknown" || scenario == "concurrent" {
							if len(up.AuthEvents()) != 1 || up.AuthEvents()[0].Result != "renewed" || up.AuthEvents()[0].Source != "balance" {
								t.Fatal("missing or duplicate renewal outcome")
							}
						}
					case "denied-after-refresh", "revoked-after-refresh", "session-after-refresh":
						before := calls.Load()
						s.RunBalanceRefreshNow()
						s.RunKeepaliveNow()
						if calls.Load() != before || renewed.Load() != 1 || billing.Load() != 1 || !s.BalanceRefreshedAt().IsZero() || p.CanMaintain(a) {
							t.Errorf("lost refusal or replay: calls=%d then=%d", before, calls.Load())
						}
						if scenario == "revoked-after-refresh" && !st.Disabled || scenario == "session-after-refresh" && !st.LoginVerificationRequired || scenario == "denied-after-refresh" && st.ConsecutiveFails != 1 {
							t.Error("incorrect post-renewal protection")
						}
					case "cancel-waiter":
						if renewed.Load() != 1 || billing.Load() != 0 || !s.BalanceRefreshedAt().IsZero() {
							t.Error("cancelled waiter queried or reported a balance")
						}
					case "cancel-before-recovery":
						if renewed.Load() != 0 || billing.Load() != 1 || !s.BalanceRefreshedAt().IsZero() {
							t.Error("cancelled job refreshed after 401")
						}
					case "expired-revoked":
						s.RunBalanceRefreshNow()
						if !st.Disabled || st.RenewDeadKind != "revoked" || calls.Load() != 1 {
							t.Fatal("revocation lost or replayed")
						}
					default:
						if !s.BalanceRefreshedAt().IsZero() {
							t.Errorf("unqueried balance marked fresh")
						}
						if calls.Load() != 0 {
							t.Fatalf("protected or busy session made %d calls", calls.Load())
						}
					}
				})
			})
		}
	}
}

func TestPreventFirst401ScheduledKeepalive(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			name                 string
			left                 time.Duration
			issued, manual, busy bool
			want                 int
		}{
			{"fresh", 28 * 24 * time.Hour, false, false, false, 0},
			{"above-window", 7*24*time.Hour + time.Minute, false, false, false, 0},
			{"within-window", 7 * 24 * time.Hour, false, false, false, 1},
			{"short-early", 30 * time.Minute, true, false, false, 0},
			{"short-due", 5 * time.Minute, true, false, false, 1},
			{"busy", 30 * time.Minute, false, false, true, 0},
			{"expired", -time.Minute, false, false, false, 1},
			{"unknown", 0, false, false, false, 1},
			{"manual", 28 * 24 * time.Hour, false, true, false, 1},
		} {
			t.Run(realm+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					domain := "www.workbuddy.cn"
					if realm == "global" {
						domain = "www.workbuddy.ai"
					}
					a := &auth.Auth{UID: "example", AccessToken: "access", RefreshToken: "refresh", Domain: domain, ExpiresAt: time.Now().Add(tc.left).Unix()}
					if tc.left == 0 {
						a.ExpiresAt = 0
					}
					if tc.issued {
						a.SetIssuedAt(time.Now().Add(tc.left - time.Hour))
					}
					a.BackfillRealm()
					p := pool.New("")
					defer p.Close()
					p.Add(a)
					if tc.busy {
						if !p.Acquire(a.UID) {
							t.Fatal("missing lease")
						}
						defer p.Release(a.UID)
					}
					var refresh, profile int
					cl := &http.Client{Transport: renewalRoundTrip(func(r *http.Request) (*http.Response, error) {
						body := `{"code":0,"data":{"uid":"example"}}`
						if strings.HasSuffix(r.URL.Path, "/token/refresh") {
							refresh++
							body = `{"code":0,"data":{"accessToken":"access2","refreshToken":"fixture-refresh-2","expiresIn":2419200}}`
						} else if strings.HasSuffix(r.URL.Path, "/account") {
							profile++
						} else {
							t.Errorf("unexpected request")
						}
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
					})}
					up := &upstream.Client{HTTP: cl, GlobalEnabled: true, ChatBaseCN: "https://example.invalid", ChatBaseGlobal: "https://example.invalid", WebBaseCN: "https://example.invalid"}
					s := New(Config{Pool: p, Upstream: up, KeepaliveHours: []int{22}})
					if tc.manual {
						s.RunKeepaliveNow()
					} else {
						s.runBatch(t.Context(), []taskKind{taskKeepalive})
						s.WaitBackground()
					}
					if refresh != tc.want || profile != tc.want {
						t.Fatalf("refresh=%d profile=%d want=%d", refresh, profile, tc.want)
					}
					if st, _ := p.Status(a.UID); st.Disabled || st.Paused || st.ConsecutiveFails > 0 {
						t.Fatal("unexpected account penalty")
					}
				})
			})
		}
	}
}
