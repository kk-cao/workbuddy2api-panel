package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// Exercise the production handlers with synthetic credentials and in-memory HTTP.
func TestAccountStops(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		model := region + ":glm-5.2"
		t.Run(region+"/firewall", func(t *testing.T) {
			h, n := guardedTestHandler(t, 3, func(k int) (int, string, bool) {
				if k <= 2 {
					return 403, "<html>Forbidden</html>", false
				}
				return 200, sseOK, true
			})
			h.cfg.Upstream.Maintenance = h
			w1 := protectedChat(h, model, "a", false, "")
			w2 := protectedChat(h, model, "b", false, "")
			held := h.wafIP.active()
			before := n.Load()
			w3 := protectedChat(h, model, "c", false, "")
			if w1.Code != 403 || w2.Code != 403 || w3.Code != 503 || w3.Header().Get("X-Should-Retry") != "false" || w3.Header().Get("Retry-After") == "" {
				t.Fatalf("unexpected statuses %d %d %d (%v)", w1.Code, w2.Code, w3.Code, w3.Header())
			}
			a := h.cfg.Pool.AuthByUID(region + "-2")
			if h.AllowMaintenance(a) {
				t.Fatal("maintenance admitted")
			}
			if _, failure := h.runSearch(context.Background(), "hello", 1, upstream.ChatMeta{}); failure == nil || failure.status != 503 {
				t.Fatal("search admitted")
			}
			if n.Load() != before {
				t.Fatalf("upstream calls during hold: %d", n.Load()-before)
			}
			if !held || before != 2 {
				t.Fatal("missing test precondition")
			}
		})
		t.Run(region+"/renewal", func(t *testing.T) {
			var refreshes, chats int
			up := &upstream.Client{HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				status, data, ct := 200, sseOK, "text/event-stream"
				if strings.Contains(r.URL.Path, "refresh") || strings.Contains(r.URL.Path, "token") {
					refreshes++
					status, data, ct = 400, `{"code":12153,"msg":"refresh token revoked"}`, "application/json"
				} else {
					chats++
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(data))}, nil
			})}, ChatBaseCN: "https://fake.example", BillingBaseCN: "https://fake.example", GlobalEnabled: true}
			domain := "www.codebuddy.cn"
			if region == "global" {
				domain = "www.workbuddy.ai"
			}
			a := &auth.Auth{UID: "fake-renewal", Domain: domain, AccessToken: "fixture", RefreshToken: "fixture-renew", ExpiresAt: time.Now().Add(2 * time.Minute).Unix()}
			a.BackfillRealm()
			p := testPoolWith(a)
			t.Cleanup(p.Close)
			h := NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true, RefreshSkew: 10 * time.Minute})
			up.Maintenance = h
			for k := 0; k < 3; k++ {
				protectedChat(h, model, fmt.Sprint(k), false, "")
			}
			st, _ := p.Status(a.UID)
			if refreshes != 1 || chats != 0 || !st.Disabled || h.AllowMaintenance(a) {
				t.Fatalf("renewals=%d chats=%d status=%+v", refreshes, chats, st)
			}
			if st.RenewDeadKind != "revoked" {
				t.Fatal("missing test precondition")
			}
		})
		t.Run(region+"/reloadWait", func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state.json")
			newAccount := func() *auth.Auth {
				domain := "www.codebuddy.cn"
				if region == "global" {
					domain = "www.workbuddy.ai"
				}
				a := &auth.Auth{UID: "fixture-wait", Domain: domain, AccessToken: "fixture", ExpiresAt: 9999999999}
				a.BackfillRealm()
				return a
			}
			newHandler := func() *Handler {
				p := pool.New(state)
				a := newAccount()
				p.SyncToDir([]*auth.Auth{a})
				p.SetCredits(a.UID, 1000, 0)
				up := newFakeUpstream(t, func(string) (int, string, bool) {
					return 429, `{"code":6006,"msg":"rate limited","retry_after":14400}`, false
				})
				up.GlobalEnabled = true
				h := NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true})
				up.Maintenance = h
				return h
			}
			h := newHandler()
			w := protectedChat(h, model, "delay", false, "")
			before := h.dispatch.paused(region, "glm-5.2", time.Now())
			if before == nil || w.Code != 429 {
				t.Fatal("missing test precondition")
			}
			h.cfg.Pool.Flush()
			h.cfg.Pool.Close()
			h2 := newHandler()
			defer h2.cfg.Pool.Close()
			after := h2.dispatch.paused(region, "glm-5.2", time.Now())
			wait := h2.cfg.Pool.RetryAfter(region, "glm-5.2")
			if w.Header().Get("Retry-After") != "14400" || before.wait < 239*time.Minute || after == nil || after.wait < 239*time.Minute || wait < 239*time.Minute {
				t.Fatalf("before=%+v after=%+v account=%s", before, after, wait)
			}
			if h2.dispatch.paused(otherRealm(region), "glm-5.2", time.Now()) != nil || h2.dispatch.paused(region, "other", time.Now()) != nil {
				t.Fatal("route hold leaked across models or regions")
			}
			// The same model must remain blocked for other eligible accounts too.
			fresh := newAccount()
			fresh.UID = "unaffected"
			h2.cfg.Pool.Add(fresh)
			h2.cfg.Pool.SetCredits(fresh.UID, 1000, 0)
			got := protectedChat(h2, model, "again", true, "")
			if got.Code != 429 || !strings.Contains(got.Body.String(), "upstream_cooldown") {
				t.Fatalf("lost hold after restart: %d %v", got.Code, got.Body)
			}
		})
		t.Run(region+"/accountState", func(t *testing.T) {
			h, n := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 403, `{"code":11140,"msg":"unusual activity"}`, false })
			w := protectedChat(h, model, "restriction", false, "")
			id := region + "-0"
			p := h.cfg.Pool
			st, _ := p.Status(id)
			if !st.Disabled || n.Load() != 1 || w.Code != 403 {
				t.Fatal("missing test precondition")
			}
			a := &auth.Auth{UID: id, AccessToken: "replacement", ExpiresAt: 9999999999, Domain: p.AuthByUID(id).DomainValue()}
			a.BackfillRealm()
			// Neither a direct credential replacement nor a manual revive clears this stop.
			p.Add(a)
			added, _ := p.Status(id)
			p.Revive(id)
			revived, _ := p.Status(id)
			if !added.Disabled || !revived.Disabled || !revived.UpstreamRestricted || p.DispatchStillAllowed(a) {
				t.Fatal("login or revive cleared platform restriction")
			}
		})
	}
}

func TestFirewallActivatesDuringPreRefresh(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		t.Run(region, func(t *testing.T) {
			var h *Handler
			var attempts int
			up := newFakeUpstream(t, func(string) (int, string, bool) {
				attempts++
				h.wafIP.noteWaf("one")
				h.wafIP.noteWaf("two")
				return 200, `{"code":0,"data":{"accessToken":"rotated","refreshToken":"rotated-rt","expiresIn":3600}}`, false
			})
			up.GlobalEnabled = true
			a := &auth.Auth{UID: "original", AccessToken: "fixture", RefreshToken: "fixture-rt", ExpiresAt: 1, Domain: "www.codebuddy.cn"}
			if region == "global" {
				a.Domain = "www.workbuddy.ai"
			}
			a.BackfillRealm()
			p := testPoolWith(a)
			defer p.Close()
			h = NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true})
			up.Maintenance = h
			w := protectedChat(h, region+":glm-5.2", "new", false, "")
			if attempts != 1 || w.Code != 503 || w.Header().Get("X-Should-Retry") != "false" {
				t.Fatalf("attempts=%d status=%d", attempts, w.Code)
			}
			if err := up.RefreshToken(a); err == nil || attempts != 1 {
				t.Fatal("direct token exchange during hold")
			}
			if _, err := up.Search(context.Background(), a, "hello", 1, upstream.ChatMeta{}); err == nil || attempts != 1 {
				t.Fatal("direct search during hold")
			}
			if _, _, err := up.UserResource(a); err == nil || attempts != 1 {
				t.Fatal("balance during hold")
			}
			st, _ := p.Status(a.UID)
			if st.InFlight != 0 || st.Disabled {
				t.Fatalf("bad status after local refusal: %+v", st)
			}
		})
	}
}

func TestRevocationAcrossServices(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, op := range []string{"keepalive", "search", "balance"} {
			t.Run(fmt.Sprintf("global=%v/%s", global, op), func(t *testing.T) {
				var refreshes, other atomic.Int32
				h, s, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/refresh") {
						refreshes.Add(1)
						fmt.Fprint(w, `{"code":12153,"msg":"refresh token revoked"}`)
						return
					}
					other.Add(1)
					w.WriteHeader(401)
				})
				switch op {
				case "keepalive":
					s.RunKeepaliveNow()
				case "search":
					a.ExpiresAt = time.Now().Add(90 * time.Second).Unix()
					_, failure := h.runSearch(context.Background(), "example", 1, upstream.ChatMeta{})
					if failure == nil || failure.status != 403 {
						t.Fatal("revoked refresh allowed search")
					}
				case "balance":
					// An ordinary balance rejection can only initiate renewal
					// near expiry, never against an otherwise long-lived login.
					a.ExpiresAt = time.Now().Add(90 * time.Second).Unix()
					s.RunBalanceRefreshNow()
				}
				st, _ := h.cfg.Pool.Status(a.UID)
				if !st.Disabled || st.RenewDeadKind != "revoked" || st.UpstreamRestricted {
					t.Fatalf("unexpected state: %+v", st)
				}
				initial := other.Load()
				s.RunKeepaliveNow()
				s.RunCheckinNow()
				s.RunBalanceRefreshNow()
				protectedChat(h, a.Realm()+":glm-5.2", "again", false, "")
				if refreshes.Load() != 1 || other.Load() != initial || (op != "balance" && initial != 0) {
					t.Fatalf("refresh=%d initial=%d other=%d", refreshes.Load(), initial, other.Load())
				}
			})
		}
	}
}

func TestExplicitServiceWaitRestored(t *testing.T) {
	for _, status := range []int{403, 429, 500, 503} {
		p := pool.New(filepath.Join(t.TempDir(), "wait.json"))
		a := &auth.Auth{UID: "first", AccessToken: "fixture", ExpiresAt: 9999999999}
		p.Add(a)
		up := newFakeUpstream(t, func(string) (int, string, bool) { return status, `{"msg":"busy","retry_after":14400}`, false })
		h := NewHandler(Config{Pool: p, Upstream: up})
		protectedChat(h, "cn:glm-5.2", "first", false, "")
		h.dispatch.success("cn", "glm-5.2", time.Now())
		h.dispatch.loadFailure("cn", "glm-5.2", 503, time.Second, time.Now())
		h = NewHandler(Config{Pool: p, Upstream: up})
		if got := h.dispatch.paused("cn", "glm-5.2", time.Now()); got == nil || got.wait < 239*time.Minute {
			t.Fatalf("status %d lost explicit wait: %+v", status, got)
		}
		p.Close()
	}
}
