package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

const gatewayUnauthorized = "<html><title>401 Authorization Required</title></html>"

func TestGateway401DuringSharedPreRefresh(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				block := make(chan struct{})
				h, n := guardedTestHandler(t, 1, func(i int) (int, string, bool) { <-block; return 401, gatewayUnauthorized, false })
				h.cfg.Upstream.Maintenance = h
				a := h.cfg.Pool.AuthByUID(realm + "-0")
				a.Lock()
				a.ExpiresAt = 1
				a.RefreshToken = "fixture"
				a.Unlock()
				var wg sync.WaitGroup
				for i := range 3 {
					wg.Go(func() { protectedChat(h, realm+":glm-5.2", fmt.Sprint(i), false, "") })
				}
				synctest.Wait()
				during, _ := h.cfg.Pool.Status(a.UID)
				close(block)
				wg.Wait()
				st, _ := h.cfg.Pool.Status(a.UID)
				t.Logf("inFlight=%d exchange=%d breakerFails=%d breakerFor=%v strikes=%d", during.InFlight, n.Load(), st.BreakerFails, time.Until(st.BreakerUntil), st.ConsecutiveFails)
				if during.InFlight != 3 || n.Load() != 1 || st.BreakerUntil.After(time.Now()) || st.BreakerFails != 0 || st.ConsecutiveFails != 1 {
					t.Error("unexpected breaker or calls")
				}
			})
		})
	}
}

func TestGlobalDisabledStillServesCN(t *testing.T) {
	old := auth.GlobalEnabled()
	defer auth.SetGlobalEnabled(old)
	auth.SetGlobalEnabled(false)
	p := testPoolWith(&auth.Auth{UID: "cn", Domain: "www.codebuddy.cn", AccessToken: "cn", ExpiresAt: 9999999999}, &auth.Auth{UID: "us", Domain: "www.codebuddy.ai", AccessToken: "us", ExpiresAt: 9999999999})
	defer p.Close()
	p.SetCredits("us", 1000000, 1000000)
	calls := 0
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		calls++
		if authz != "Bearer cn" {
			t.Error("wrong credential")
		}
		return 200, sseOK, true
	})
	h := NewHandler(Config{Pool: p, Upstream: up, MaxRotate: 3, GlobalEnabled: false, PromptMode: "passthrough"})
	up.Maintenance = h
	w := protectedChat(h, "cn:glm-5.2", "mixed", false, "")
	t.Logf("CN candidates=%v http=%d calls=%d", p.AvailableUIDsForRealm("cn"), w.Code, calls)
	if w.Code != 200 || calls != 1 || len(p.AvailableUIDsForRealm("cn")) != 1 {
		t.Error("CN not served")
	}
}

func TestLateRefreshRestrictionPreserved(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		entered, release := make(chan struct{}), make(chan struct{})
		h, n := guardedTestHandler(t, 1, func(int) (int, string, bool) {
			close(entered)
			<-release
			return 401, `{"code":11140,"msg":"request illegal"}`, false
		})
		h.cfg.Upstream.Maintenance = h
		a := h.cfg.Pool.AuthByUID(realm + "-0")
		a.Lock()
		a.ExpiresAt = 1
		a.RefreshToken = "old"
		a.Unlock()
		done := make(chan int, 1)
		go func() { done <- protectedChat(h, realm+":glm-5.2", "hold", false, "").Code }()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("no refresh")
		}
		next := &auth.Auth{UID: a.UID, Domain: a.DomainValue(), AccessToken: "next", RefreshToken: "new", ExpiresAt: 9999999999}
		next.BackfillRealm()
		h.cfg.Pool.AddLogin(next)
		close(release)
		code := <-done
		st, _ := h.cfg.Pool.Status(a.UID)
		t.Logf("%s calls=%d http=%d disabled=%v restricted=%v dispatchAllowed=%v", realm, n.Load(), code, st.Disabled, st.UpstreamRestricted, h.cfg.Pool.DispatchStillAllowed(next))
		if !st.UpstreamRestricted || h.cfg.Pool.DispatchStillAllowed(next) || n.Load() != 1 || code != 403 {
			t.Error("11140 lost")
		}
	}
}

func TestGateway401AfterInPlaceRotation(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		entered, release := make(chan struct{}), make(chan struct{})
		h, _ := guardedTestHandler(t, 1, func(i int) (int, string, bool) {
			switch i {
			case 1:
				close(entered)
				<-release
				return 401, `{"code":12153,"msg":"Offline user session not found"}`, false
			case 2:
				return 200, `{"code":0,"data":{"accessToken":"rotated","refreshToken":"rotated-rt","expiresIn":3600}}`, false
			default:
				return 200, `{"code":0,"data":{}}`, false
			}
		})
		h.cfg.Upstream.Maintenance = h
		a := h.cfg.Pool.AuthByUID(realm + "-0")
		a.Lock()
		a.RefreshToken = "fixture-rt"
		a.Unlock()
		done := make(chan int, 1)
		go func() { done <- protectedChat(h, realm+":glm-5.2", "chat", false, "").Code }()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("no chat")
		}
		gen := h.cfg.Pool.CredGenFor(a)
		err := h.cfg.Upstream.RefreshToken(a)
		close(release)
		<-done
		st, _ := h.cfg.Pool.Status(a.UID)
		t.Logf("%s err=%v rotated=%v generation=%d->%d disabled=%v reason=%s", realm, err, a.AccessTokenValue() == "rotated", gen, h.cfg.Pool.CredGenFor(a), st.Disabled, st.DisabledReason)
		if err != nil || st.Disabled {
			t.Error("old response disabled rotated token")
		}
	}
}

func TestGateway401OnlyMergesNonterminalUnauthorized(t *testing.T) {
	h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 401, gatewayUnauthorized, false })
	for _, uid := range []string{"cn-0", "global-0"} {
		login := h.cfg.Pool.LoginAttempt(h.cfg.Pool.AuthByUID(uid))
		for _, status := range []int{401, 401, 400, 400, 401} {
			h.applyErrorPolicy(login, upstream.ErrClient, "", "", &upstream.Error{Status: status, Kind: upstream.ErrClient})
		}
		if st, _ := h.cfg.Pool.Status(uid); st.ConsecutiveFails != 3 || st.Disabled {
			t.Fatalf("%s unrelated failures merged", uid)
		}
		h.applyErrorPolicy(login, upstream.ErrSessionDead, "", "", &upstream.Error{Status: 401, Kind: upstream.ErrSessionDead})
		if st, _ := h.cfg.Pool.Status(uid); !st.Disabled {
			t.Fatalf("%s dropped real session failure", uid)
		}
	}
}

func TestDisabledGlobalDoesNotSendCredentialsToCN(t *testing.T) {
	h, n := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 401, gatewayUnauthorized, false })
	h.cfg.Upstream.Maintenance = h
	h.cfg.GlobalEnabled = false
	h.cfg.Upstream.GlobalEnabled = false
	enabled := auth.GlobalEnabled()
	auth.SetGlobalEnabled(false)
	defer auth.SetGlobalEnabled(enabled)
	for _, domain := range []string{"www.workbuddy.ai", "www.codebuddy.ai"} {
		a := &auth.Auth{UID: domain, Domain: domain, AccessToken: "old", RefreshToken: "fixture", ExpiresAt: 1}
		a.BackfillRealm()
		h.cfg.Pool.Add(a)
		if h.BeforeSend(a, "") == nil || h.BeforeSend(a, upstream.OpSearch) == nil {
			t.Error("allowed disabled global dispatch")
		}
		_, stop := h.prepareDispatch(context.Background(), a)
		if stop == nil || n.Load() != 0 {
			t.Errorf("allowed disabled global refresh: calls=%d", n.Load())
		}
	}
}

func TestGateway401Burst(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			h, n := guardedTestHandler(t, 1, func(int) (int, string, bool) {
				return 401, gatewayUnauthorized, false
			})
			for i := range 6 {
				w := protectedChat(h, realm+":glm-5.2", fmt.Sprint(i), i%2 == 0, "")
				if w.Code < 400 {
					t.Fatalf("upstream denial reported as success: %d", w.Code)
				}
			}
			st, _ := h.cfg.Pool.Status(realm + "-0")
			// Subsequent independent requests during the hold must not reach upstream.
			if n.Load() != 1 || st.ConsecutiveFails != 1 || !st.Cooling || !st.DegradeUntil.IsZero() || st.Disabled || st.InFlight != 0 {
				t.Fatalf("sent=%d strikes=%d degraded=%t disabled=%t in_flight=%d", n.Load(), st.ConsecutiveFails, !st.DegradeUntil.IsZero(), st.Disabled, st.InFlight)
			}
		})
	}
}

func TestGateway401ConcurrentAccounts(t *testing.T) {
	h, _ := guardedTestHandler(t, 2, func(int) (int, string, bool) { return 401, gatewayUnauthorized, false })
	var wg sync.WaitGroup
	for _, s := range h.cfg.Pool.List() {
		for range 32 {
			wg.Go(func() {
				h.applyErrorPolicy(h.cfg.Pool.LoginAttempt(h.cfg.Pool.AuthByUID(s.UID)), upstream.ErrClient, gatewayUnauthorized, "", &upstream.Error{Kind: upstream.ErrClient, Status: http.StatusUnauthorized})
			})
		}
	}
	wg.Wait()
	for _, s := range h.cfg.Pool.List() {
		if s.ConsecutiveFails != 1 || !s.DegradeUntil.IsZero() {
			t.Errorf("%s: strikes=%d degraded=%t", s.UID, s.ConsecutiveFails, !s.DegradeUntil.IsZero())
		}
	}
}

func TestGateway401LateResponseAfterLogin(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, body := range []string{gatewayUnauthorized, `{"code":12153,"msg":"Offline user session not found"}`} {
			t.Run(realm, func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) {
					close(entered)
					<-release
					return 401, body, false
				})
				done := make(chan struct{})
				go func() {
					defer close(done)
					protectedChat(h, realm+":glm-5.2", "late", false, "")
				}()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					close(release)
					t.Fatal("no outgoing chat")
				}
				id := realm + "-0"
				a := &auth.Auth{UID: id, Domain: h.cfg.Pool.AuthByUID(id).DomainValue(), AccessToken: "new", RefreshToken: "new-rt", ExpiresAt: 9999999999}
				a.BackfillRealm()
				h.cfg.Pool.AddLogin(a)
				close(release)
				<-done
				st, _ := h.cfg.Pool.Status(id)
				if st.Disabled || st.ConsecutiveFails != 0 || st.InFlight != 0 {
					t.Fatalf("late denial applied to new login: disabled=%t strikes=%d in_flight=%d", st.Disabled, st.ConsecutiveFails, st.InFlight)
				}
			})
		}
	}
}
