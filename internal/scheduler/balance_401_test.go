package scheduler

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type healFake struct {
	mu         sync.Mutex
	refresh    int
	probe      int
	probeOK    bool
	sessionDie bool
	dieMsg     string
}

func (f *healFake) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/v2/plugin/auth/token/refresh") {
			f.refresh++
			if f.sessionDie {
				msg := f.dieMsg
				if msg == "" {
					msg = "Offline user session not found"
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"code":12153,"msg":%q}`, msg)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"code":0,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":5184000}}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/console/account") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"code":0,"data":{"uid":"u1"}}`)
			return
		}
		f.probe++
		if f.probeOK {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[]}}}}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func healScheduler(t *testing.T, srvURL string, a *auth.Auth) *Scheduler {
	t.Helper()
	up := &upstream.Client{HTTP: &http.Client{}, ChatBaseCN: srvURL, BillingBaseCN: srvURL, WebBaseCN: srvURL}
	p := pool.New("")
	p.Add(a)
	return New(Config{Pool: p, Upstream: up})
}

func TestBalanceProbe401RefreshSaysSessionDead(t *testing.T) {
	f := &healFake{sessionDie: true}
	srv := f.server(t)
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: time.Now().Add(2 * time.Minute).Unix()}
	s := healScheduler(t, srv.URL, a)

	for range pool.SessionDeadThreshold() {
		s.RunBalanceRefreshNow()
	}
	st, _ := s.cfg.Pool.Status("u1")
	if !st.Paused || st.Disabled || st.SessionDeadFails != 1 || !st.RenewDead || st.RenewDeadKind != "12153" || f.refresh != 1 || f.probe != 1 {
		t.Fatalf("one rejection must pause this login without replays: attempts=%d probes=%d status=%+v", f.refresh, f.probe, st)
	}
}

func TestBalanceProbe401RefreshOKIsDegradedToken(t *testing.T) {
	f := &healFake{}
	srv := f.server(t)
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: time.Now().Add(2 * time.Minute).Unix()}
	s := healScheduler(t, srv.URL, a)

	s.RunBalanceRefreshNow()
	st, _ := s.cfg.Pool.Status("u1")
	if st.Disabled {
		t.Fatalf("refresh 成功不该禁用: %+v", st)
	}
	if got := a.AccessTokenValue(); got != "at-new" {
		t.Fatalf("accessToken=%q want at-new", got)
	}
	if f.refresh != 1 {
		t.Fatalf("refresh 调用=%d want 1", f.refresh)
	}

	s.RunBalanceRefreshNow()
	if f.refresh != 1 {
		t.Fatalf("退避窗口内 refresh 调用=%d want 1", f.refresh)
	}
	if f.probe != 2 {
		t.Fatalf("余额探测=%d want 2", f.probe)
	}
}

func TestBalanceProbeNonAuthDoesNotRefresh(t *testing.T) {
	f := &healFake{}
	srv := f.server(t)
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: 1}
	s := healScheduler(t, srv.URL, a)

	for _, err := range []error{
		&upstream.Error{Kind: upstream.ErrUpstreamBusy, Status: http.StatusInternalServerError, Msg: "boom"},
		&upstream.Error{Kind: upstream.ErrSoftRate, Status: http.StatusTooManyRequests, Msg: "429 rate limit"},
		&upstream.Error{Kind: upstream.ErrClient, Status: http.StatusForbidden, Msg: "forbidden"},
	} {
		s.noteBalanceAuthFailure(t.Context(), a, s.cfg.Pool.LoginAttempt(a), err, true)
	}
	if f.refresh != 0 {
		t.Fatalf("非 401 不该触发 refresh 求证，实际 %d 次", f.refresh)
	}
	if st, _ := s.cfg.Pool.Status("u1"); st.SessionDeadFails != 0 || st.Paused || st.Disabled || st.RenewDead {
		t.Fatal("non-auth error changed login state")
	}
}

func TestAuthHealBackoffOnlyOnSuccess(t *testing.T) {
	s := New(Config{})
	if !s.allowAuthHeal("u1", 1) {
		t.Fatal("首次应允许求证")
	}
	s.noteAuthHeal("u1", 1)
	if s.allowAuthHeal("u1", 1) {
		t.Fatal("成功后应进入退避窗口")
	}
	s.authHealMu.Lock()
	s.authHealAt["u1"] = authHealStamp{time.Now().Add(-authHealBackoff - time.Minute), 1}
	s.authHealMu.Unlock()
	if !s.allowAuthHeal("u1", 1) {
		t.Fatal("窗口过期后应恢复求证")
	}
	if !s.allowAuthHeal("u2", 1) {
		t.Fatal("不同账号互不影响")
	}
	s.noteAuthHeal("u1", 1)
	if !s.allowAuthHeal("u1", 2) {
		t.Fatal("new login inherited old backoff")
	}
	s.noteAuthHeal("u1", 2)
	s.clearAuthHeal("u1", 1)
	if s.allowAuthHeal("u1", 2) {
		t.Fatal("old result cleared current backoff")
	}
}

func TestBalanceProbe401SessionDeadLocalizedMessage(t *testing.T) {
	f := &healFake{sessionDie: true, dieMsg: "会话已失效，请重新登录"}
	srv := f.server(t)
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: time.Now().Add(2 * time.Minute).Unix()}
	s := healScheduler(t, srv.URL, a)

	for i := 0; i < pool.SessionDeadThreshold(); i++ {
		s.RunBalanceRefreshNow()
	}
	if st, _ := s.cfg.Pool.Status("u1"); st.Disabled || !st.Paused || st.SessionDeadFails != 1 || f.refresh != 1 {
		t.Fatalf("localized 12153 must not be replayed or treated as revoked: %+v", st)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	var lb lockedBuffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&lb)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return &lb
}

func TestBalanceProbe401RejectedAccessAndExpiredRenewal(t *testing.T) {
	logs := captureLogs(t)
	f := &healFake{sessionDie: true, dieMsg: "refresh token expired"}
	srv := f.server(t)
	a := &auth.Auth{
		UID:          "u1",
		AccessToken:  "at-valid",
		RefreshToken: "rt-1",
		ExpiresAt:    time.Now().Add(24 * time.Hour).Unix(),
	}
	s := healScheduler(t, srv.URL, a)

	// Actual 401 outweighs the local expiration timestamp. Repeating the
	// maintenance timer cannot turn this into three server failures.
	s.RunBalanceRefreshNow()
	for range 4 {
		s.RunBalanceRefreshNow()
		s.RunKeepaliveNow()
	}
	st, _ := s.cfg.Pool.Status("u1")
	if !st.RenewDead || st.RenewDeadKind != "expired" || st.Disabled || !st.Paused || st.SessionDeadFails != 1 ||
		f.refresh != 1 || f.probe != 1 || !strings.Contains(logs.String(), "kind=expired") {
		t.Fatalf("unexpected login state: probes=%d exchanges=%d status=%+v", f.probe, f.refresh, st)
	}
	s.authHealMu.Lock()
	s.authHealAt = map[string]authHealStamp{"u1": {time.Now().Add(-authHealBackoff - time.Minute), 1}}
	s.authHealMu.Unlock()
	s.RunBalanceRefreshNow()
	if f.refresh != 1 || s.cfg.Pool.Revive("u1") {
		t.Fatal("old credential became usable without a new login")
	}
	f.mu.Lock()
	f.probeOK = true
	f.mu.Unlock()
	fresh := &auth.Auth{UID: a.UID, AccessToken: "fresh", RefreshToken: "new", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	s.cfg.Pool.AddLogin(fresh)
	s.RunBalanceRefreshNow()
	if f.probe != 2 || f.refresh != 1 || !s.cfg.Pool.DispatchStillAllowed(fresh) {
		t.Fatal("verified new login did not recover")
	}
}

func TestBalanceProbe401TrueDeadNotDelayedByBackoff(t *testing.T) {
	logs := captureLogs(t)
	f := &healFake{sessionDie: true, dieMsg: "refresh token expired"}
	srv := f.server(t)
	a := &auth.Auth{
		UID:          "u1",
		AccessToken:  "at-valid",
		RefreshToken: "rt-1",
		ExpiresAt:    time.Now().Add(24 * time.Hour).Unix(),
	}
	s := healScheduler(t, srv.URL, a)
	// 已有 1 次真实 401 死计数（SessionDeadFails>0）时，即使 AT 未过期也不能当 usable 退避。
	s.cfg.Pool.NoteSessionDead("u1")

	remain := pool.SessionDeadThreshold() - 1
	for i := 0; i < remain; i++ {
		s.RunBalanceRefreshNow()
	}
	st, _ := s.cfg.Pool.Status("u1")
	if st.Disabled || !st.Paused || st.SessionDeadFails != 2 || f.refresh != 1 {
		t.Fatal("one existing strike and one new rejection should pause without retransmission")
	}
	if !strings.Contains(logs.String(), "kind=expired") {
		t.Fatalf("真死日志缺少 kind=expired: %s", logs.String())
	}
	if strings.Contains(logs.String(), "本轮跳过 refresh") {
		t.Fatalf("真死号不应命中退避跳过: %s", logs.String())
	}
}

func TestLogAuthSkipOnceConcurrent(t *testing.T) {
	logs := captureLogs(t)
	s := New(Config{})
	s.noteAuthHeal("u1", 1)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.logAuthSkipOnce("u1", "u1")
		}()
	}
	wg.Wait()

	if got := strings.Count(logs.String(), "本轮跳过 refresh"); got != 1 {
		t.Fatalf("并发跳过日志应仅打印 1 次，实际=%d", got)
	}
}
