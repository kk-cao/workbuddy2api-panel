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
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: 1}
	s := healScheduler(t, srv.URL, a)

	thresh := pool.SessionDeadThreshold()
	for i := 1; i < thresh; i++ {
		s.RunBalanceRefreshNow()
		st, _ := s.cfg.Pool.Status("u1")
		if st.Disabled {
			t.Fatalf("第 %d/%d 次不应提前禁用", i, thresh)
		}
	}
	s.RunBalanceRefreshNow()
	st, _ := s.cfg.Pool.Status("u1")
	if !st.Disabled {
		t.Fatalf("第 %d 次 401+12153 应触发禁用: %+v", thresh, st)
	}
	if f.refresh != thresh {
		t.Fatalf("refresh 调用=%d want %d", f.refresh, thresh)
	}
}

func TestBalanceProbe401RefreshOKIsDegradedToken(t *testing.T) {
	f := &healFake{}
	srv := f.server(t)
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: 1}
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
		s.noteBalanceAuthFailure(a, "u1", err)
	}
	if f.refresh != 0 {
		t.Fatalf("非 401 不该触发 refresh 求证，实际 %d 次", f.refresh)
	}
	// 确认此前未累积任何 session dead：需要完整走满 thresh 轮 401+12153 才会禁用。
	f.mu.Lock()
	f.sessionDie = true
	f.mu.Unlock()
	for i := 1; i < pool.SessionDeadThreshold(); i++ {
		s.RunBalanceRefreshNow()
		if st, _ := s.cfg.Pool.Status("u1"); st.Disabled {
			t.Fatalf("非 401 不应提前消耗 session dead 计数（第 %d 轮禁用）", i)
		}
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
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: 1}
	s := healScheduler(t, srv.URL, a)

	for i := 0; i < pool.SessionDeadThreshold(); i++ {
		s.RunBalanceRefreshNow()
	}
	if st, _ := s.cfg.Pool.Status("u1"); !st.Disabled {
		t.Fatalf("本地化 12153 文案连败达阈应禁用: %+v", st)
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

func TestBalanceProbe401SessionDeadButUsableBackoffAndLogOnce(t *testing.T) {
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

	// 第 1 轮：SessionDeadButUsable 命中，标 RenewDead、进退避窗口、日志带 kind=expired。
	s.RunBalanceRefreshNow()
	st, _ := s.cfg.Pool.Status("u1")
	if !st.RenewDead || st.Disabled || st.SessionDeadFails != 0 {
		t.Fatalf("首次 RT 失效但 AT 有效应只标 RenewDead: %+v", st)
	}
	if f.refresh != 1 {
		t.Fatalf("首次 refresh=%d want 1", f.refresh)
	}
	if !strings.Contains(logs.String(), "kind=expired") {
		t.Fatalf("RT 失效日志缺少 kind=expired: %s", logs.String())
	}

	// 第 2~4 轮（退避窗口内）：不重复调 RefreshToken，跳过日志仅打印 1 条。
	for i := 0; i < 3; i++ {
		s.RunBalanceRefreshNow()
	}
	if f.refresh != 1 {
		t.Fatalf("退避窗口内不应重复 refresh，实际=%d want 1", f.refresh)
	}
	if got := strings.Count(logs.String(), "本轮跳过 refresh"); got != 1 {
		t.Fatalf("单退避窗口跳过日志应仅打印 1 次，实际=%d\n%s", got, logs.String())
	}

	// 窗口过期后：可再次探测 RefreshToken，并开启新一轮退避窗口（跳过日志允许再打 1 条）。
	s.authHealMu.Lock()
	s.authHealAt["u1"] = authHealStamp{time.Now().Add(-authHealBackoff - time.Minute), 1}
	s.authHealMu.Unlock()

	s.RunBalanceRefreshNow()
	if f.refresh != 2 {
		t.Fatalf("窗口过期后应再次 refresh，实际=%d want 2", f.refresh)
	}
	s.RunBalanceRefreshNow()
	s.RunBalanceRefreshNow()
	if f.refresh != 2 {
		t.Fatalf("新退避窗口内不应重复 refresh，实际=%d want 2", f.refresh)
	}
	if got := strings.Count(logs.String(), "本轮跳过 refresh"); got != 2 {
		t.Fatalf("新窗口跳过日志应累计 2 次，实际=%d\n%s", got, logs.String())
	}

	// 账号余额探测恢复成功：清理退避与跳过标记，再次 401 可立即探测。
	f.mu.Lock()
	f.probeOK = true
	f.mu.Unlock()
	s.RunBalanceRefreshNow()

	f.mu.Lock()
	f.probeOK = false
	f.mu.Unlock()
	s.RunBalanceRefreshNow()
	if f.refresh != 3 {
		t.Fatalf("账号恢复后再次 401 应立即探测 refresh，实际=%d want 3", f.refresh)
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
	if !st.Disabled {
		t.Fatalf("真死号不应被退避延迟，应连续达阈禁用: %+v", st)
	}
	if f.refresh != remain {
		t.Fatalf("真死号每轮应继续求证 refresh=%d want %d", f.refresh, remain)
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
