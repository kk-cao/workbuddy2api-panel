package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestKeepaliveMarksRenewDeadAndRespectsSessionDeadFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"code":12153,"msg":"Offline user session not found"}`))
	}))
	defer srv.Close()

	p := pool.New("")
	p.Add(&auth.Auth{
		UID: "u1", AccessToken: "at-valid", RefreshToken: "rt-1",
		ExpiresAt: time.Now().Add(20 * 24 * time.Hour).Unix(),
	})
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, WebBaseCN: srv.URL}
	s := New(Config{Pool: p, Upstream: up})

	// AT 未过期且 SessionDeadFails==0 → 标不可续期，不计死。
	s.RunKeepaliveNow()
	st, _ := p.Status("u1")
	if !st.RenewDead || st.SessionDeadFails != 0 {
		t.Fatalf("want RenewDead=true SessionDeadFails=0, got %+v", st)
	}

	// The rejected refresh cannot be reused to manufacture another strike.
	p.NoteSessionDead("u1")
	s.RunKeepaliveNow()
	st, _ = p.Status("u1")
	if st.SessionDeadFails != 1 || !st.RenewDead {
		t.Fatalf("rejected refresh counted twice: %+v", st)
	}
}

func TestManualKeepaliveSkipsDisabledAccount(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte(`{"code":0,"data":{"accessToken":"at-new","expiresIn":3600}}`))
	}))
	defer srv.Close()

	p := pool.New("")
	a := &auth.Auth{UID: "u1", AccessToken: "at-old", RefreshToken: "rt-1", ExpiresAt: 1}
	p.Add(a)
	p.Disable("u1", "12153 session dead")
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, WebBaseCN: srv.URL}
	s := New(Config{Pool: p, Upstream: up})

	// 排程路径不碰禁用号
	s.runKeepalive(context.Background(), false)
	if calls.Load() != 0 {
		t.Fatalf("scheduled keepalive touched disabled account: calls=%d", calls.Load())
	}
	// 手动全量保活也不能重试已停用账号。
	s.RunKeepaliveNow()
	if calls.Load() != 0 || a.AccessTokenValue() != "at-old" {
		t.Fatalf("manual keepalive touched disabled account: calls=%d", calls.Load())
	}
}
