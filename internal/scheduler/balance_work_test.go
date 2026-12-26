package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestBackgroundBalanceSkipsBusyAndJoins(t *testing.T) {
	pl := pool.New("")
	defer pl.Close()
	pl.Add(&auth.Auth{UID: "test", AccessToken: "fixture", ExpiresAt: 9999999999})
	var n atomic.Int32
	first := make(chan struct{})
	gate := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(gate) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			close(first)
			<-gate
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"Response":{"Data":{"Accounts":[]}},"Packages":[]}}`))
	}))
	defer srv.Close()
	defer unblock()
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL}
	s := New(Config{Pool: pl, Upstream: up})
	if !pl.Acquire("test") {
		t.Fatal("cannot simulate busy account")
	}
	s.refreshBalances(context.Background(), true)
	if n.Load() != 0 || !s.BalanceRefreshedAt().IsZero() {
		t.Fatal("unnecessary background dispatch")
	}
	pl.Release("test")
	done := make(chan struct{})
	go func() { s.RunBalanceRefreshNow(); close(done) }()
	select {
	case <-first:
	case <-time.After(2 * time.Second):
		t.Fatal("no lookup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	s.refreshBalances(ctx, true)
	if n.Load() != 1 {
		t.Fatal("parallel duplicate balance check", n.Load())
	}
	unblock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stuck balance refresh")
	}
	if s.BalanceRefreshedAt().IsZero() {
		t.Fatal("manual refresh did not finish")
	}
	calls := n.Load()
	s.refreshBalances(context.Background(), true)
	if n.Load() != calls {
		t.Fatal("fresh manual snapshot should suppress idle polling")
	}
	s.RunBalanceRefreshNow()
	if n.Load() <= calls {
		t.Fatal("future lookups blocked")
	}
}

func TestDisabledScheduleIgnoresStaleWake(t *testing.T) {
	var growth atomic.Int32
	p := pool.New("")
	defer p.Close()
	s := New(Config{Pool: p, GrowthHook: func() { growth.Add(1) }})
	s.Reconfigure(nil, nil, nil, nil, nil, nil, true, true, true, true, true, true)
	s.runBatch(context.Background(), []taskKind{taskGrowth, taskBlackcat, taskActivity, taskTravel})
	if growth.Load() != 0 || s.ScheduledGrowthEnabled() {
		t.Fatal("stale wake ran a disabled task")
	}
}
