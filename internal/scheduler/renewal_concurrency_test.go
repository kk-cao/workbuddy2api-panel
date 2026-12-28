package scheduler

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type renewalRoundTrip func(*http.Request) (*http.Response, error)

func (f renewalRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConcurrentMaintenanceOneSessionStrike(t *testing.T) {
	for _, domain := range []string{"www.codebuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := pool.New("")
				defer p.Close()
				a := &auth.Auth{UID: "u1", Domain: domain, AccessToken: "old", RefreshToken: "fixture", ExpiresAt: 1}
				a.BackfillRealm()
				p.Add(a)
				var calls atomic.Int32
				hold := make(chan struct{})
				client := &http.Client{Transport: renewalRoundTrip(func(r *http.Request) (*http.Response, error) {
					if !strings.HasSuffix(r.URL.Path, "/token/refresh") {
						t.Error("unexpected endpoint")
					}
					calls.Add(1)
					<-hold
					return &http.Response{StatusCode: 401, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":12153,"msg":"Offline user session not found"}`))}, nil
				})}
				s := New(Config{Pool: p, Upstream: &upstream.Client{HTTP: client, GlobalEnabled: true}})
				var wg sync.WaitGroup
				for range 6 {
					wg.Go(s.RunKeepaliveNow)
				}
				wg.Go(func() { s.noteBalanceAuthFailure(a, a.UID, &upstream.Error{Status: 401, Kind: upstream.ErrClient}) })
				synctest.Wait()
				close(hold)
				wg.Wait()
				st, _ := p.Status(a.UID)
				if calls.Load() != 1 || st.SessionDeadFails != 1 || st.Disabled {
					t.Fatalf("single refresh counted multiple times: calls=%d fails=%d disabled=%v", calls.Load(), st.SessionDeadFails, st.Disabled)
				}
				// Separate failed exchanges must still enforce the session limit.
				for i := 1; i < pool.SessionDeadThreshold(); i++ {
					s.RunKeepaliveNow()
				}
				if st, _ := p.Status(a.UID); !st.Disabled {
					t.Fatal("independent session failures lost")
				}
			})
		})
	}
}
