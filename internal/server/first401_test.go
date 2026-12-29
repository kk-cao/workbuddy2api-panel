package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// A fresh login can still be rotating, for example during a manual keepalive.
// Stop the exchange or its identity check at the exact moment a user arrives.
func TestPreventFirst401ForegroundDuringRefresh(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, realm := range []string{"cn", "global"} {
		for _, op := range []string{"chat", "search"} {
			for _, phase := range []string{"exchange", "profile", "mismatch", "cancelled", "paused", "declined"} {
				t.Run(realm+"/"+op+"/"+phase, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						domain := "www.workbuddy.cn"
						if realm == "global" {
							domain = "www.workbuddy.ai"
						}
						a := &auth.Auth{UID: "fixture", Domain: domain, AccessToken: "old", RefreshToken: "original", ExpiresAt: time.Now().Add(28 * 24 * time.Hour).Unix()}
						a.BackfillRealm()
						p := testPoolWith(a)
						defer p.Close()
						entered, release := make(chan struct{}), make(chan struct{})
						var renewals, requests, stale atomic.Int32
						client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
							status, body, content := 200, "{}", "application/json"
							switch {
							case strings.HasSuffix(r.URL.Path, "/token/refresh"):
								if renewals.Add(1) == 1 && phase != "profile" && phase != "mismatch" {
									close(entered)
									<-release
								}
								body = `{"code":0,"data":{"accessToken":"new","refreshToken":"next","expiresIn":2419200}}`
								if phase == "declined" {
									status = 401
									body = `{"code":12153,"msg":"refresh token revoked"}`
								}
							case strings.HasSuffix(r.URL.Path, "/account"):
								if phase == "profile" || phase == "mismatch" {
									close(entered)
									<-release
								}
								body = `{"code":0,"data":{"uid":"fixture"}}`
								if phase == "mismatch" {
									body = `{"code":0,"data":{"uid":"another"}}`
								}
							default:
								requests.Add(1)
								if r.Header.Get("Authorization") != "Bearer new" {
									stale.Add(1)
									status = 401
									body = "unauthorized"
								} else if op == "chat" {
									body, content = sseOK, "text/event-stream"
								} else {
									body = `{"code":0,"query":"test","results":[]}`
								}
							}
							return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {content}}, Body: io.NopCloser(strings.NewReader(body))}, nil
						})}
						up := &upstream.Client{HTTP: client, ChatHTTP: client, WebBaseCN: "https://example.invalid", ChatBaseCN: "https://example.invalid", ChatBaseGlobal: "https://example.invalid", GlobalEnabled: true}
						h := NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true, MaxRotate: 1, PromptMode: "passthrough"})
						up.Maintenance = h
						var wg sync.WaitGroup
						wg.Go(func() { _ = up.RefreshForKeepalive(a) })
						<-entered
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						code := 0
						wg.Go(func() {
							if op == "chat" {
								req := httptest.NewRequestWithContext(ctx, "POST", "/v1/chat/completions", strings.NewReader(`{"model":"`+realm+`:glm-5.2","messages":[{"role":"user","content":"test"}]}`))
								w := httptest.NewRecorder()
								h.ServeHTTP(w, req)
								code = w.Code
							} else if _, err := h.runSearch(ctx, "test", 1, upstream.ChatMeta{}); err != nil {
								code = err.status
							} else {
								code = 200
							}
						})
						synctest.Wait()
						premature := requests.Load()
						if phase == "cancelled" {
							cancel()
							synctest.Wait()
							if code != 499 {
								t.Errorf("cancelled waiter returned %d", code)
							}
						}
						if phase == "paused" {
							p.Pause(a.UID)
						}
						close(release)
						wg.Wait()
						if premature != 0 || stale.Load() != 0 || renewals.Load() != 1 {
							t.Fatalf("early=%d stale=%d renewals=%d", premature, stale.Load(), renewals.Load())
						}
						if phase == "exchange" || phase == "profile" {
							if requests.Load() != 1 || code != 200 {
								t.Fatalf("dispatch count=%d status=%d", requests.Load(), code)
							}
						} else if requests.Load() != 0 || code < 400 {
							t.Fatalf("unsafe dispatch count=%d status=%d", requests.Load(), code)
						}
						if st, _ := p.Status(a.UID); st.InFlight != 0 {
							t.Fatal("foreground lease leaked")
						}
					})
				})
			}
		}
	}
}
