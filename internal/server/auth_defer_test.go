package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
)

func TestGatewayPageWithLongLivedLogin(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, sseOK, true })
				up, p := h.cfg.Upstream, h.cfg.Pool
				up.Maintenance = h
				a := p.AuthByUID(realm + "-0")
				a.Lock()
				a.ExpiresAt = time.Now().Add(27 * 24 * time.Hour).Unix()
				a.RefreshToken = "rt-example"
				a.Unlock()
				for _, st := range p.List() {
					if st.UID != a.UID {
						p.Pause(st.UID)
					}
				}
				var chat, balance, refresh int
				up.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					status, body := 401, "<html>401 Authorization Required</html>"
					switch {
					case strings.HasSuffix(r.URL.Path, "/chat/completions"):
						chat++
						if chat > 1 {
							status, body = 200, sseOK
						}
					case strings.Contains(r.URL.Path, "/billing/"):
						balance++
					case strings.HasSuffix(r.URL.Path, "/token/refresh"):
						refresh++
					default:
						t.Fatal("unexpected request")
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				})
				s := scheduler.New(scheduler.Config{Pool: p, Upstream: up})
				_ = protectedChat(h, realm+":glm-5.2", "first", false, "")
				time.Sleep(18 * time.Minute)
				s.RunBalanceRefreshNow()
				time.Sleep(2 * time.Hour)
				s.RunKeepaliveNow()
				// The first 401 cannot be tested by a background balance request.
				if chat != 1 || balance != 0 || refresh != 0 || !p.RenewalProbeDeferred(a) {
					t.Fatalf("chat=%d balance=%d forced=%d", chat, balance, refresh)
				}
				if st, _ := p.Status(a.UID); st.Paused || st.Disabled || st.RenewDead || st.UpstreamRestricted {
					t.Error("gateway page was treated as conclusive")
				}
				if w := protectedChat(h, realm+":glm-5.2", "fresh-request", false, ""); w.Code != 200 || p.RenewalProbeDeferred(a) || !p.CanMaintain(a) {
					t.Error("independent success did not recover")
				}
			})
		})
	}
}
