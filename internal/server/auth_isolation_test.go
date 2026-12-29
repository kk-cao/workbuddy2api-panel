package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const localSessionRefusal = `{"data":{"msg":"登录态已失效，请重新登录"},"error":"invalid_token","error_description":"session expired or invalid"}`

func TestAuthIsolationAfterDenial(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		for _, scenario := range []string{"explicit", "gateway", "plain", "sse-explicit", "sse", "recover"} {
			t.Run(region+"/"+scenario, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h, calls := guardedTestHandler(t, 1, func(n int) (int, string, bool) {
						if scenario == "recover" && n == 2 {
							return 200, markupUpstreamSSE("good"), true
						}
						switch scenario {
						case "explicit":
							return 401, localSessionRefusal, false
						case "plain":
							return 401, "Unauthorized", false
						case "sse-explicit":
							return 200, "data: " + localSessionRefusal + "\n\ndata: [DONE]\n\n", true
						case "sse":
							return 200, "data: {\"error\":{\"code\":401,\"message\":\"reject\"}}\n\ndata: [DONE]\n\n", true
						default:
							return 401, "<html>401 Authorization Required</html>", false
						}
					})
					h.cfg.LocalQueueWait = DefaultLocalQueueWait
					h.cfg.Upstream.Maintenance = h
					p := h.cfg.Pool
					uid := region + "-0"
					a := p.AuthByUID(uid)
					call := func(step int) *http.Response {
						return protectedChat(h, region+":deepseek-v4.1-flash", fmt.Sprintf("distinct-%d", step), false, "").Result()
					}
					if w := call(1); w.StatusCode < 400 || w.Header.Get("X-Should-Retry") != "false" {
						t.Fatal("first refusal must not replay")
					}
					time.Sleep(30 * time.Second)
					_ = call(2)
					if calls.Load() != 1 {
						t.Fatal("call leaked during initial hold")
					}
					time.Sleep(31 * time.Second)
					immediate := strings.Contains(scenario, "explicit")
					if !immediate {
						st, _ := p.Status(uid)
						if st.InFlightMax != 1 || st.Paused || !p.DispatchStillAllowed(a) {
							t.Fatalf("expected one foreground slot, got limit=%d paused=%t", st.InFlightMax, st.Paused)
						}
						w := call(3)
						if scenario == "recover" {
							st, _ = p.Status(uid)
							if w.StatusCode != 200 || st.InFlightMax == 1 || st.ConsecutiveFails != 0 || !p.CanMaintain(a) {
								t.Fatal("successful chat did not restore ordinary service")
							}
							_ = call(4)
							time.Sleep(61 * time.Second)
							if !p.DispatchStillAllowed(a) {
								t.Fatal("separate failures across a success were combined")
							}
							return
						}
					}
					st, _ := p.Status(uid)
					if !st.Paused || st.Disabled || st.UpstreamRestricted || st.RenewDead || !st.LoginVerificationRequired {
						t.Fatalf("missing or misclassified login stop, paused=%v disabled=%v", st.Paused, st.Disabled)
					}
					time.Sleep(24 * time.Hour)
					_ = call(5)
					_, _, _, _ = h.cfg.Upstream.CreditPackages(a)
					want := int32(2)
					if immediate {
						want = 1
					}
					if calls.Load() != want || p.CanMaintain(a) || p.DispatchStillAllowed(a) {
						t.Fatalf("stop lost: sent %d expected %d", calls.Load(), want)
					}
				})
			})
		}
	}
}
