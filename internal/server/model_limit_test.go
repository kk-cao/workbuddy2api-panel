package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestModelLimit6023(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, mode := range []string{"http", "json", "stream", "aggregate", "missing", "header", "6004"} {
			t.Run(realm+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					until := time.Now().Add(time.Hour)
					h, n := guardedTestHandler(t, 1, func(i int) (int, string, bool) {
						if i > 1 {
							return 200, sseOK, true
						}
						body := fmt.Sprintf(`{"code":6023,"data":{"extra":{"resetAt":%d}}}`, until.Unix())
						switch mode {
						case "json":
							return 200, body, false
						case "aggregate", "stream":
							return 200, "data: " + body + "\n\n", true
						case "missing":
							return 429, `{"code":"6023"}`, false
						case "header":
							return 429, fmt.Sprintf(`{"error":{"code":"6023","reset_at":"%d","retry_after":3900}}`, until.UnixMilli()), false
						case "6004":
							return 429, fmt.Sprintf(`{"code":6004,"reset_at":%d}`, until.Unix()), false
						}
						return 429, body, false
					})
					h.cfg.Upstream.Maintenance = h
					a := h.cfg.Pool.AuthByUID(realm + "-0")
					w := protectedChat(h, realm+":glm-5.2", "quota", mode == "stream", "")
					if mode != "6004" {
						events := h.cfg.Upstream.AuthEvents()
						if len(events) != 1 || events[0].Code != 6023 || events[0].Result != "rate_limited" {
							t.Fatalf("missing model limit event %v", events)
						}
					}
					st, _ := h.cfg.Pool.Status(a.UID)
					if n.Load() != 1 || st.Disabled || st.Cooling || len(st.RateLimitedModels) != 1 || st.RateLimitedModels[0].Model != "glm-5.2" {
						t.Fatalf("status=%d calls=%d cooling=%v limits=%v", w.Code, n.Load(), st.Cooling, st.RateLimitedModels)
					}
					wait := time.Hour
					if mode == "header" {
						wait = 3900 * time.Second
					}
					if mode != "missing" {
						if d := h.cfg.Pool.ExplicitWait(a, "glm-5.2"); d != wait {
							t.Fatalf("wait=%v want=%v", d, wait)
						}
						if mode == "http" && (w.Code != 429 || w.Header().Get("Retry-After") != "3600" || w.Header().Get("X-Should-Retry") != "false") {
							t.Fatalf("response %d %v", w.Code, w.Header())
						}
					}
					protectedChat(h, realm+":glm-5.2", "blocked", false, "")
					if n.Load() != 1 {
						t.Fatal("blocked model was sent")
					}
					if r := protectedChat(h, realm+":another-model", "other", false, ""); r.Code != 200 || n.Load() != 2 {
						t.Fatalf("unrelated model status=%d calls=%d", r.Code, n.Load())
					}
					if mode != "missing" {
						time.Sleep(wait - time.Second)
						protectedChat(h, realm+":glm-5.2", "early", false, "")
						if n.Load() != 2 {
							t.Fatal("wait ended too early")
						}
						time.Sleep(time.Second)
						if r := protectedChat(h, realm+":glm-5.2", "ready", false, ""); r.Code != 200 || n.Load() != 3 {
							t.Fatalf("not resumed status=%d calls=%d", r.Code, n.Load())
						}
					}
				})
			})
		}
	}
}

func TestModelLimit6023DeadlineFloor(t *testing.T) {
	h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) { t.Fatal("unexpected network"); return 400, "", false })
	a := h.cfg.Pool.AuthByUID("cn-0")
	for _, d := range []time.Duration{time.Hour, time.Minute, 0} {
		body := fmt.Sprintf(`{"code":6023,"resetAt":%d}`, time.Now().Add(d).Unix())
		h.applyErrorPolicy(h.cfg.Pool.LoginAttempt(a), upstream.ErrSoftRate, body, "m", &upstream.Error{Kind: upstream.ErrSoftRate, Status: 429})
	}
	if wait := h.cfg.Pool.ExplicitWait(a, "m"); wait < 59*time.Minute {
		t.Fatalf("longer reset lost: %v", wait)
	}
}

func TestModelLimit6023Scope(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			h, n := guardedTestHandler(t, 2, func(i int) (int, string, bool) {
				if i == 1 {
					return 400, fmt.Sprintf(`{"code":6023,"resetAt":%d}`, time.Now().Add(12*time.Hour).Unix()), false
				}
				return 200, sseOK, true
			})
			h.cfg.Upstream.Maintenance = h
			if w := protectedChat(h, realm+":glm-5.2", "quota", false, ""); w.Code != 429 || n.Load() != 1 {
				t.Fatalf("quota replayed or misclassified: status=%d attempts=%d", w.Code, n.Load())
			}
			if w := protectedChat(h, realm+":glm-5.2", "independent", false, ""); w.Code != 200 || n.Load() != 2 {
				t.Fatal("quota imposed on another account")
			}
			if w := protectedChat(h, otherRealm(realm)+":glm-5.2", "other", false, ""); w.Code != 200 || n.Load() != 3 {
				t.Fatal("quota imposed on another region")
			}
		})
	}
}

func TestModelLimit6023Conflicts(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, mode := range []string{"outer429", "inner429", "queue", "duplicate12153"} {
			t.Run(realm+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h, n := guardedTestHandler(t, 3, func(int) (int, string, bool) {
						switch mode {
						case "outer429":
							return 200, "data: {\"code\":429,\"error\":{\"code\":6023,\"retry_after\":1}}\n\n", true
						case "inner429":
							return 429, `{"code":6023,"error":{"code":429},"reset_at":2100000000}`, false
						case "duplicate12153":
							return 401, `{"code":401,"code":12153}`, false
						default:
							return 429, `{"code":6023,"data":{"code":6020,"retry_after":1},"reset_at":2100000000}`, false
						}
					})
					h.cfg.Upstream.Maintenance = h
					request := func(key string) { protectedChat(h, realm+":glm-5.2", key, false, "") }
					request("a")
					if mode == "duplicate12153" {
						request("b")
						if n.Load() != 2 || h.cfg.Pool.SessionLossWait(realm) != 0 {
							t.Fatalf("ambiguous auth activated gate calls=%d", n.Load())
						}
						return
					}
					if n.Load() != 1 {
						t.Fatalf("quota treated as queue, attempts=%d", n.Load())
					}
					count := 0
					for _, st := range h.cfg.Pool.List() {
						if st.Cooling {
							t.Fatal("entire account cooled")
						}
						count += len(st.RateLimitedModels)
					}
					if count != 1 {
						t.Fatalf("model holds=%d", count)
					}
					time.Sleep(2 * time.Second)
					request("a")
					if n.Load() != 1 {
						t.Fatal("replayed a rejected operation")
					}
				})
			})
		}
	}
}
