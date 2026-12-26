package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestPermission403OnlyStopsAffectedOperation(t *testing.T) {
	for _, global := range []bool{false, true} {
		t.Run(fmt.Sprint(global), func(t *testing.T) {
			var gift, meters, other atomic.Int32
			h, s, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/claim-gift"):
					gift.Add(1)
					w.WriteHeader(403)
					fmt.Fprint(w, `{"msg":"not eligible"}`)
				case strings.Contains(r.URL.Path, "/get-user-resource"):
					meters.Add(1)
					fmt.Fprint(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CapacitySize":500,"CapacityRemain":400}]}},"Packages":[{"CycleTotalCapacity":500,"CycleRemainCapacity":400}]}}`)
				default:
					other.Add(1)
					w.WriteHeader(500)
				}
			})
			for range 2 {
				_, _ = h.cfg.Upstream.ClaimGift(a)
			}
			s.RunBalanceRefreshNow()
			st, _ := h.cfg.Pool.Status(a.UID)
			if gift.Load() != 1 || meters.Load() != 1 || other.Load() != 0 || st.Credits != 400 || !h.AllowMaintenance(a) {
				t.Fatalf("gift=%d meter=%d unrelated=%d credits=%d", gift.Load(), meters.Load(), other.Load(), st.Credits)
			}
		})
	}
}

func TestServiceRefusalNoRotation(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, service := range []string{"search", "refresh"} {
			for _, status := range []int{403, 429, 503} {
				t.Run(fmt.Sprintf("US=%t/%s/%d", global, service, status), func(t *testing.T) {
					var hits atomic.Int32
					h, _, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
						hits.Add(1)
						if !strings.HasSuffix(r.URL.Path, "/"+service) {
							t.Errorf("unexpected request %s", r.URL.Path)
						}
						w.Header().Set("Retry-After", "120")
						w.WriteHeader(status)
						if status == 403 {
							fmt.Fprint(w, `{"code":11140,"msg":"request illegal"}`)
						} else {
							fmt.Fprint(w, `{"msg":"temporary"}`)
						}
					})
					if service == "refresh" {
						a.ExpiresAt = time.Now().Unix() + 10
					}
					for _, id := range []string{"more1", "more2"} {
						h.cfg.Pool.Add(&auth.Auth{UID: id, AccessToken: "fixture", RefreshToken: "refresh", Domain: a.Domain, ExpiresAt: a.ExpiresAt})
					}
					var got int
					if service == "search" {
						rec := doMessages(t, h, "", messagesBody("Perform a web search for the query: example", true))
						got = rec.Code
						if rec.Header().Get("Retry-After") != "120" || rec.Header().Get("X-Should-Retry") != "false" {
							t.Errorf("lost search refusal: %v", rec.Header())
						}
					} else {
						rec := protectedChat(h, a.Realm()+":glm-5.2", "id", false, "")
						got = rec.Code
						if rec.Header().Get("Retry-After") != "120" || rec.Header().Get("X-Should-Retry") != "false" {
							t.Errorf("lost refresh refusal: %v", rec.Header())
						}
					}
					disabled := 0
					for _, st := range h.cfg.Pool.List() {
						if st.Disabled {
							disabled++
						}
						if st.InFlight != 0 {
							t.Fatal("leaked lease")
						}
					}
					expect := 0
					if status == 403 {
						expect = 1
					}
					if got != status || hits.Load() != 1 || disabled != expect {
						t.Fatalf("status=%d sent=%d disabled=%d", got, hits.Load(), disabled)
					}
				})
			}
		}
	}
}

func TestRefreshWaitSurvivesNewOperations(t *testing.T) {
	for _, global := range []bool{false, true} {
		var calls atomic.Int32
		h, s, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(429)
		})
		a.ExpiresAt = time.Now().Unix() + 5
		for _, id := range []string{"one", "two"} {
			if code := protectedChat(h, a.Realm()+":glm-5.2", id, false, "").Code; code != 429 {
				t.Fatalf("expected paused refresh, got %d", code)
			}
		}
		s.RunKeepaliveNow()
		if calls.Load() != 1 || h.OperationWait(a, upstream.OpRefresh) < 119*time.Second {
			t.Fatal("refresh wait ignored", calls.Load())
		}
	}
}

func TestPermissionKeepsOtherChatsAvailable(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, hint := range []string{"", "120"} {
			t.Run(fmt.Sprintf("US=%t/wait=%s", global, hint), func(t *testing.T) {
				var hits atomic.Int32
				h, _, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
					if hits.Add(1) == 1 {
						if hint != "" {
							w.Header().Set("Retry-After", hint)
						}
						w.WriteHeader(403)
						fmt.Fprint(w, `{"code":1001,"msg":"blocked by security policy"}`)
						return
					}
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, sseOK)
				})
				model := a.Realm() + ":glm-5.2"
				if protectedChat(h, model, "one", false, "").Code != 403 || !h.AllowMaintenance(a) {
					t.Fatal("content error paused unrelated maintenance")
				}
				if protectedChat(h, model, "one", false, "").Code != 403 || hits.Load() != 1 {
					t.Fatal("refused operation replayed")
				}
				want := 200
				if hint != "" {
					want = 403
				}
				if got := protectedChat(h, model, "two", false, `,{"role":"user","content":"a new message"}`).Code; got != want {
					t.Fatalf("new request got %d want %d", got, want)
				}
				if got := protectedChat(h, a.Realm()+":independent", "three", false, "").Code; got != 200 {
					t.Fatal("unrelated model stopped", got)
				}
			})
		}
	}
}

func TestMaintenanceDataErrorPreservesState(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, operation := range []string{"daily-checkin", "get-user-resource"} {
			t.Run(fmt.Sprintf("US=%t/%s", global, operation), func(t *testing.T) {
				var sent atomic.Int32
				h, s, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/checkin-activity-status") {
						fmt.Fprint(w, `{"code":0,"data":{"active":true,"today_checked_in":false}}`)
						return
					}
					sent.Add(1)
					fmt.Fprint(w, `{"code":0,"data":{"error":{"code":11140,"message":"unusual activity"}}}`)
				})
				h.cfg.Pool.SetCredits(a.UID, 3000, 5000)
				if operation == "daily-checkin" {
					s.RunCheckinNow()
				} else {
					s.RunBalanceRefreshNow()
				}
				st, _ := h.cfg.Pool.Status(a.UID)
				if st.Credits != 3000 || st.CheckinDone || !st.Disabled || sent.Load() != 1 {
					t.Fatalf("credits=%d checkin=%t disabled=%t sent=%d", st.Credits, st.CheckinDone, st.Disabled, sent.Load())
				}
			})
		}
	}
}

func TestCatalogSkipsLocalHoldsWithoutCachingFailure(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, second := range []bool{false, true} {
			t.Run(fmt.Sprintf("US=%t/other=%t", global, second), func(t *testing.T) {
				clearCN := func() {
					dynamicModelsCache.Lock()
					defer dynamicModelsCache.Unlock()
					dynamicModelsCache.ids = nil
					dynamicModelsCache.fetched = time.Time{}
					dynamicModelsCache.lastFail = time.Time{}
				}
				clearCN()
				t.Cleanup(clearCN)
				var hits atomic.Int32
				h, _, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					if second && r.Header.Get("Authorization") != "Bearer other" {
						t.Error("used paused account")
					}
					fmt.Fprint(w, `{"code":0,"data":{"models":[{"id":"glm-5.2","name":"glm-5.2","model":"glm-5.2","maxTokens":8192}]}}`)
				})
				pl, up := h.cfg.Pool, h.cfg.Upstream
				if second {
					pl.Add(&auth.Auth{UID: "z", AccessToken: "other", Domain: a.Domain, ExpiresAt: 9999999999})
				}
				wait := 50 * time.Millisecond
				if second {
					wait = time.Hour
				}
				pl.HoldOperation(a, upstream.OpCatalog, wait)
				read := func() ([]upstream.ModelInfo, upstream.CatalogStatus) {
					if global {
						return GlobalModels(pl, up, false)
					}
					return CNModels(pl, up, false)
				}
				got, state := read()
				if !second {
					if hits.Load() != 0 || state.RetryAt != nil {
						t.Fatal("local skip poisoned directory")
					}
					time.Sleep(70 * time.Millisecond)
					got, state = read()
				}
				if len(got) != 1 || state.RetryAt != nil || hits.Load() == 0 {
					t.Fatalf("missing directory after local skip: %v", state)
				}
			})
		}
	}
}
