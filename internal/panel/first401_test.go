package panel

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

const first401BalanceSnapshot = `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CapacitySize":100,"CapacityRemain":45}]}},"Packages":[{"PackageCode":"paid","CycleTotalCapacity":100,"CycleRemainCapacity":45}]}}`

func TestPreventFirst401SingleBalance(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, realm := range []string{"cn", "global"} {
		for _, scenario := range []string{"expired", "unknown", "valid", "paused", "wait", "no-refresh", "declined"} {
			t.Run(realm+"/"+scenario, func(t *testing.T) {
				domain := "www.workbuddy.cn"
				if realm == "global" {
					domain = "www.workbuddy.ai"
				}
				a := &auth.Auth{UID: "fixture", Domain: domain, AccessToken: "old", RefreshToken: "rt", ExpiresAt: 1}
				if scenario == "unknown" {
					a.ExpiresAt = 0
				}
				if scenario == "valid" {
					a.ExpiresAt = time.Now().Add(24 * time.Hour).Unix()
				}
				if scenario == "no-refresh" {
					a.RefreshToken = ""
				}
				a.BackfillRealm()
				pl := pool.New("")
				defer pl.Close()
				pl.Add(a)
				if scenario == "paused" {
					pl.Pause(a.UID)
				}
				if scenario == "wait" {
					pl.HoldOperation(a, upstream.OpBalance, time.Minute)
				}
				calls, renewals, reads := 0, 0, 0
				cl := &http.Client{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					code, body := 200, first401BalanceSnapshot
					switch {
					case strings.HasSuffix(r.URL.Path, "/token/refresh"):
						renewals++
						body = `{"code":0,"data":{"accessToken":"new","refreshToken":"next","expiresIn":86400}}`
						if scenario == "declined" {
							code = 401
							body = `{"code":12153,"msg":"refresh token revoked"}`
						}
					case strings.HasSuffix(r.URL.Path, "/account"):
						body = `{"code":0,"data":{"uid":"fixture"}}`
					default:
						reads++
						want := "Bearer new"
						if scenario == "valid" {
							want = "Bearer old"
						}
						if r.Header.Get("Authorization") != want {
							t.Error("stale balance credential")
						}
					}
					return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				up := &upstream.Client{HTTP: cl, GlobalEnabled: true, ChatBaseCN: "https://example.invalid", ChatBaseGlobal: "https://example.invalid", BillingBaseCN: "https://example.invalid", BillingBaseGlobal: "https://example.invalid", WebBaseCN: "https://example.invalid"}
				sch := scheduler.New(scheduler.Config{Pool: pl, Upstream: up})
				panel := New(Config{AdminKey: "test-key", Pool: pl, Scheduler: sch, Upstream: up})
				code, _ := upgPost(t, panel, "/panel/api/accounts/fixture/balance")
				st, _ := pl.Status(a.UID)
				switch scenario {
				case "expired", "unknown", "valid":
					want := 1
					if scenario == "valid" {
						want = 0
					}
					if renewals != want || code != 200 || st.Credits != 45 || reads == 0 {
						t.Fatalf("http=%d renewals=%d reads=%d balance=%d", code, renewals, reads, st.Credits)
					}
				case "declined":
					if calls != 1 || renewals != 1 || code != 409 || !st.Disabled {
						t.Fatalf("http=%d calls=%d, disabled=%v", code, calls, st.Disabled)
					}
				default:
					if calls != 0 || code != 409 {
						t.Fatalf("http=%d calls=%d", code, calls)
					}
				}
			})
		}
	}
}
