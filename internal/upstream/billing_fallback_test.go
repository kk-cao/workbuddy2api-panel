package upstream

import (
	"net/http"
	"slices"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

type fallbackRefusal struct {
	name                string
	status              int
	body, header, value string
}

var fallbackRefusals = []fallbackRefusal{
	{"gateway", 401, "<html>Unauthorized</html>", "", ""},
	{"session", 401, `{"code":12153}`, "", ""},
	{"business-auth", 200, `{"error":{"code":"401"}}`, "", ""},
	{"business-session", 200, `{"code":12153}`, "", ""},
	{"forbidden", 403, "denied", "", ""},
	{"rate", 429, "limited", "", ""},
	{"restriction", 200, `{"code":11140,"msg":"request illegal"}`, "", ""},
	{"wait", 404, "unavailable", "Retry-After", "60"},
	{"stop", 404, "unavailable", "X-Should-Retry", "false"},
}

func (tc fallbackRefusal) response() *http.Response {
	r := jsonResp(tc.status, tc.body)
	if tc.header != "" {
		r.Header.Set(tc.header, tc.value)
	}
	return r
}

func TestBillingFallbackRefusal(t *testing.T) {
	const summary = `{"code":0,"data":{"Packages":[{"PackageCode":"paid","CycleTotalCapacity":100,"CycleRemainCapacity":45}]}}`
	const meter = `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CapacitySize":100,"CapacityRemain":45}]}}}}`
	for _, route := range []struct {
		name, domain string
		paths        []string
		optional     bool
	}{
		{"cn-meter", "copilot.tencent.com", []string{billingMeterPathV2}, false},
		{"global-summary", "workbuddy.ai", []string{billingSummaryPath}, false},
		{"global-meter", "workbuddy.ai", []string{billingSummaryPath, billingMeterPath}, false},
		{"global-detail", "workbuddy.ai", []string{billingSummaryPath, billingPaidPath}, true},
	} {
		for _, op := range []string{"overview", "packages"} {
			for _, tc := range append(slices.Clone(fallbackRefusals), fallbackRefusal{name: "compatible", status: 404}) {
				compatible := tc.name == "compatible"
				if compatible && len(route.paths) < 2 {
					continue
				}
				t.Run(route.name+"/"+op+"/"+tc.name, func(t *testing.T) {
					var paths []string
					c := testClient(func(r *http.Request) (*http.Response, error) {
						paths = append(paths, r.URL.Path)
						if len(paths) == len(route.paths) {
							return tc.response(), nil
						}
						if r.URL.Path == billingSummaryPath {
							if route.optional {
								return jsonResp(200, summary), nil
							}
							return jsonResp(404, "missing"), nil
						}
						return jsonResp(200, meter), nil
					})
					c.GlobalEnabled = true
					c.BillingBaseGlobal = "https://global.example"
					a := &auth.Auth{UID: "test", Domain: route.domain, AccessToken: "fixture", ExpiresAt: 9999999999}
					var left, total int64
					var err error
					if op == "overview" {
						left, total, err = c.UserResource(a)
					} else {
						_, left, total, err = c.CreditPackages(a)
					}
					want := route.paths
					if compatible {
						next := billingMeterPathV2
						if route.optional {
							next = billingFreePath
						}
						want = append(slices.Clone(want), next)
					}
					if !slices.Equal(paths, want) {
						t.Errorf("requests %v, want %v", paths, want)
					}
					if route.optional || compatible {
						if err != nil || left != 45 || total != 100 {
							t.Errorf("lost usable balance left=%d total=%d", left, total)
						}
					} else if !MaintenanceStopped(err) && !IsAuthRejected(err) {
						t.Error("lost primary refusal")
					}
				})
			}
		}
	}
}
