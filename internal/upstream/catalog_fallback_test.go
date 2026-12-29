package upstream

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestCatalogFallbackRefusal(t *testing.T) {
	for _, route := range []struct {
		name, domain string
		rejectAt     int32
	}{
		{"cn", "copilot.tencent.com", 1},
		{"global", "workbuddy.ai", 1},
		{"global-alternate", "workbuddy.ai", 2},
		{"global-enterprise", "workbuddy.ai", 1},
	} {
		for _, tc := range fallbackRefusals {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				c := testClient(func(r *http.Request) (*http.Response, error) {
					if calls.Add(1) < route.rejectAt {
						return jsonResp(404, "missing"), nil
					}
					return tc.response(), nil
				})
				c.GlobalEnabled = true
				c.ChatBaseGlobal = "https://global.example"
				a := &auth.Auth{UID: "test", Domain: route.domain, AccessToken: "fixture", ExpiresAt: 9999999999}
				if route.name == "global-enterprise" {
					a.EnterpriseID = "test-org"
				}
				var err error
				if a.Realm() == "cn" {
					_, err = c.FetchModels(a)
				} else {
					_, _, _, _, err = c.probeGlobalModels(a)
				}
				if n := calls.Load(); n != route.rejectAt {
					t.Errorf("sent %d, want %d", n, route.rejectAt)
				}
				if !IsAuthRejected(err) && !MaintenanceStopped(err) {
					t.Error("lost refusal")
				}
			})
		}
	}
}

func TestCatalogCompatibilityFallback(t *testing.T) {
	const ok = `{"code":0,"data":{"models":[{"id":"example-model","maxInputTokens":65536,"maxOutputTokens":4096}],"agents":[{"name":"cli","models":["example-model"]}]}}`
	for _, domain := range []string{"copilot.tencent.com", "workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			c := testClient(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/console/enterprises/personal/models" {
					return jsonResp(200, ok), nil
				}
				return jsonResp(404, "missing"), nil
			})
			c.GlobalEnabled = true
			c.ChatBaseGlobal = "https://global.example"
			a := &auth.Auth{UID: "test", Domain: domain, AccessToken: "fixture", ExpiresAt: 9999999999}
			var infos []ModelInfo
			var err error
			if a.Realm() == "cn" {
				infos, err = c.FetchModels(a)
			} else {
				_, infos, _, _, err = c.probeGlobalModels(a)
			}
			if err != nil || len(infos) != 1 || infos[0].ID != "example-model" {
				t.Error("lost usable catalog after compatible 404")
			}
		})
	}
}
