package upstream

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestRefreshIdentityAndRetirement(t *testing.T) {
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		for _, mode := range []string{"profile", "response", "duplicate", "null", "retired", "revoked"} {
			t.Run(domain+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				makeLogin := func(token string) *auth.Auth {
					a := &auth.Auth{FilePath: filepath.Join(dir, "workbuddy-A.json"), UID: "A", Domain: domain, AccessToken: "at-" + token, RefreshToken: token, ExpiresAt: time.Now().Add(time.Hour).Unix()}
					a.BackfillRealm()
					return a
				}
				loaded := func() *auth.Auth {
					list, err := auth.LoadDir(dir)
					if err != nil || len(list) != 1 {
						t.Fatal("could not reload")
					}
					return list[0]
				}
				old := makeLogin("original")
				if err := old.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				requests := 0
				c := testClient(func(r *http.Request) (*http.Response, error) {
					requests++
					if strings.HasSuffix(r.URL.Path, "/account") {
						return jsonResp(200, `{"code":0,"data":{"uid":"B"}}`), nil
					}
					switch mode {
					case "profile":
						return jsonResp(200, `{"code":0,"data":{"accessToken":"next","refreshToken":"new","expiresIn":3600}}`), nil
					case "response":
						return jsonResp(200, `{"code":0,"data":{"uid":"B","accessToken":"next","refreshToken":"new","expiresIn":3600}}`), nil
					case "duplicate":
						return jsonResp(200, `{"code":0,"data":{"accessToken":"next","refreshToken":"x","RefreshToken":"original","expiresIn":3600}}`), nil
					case "null":
						return jsonResp(200, `{"code":0,"data":{"accessToken":"next","refreshToken":null,"expiresIn":3600}}`), nil
					}
					return jsonResp(401, `{"code":12153,"msg":"refresh token revoked"}`), nil
				})
				c.GlobalEnabled = true
				if mode == "retired" {
					if err := loaded().ReplaceWith(makeLogin("fresh")); err != nil {
						t.Fatal(err)
					}
					if loaded().ReplaceWith(makeLogin("original")) == nil {
						t.Fatal("restored retired login")
					}
				} else {
					if err := c.RefreshToken(loaded()); err == nil {
						t.Fatal("accepted ambiguous credential")
					}
					if !loaded().LoginBlocked() {
						t.Fatal("reload lost quarantine")
					}
				}
				if _, err := c.FetchAccountProfile(old); err == nil {
					t.Fatal("sent stale token")
				}
				want := 1
				if mode == "profile" {
					want = 2
				}
				if mode == "retired" {
					want = 0
				}
				if requests != want {
					t.Fatalf("got %d physical requests, want %d", requests, want)
				}
			})
		}
	}
}
