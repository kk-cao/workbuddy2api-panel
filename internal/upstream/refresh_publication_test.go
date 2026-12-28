package upstream

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestRefreshShortLifetime(t *testing.T) {
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				a := &auth.Auth{UID: "u", AccessToken: "a", RefreshToken: "r", ExpiresAt: 1, Domain: domain, FilePath: filepath.Join(dir, "workbuddy-u.json")}
				a.BackfillRealm()
				if err := a.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				calls := 0
				c := testClient(func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.URL.Path, "/account") {
						return jsonResp(200, `{"code":0,"data":{"uid":"u"}}`), nil
					}
					calls++
					return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"accessToken":"a%d","refreshToken":"r%d","expiresIn":120}}`, calls, calls)), nil
				})
				c.GlobalEnabled = true
				for i := 0; i < 20; i++ {
					if i == 5 {
						list, err := auth.LoadDir(dir)
						if err != nil || len(list) != 1 {
							t.Fatal("reload")
						}
						a = list[0]
					}
					if _, err := c.RefreshTokenIfNeeded(a, 10*time.Minute); err != nil {
						t.Fatal(err)
					}
					time.Sleep(time.Second)
				}
				if calls != 1 {
					t.Fatalf("first 20 requests exchanged %d times", calls)
				}
				time.Sleep(81 * time.Second)
				if _, err := c.RefreshTokenIfNeeded(a, 10*time.Minute); err != nil || calls != 2 {
					t.Fatalf("renewal at real deadline: calls=%d err=%v", calls, err)
				}
			})
		})
	}
}

func TestRefreshPublicationFailure(t *testing.T) {
	for _, mode := range []string{"changed", "write", "missing-expiry", "oversized", "transport-no-trace", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u.json")
			a := &auth.Auth{UID: "u", FilePath: path, AccessToken: "a", RefreshToken: "r", ExpiresAt: 1}
			a.BackfillRealm()
			if err := a.SaveAtomic(); err != nil {
				t.Fatal(err)
			}
			calls := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				calls++
				switch mode {
				case "changed":
					if err := os.WriteFile(path, []byte(`{"uid":"u","accessToken":"manual","refreshToken":"new","expiresAt":1999999999}`), 0600); err != nil {
						t.Fatal(err)
					}
				case "write":
					if err := os.Mkdir(path+".bak", 0700); err != nil {
						t.Fatal(err)
					}
				case "missing-expiry":
					return jsonResp(200, `{"code":0,"data":{"accessToken":"unknown","refreshToken":"fresh"}}`), nil
				case "oversized":
					return jsonResp(200, `{"code":0,"data":{"accessToken":"unknown","refreshToken":"fresh","expiresIn":3600}}`+strings.Repeat(" ", 1<<20)), nil
				case "transport-no-trace":
					return nil, context.DeadlineExceeded
				case "incomplete":
					if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.WroteHeaders != nil {
						tr.WroteHeaders()
					}
					return nil, context.DeadlineExceeded
				}
				return jsonResp(200, `{"code":0,"data":{"accessToken":"next","refreshToken":"next","expiresIn":3600}}`), nil
			})
			if c.RefreshToken(a) == nil || c.RefreshToken(a) == nil || calls != 1 {
				t.Fatalf("unsafe dispatch count=%d", calls)
			}
			if a.ActiveLogin() || a.AccessTokenValue() == "next" {
				t.Error("published uncommitted credentials")
			}
			loaded, err := auth.LoadDir(dir)
			if err != nil || len(loaded) != 1 {
				t.Fatal("missing credential")
			}
			if mode == "changed" {
				if loaded[0].AccessTokenValue() != "manual" || loaded[0].LoginBlocked() {
					t.Fatal("displaced new owner")
				}
			} else if !loaded[0].LoginBlocked() {
				t.Fatal("old credential escaped after reload")
			}
		})
	}
}
