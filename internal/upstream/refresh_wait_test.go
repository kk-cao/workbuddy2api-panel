package upstream

import (
	"net/http"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestRefreshRateLimitAcrossReload(t *testing.T) {
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				a := &auth.Auth{UID: "u", AccessToken: "access", RefreshToken: "one", Domain: domain, ExpiresAt: 1, FilePath: filepath.Join(dir, "workbuddy-u.json")}
				a.BackfillRealm()
				if err := a.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				calls := 0
				client := func() *Client {
					c := testClient(func(r *http.Request) (*http.Response, error) {
						calls++
						resp := jsonResp(429, `{"code":429,"msg":"rate limited"}`)
						resp.Header.Set("Retry-After", "7200")
						return resp, nil
					})
					c.GlobalEnabled = true
					return c
				}
				c := client()
				if err := c.RefreshToken(a); !IsSafeRefreshRetry(err) {
					t.Fatalf("wrong refusal %v", err)
				}
				time.Sleep(time.Minute)
				list, err := auth.LoadDir(dir)
				if err != nil || len(list) != 1 || list[0].LoginBlocked() {
					t.Fatal("rate limit became account ban")
				}
				for _, test := range []*Client{c, client()} {
					stop := Refusal(test.RefreshToken(list[0]))
					if calls != 1 || stop == nil || !stop.LocalStop || stop.RetryAfter != 119*time.Minute {
						t.Errorf("deadline lost, calls=%d", calls)
					}
				}
				time.Sleep(119 * time.Minute)
				if err := client().RefreshToken(list[0]); !IsSafeRefreshRetry(err) || calls != 2 {
					t.Fatalf("failed to resume at deadline calls=%d", calls)
				}
			})
		})
	}
}

func TestRefreshNoRetryOverridesRate(t *testing.T) {
	if IsSafeRefreshRetry(&Error{Status: 429, Kind: ErrSoftRate, NoRetry: true}) {
		t.Fatal("retry veto ignored")
	}
	if IsSafeRefreshRetry(&Error{Status: 429, Kind: ErrSoftRate, Code: 12153}) {
		t.Fatal("conflicting terminal code ignored")
	}
}

func TestRefreshContradictoryRateResponse(t *testing.T) {
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				a := &auth.Auth{UID: "u", FilePath: filepath.Join(dir, "workbuddy-u.json"), Domain: domain, AccessToken: "at", RefreshToken: "pending", ExpiresAt: 1}
				a.BackfillRealm()
				if err := a.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				calls := 0
				exchange := func(a *auth.Auth) error {
					c := testClient(func(*http.Request) (*http.Response, error) {
						calls++
						r := jsonResp(429, `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`)
						r.Header.Set("Retry-After", "60")
						return r, nil
					})
					c.GlobalEnabled = true
					return c.RefreshToken(a)
				}
				first := exchange(a)
				time.Sleep(2 * time.Minute)
				list, err := auth.LoadDir(dir)
				if err != nil || len(list) != 1 {
					t.Fatal("reload failed")
				}
				second := exchange(list[0])
				if calls != 1 || IsSafeRefreshRetry(first) || second == nil || !list[0].LoginBlocked() {
					t.Fatalf("unconfirmed rotation reused: %d attempts", calls)
				}
			})
		})
	}
}
