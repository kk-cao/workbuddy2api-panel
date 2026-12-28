package upstream

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestRefreshGuardClassification(t *testing.T) {
	for _, body := range []string{`{"code":500,"data":{"code":12153}}`, `{"requestId":"offline user session not found"}`, `{"code":12153,"msg":"truncated"`} {
		if Classify(401, body) == ErrSessionDead {
			t.Errorf("non-business field or incomplete body classified as terminal: %s", body)
		}
	}
	for _, body := range []string{`{"requestId":"req-12153","msg":"Unauthorized"}`, `{"code":"req12153"}`, `{"msg":"request failed code=12153"}`, "trace 12153 failed", "<html>code=12153</html>"} {
		if Classify(401, body) == ErrSessionDead || RefreshDeadKind(&Error{Status: 401, Msg: body}) != "gateway401" {
			t.Errorf("false session death %s", body)
		}
	}
	for _, body := range []string{`{"code":"12153"}`, `{"error":{"code":12153}}`, "code=12153 msg=invalid", "offline user session not found"} {
		if Classify(401, body) != ErrSessionDead {
			t.Errorf("missed %s", body)
		}
	}
	if RefreshDeadKind(&Error{Status: 401, Code: 12153}) != "12153" {
		t.Error("lost parsed code")
	}
	if Classify(401, `{"code":11140,"msg":"request illegal","requestId":"12153"}`) != ErrAccountFault {
		t.Error("lost restriction")
	}
}

func TestRefreshResponseRealmMismatch(t *testing.T) {
	for _, domain := range []string{"www.codebuddy.cn", "www.workbuddy.ai"} {
		a := &auth.Auth{UID: "test", Domain: domain, AccessToken: "old", RefreshToken: "fixture", ExpiresAt: 1}
		a.BackfillRealm()
		other := "www.workbuddy.ai"
		if a.Realm() == "global" {
			other = "www.codebuddy.cn"
		}
		var calls int
		c := testClient(func(*http.Request) (*http.Response, error) {
			calls++
			return jsonResp(200, `{"code":0,"data":{"accessToken":"bad","refreshToken":"mismatched","expiresIn":3600,"domain":"`+other+`"}}`), nil
		})
		c.GlobalEnabled = true
		if c.RefreshToken(a) == nil || c.RefreshToken(a) == nil || calls != 1 || a.Domain != domain || a.AccessToken != "old" || a.RefreshToken != "fixture" {
			t.Errorf("%s accepted inconsistent realm or reused refresh token, calls=%d", domain, calls)
		}
	}
}

func TestRefreshGuardExchange(t *testing.T) {
	for _, domain := range []string{"copilot.tencent.com", "workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			for _, data := range []string{`{}`, `{"accessToken":" "}`, `{"accessToken":123}`, `{"accessToken":"echo","refreshToken":"old"}`} {
				a := &auth.Auth{UID: "u", Domain: domain, AccessToken: "echo", RefreshToken: "old"}
				hits := 0
				c := testClient(func(*http.Request) (*http.Response, error) {
					hits++
					return jsonResp(200, `{"code":0,"data":`+data+`}`), nil
				})
				c.GlobalEnabled = true
				first, second := c.RefreshToken(a), c.RefreshToken(a)
				if first == nil || second == nil || hits != 1 {
					t.Errorf("invalid response %s hits=%d", data, hits)
				}
			}
			for _, field := range []string{"at", "rt", "profile", "failure"} {
				a := &auth.Auth{UID: "u", Domain: domain, RefreshToken: "old", AccessToken: "at"}
				hits := 0
				c := testClient(func(*http.Request) (*http.Response, error) {
					hits++
					a.Lock()
					defer a.Unlock()
					if hits == 2 {
						a.RefreshToken = "login"
						return jsonResp(200, `{"code":0,"data":{"uid":"u","nickname":"stale"}}`), nil
					}
					if field == "at" {
						a.AccessToken = "login"
					} else if field != "profile" {
						a.RefreshToken = "login"
					}
					if field == "failure" {
						return jsonResp(401, `{"code":12153,"msg":"refresh token revoked"}`), nil
					}
					return jsonResp(200, `{"code":0,"data":{"accessToken":"rotated","refreshToken":"rotated","expiresIn":3600}}`), nil
				})
				c.GlobalEnabled = true
				err := c.RefreshToken(a)
				if Refusal(err) == nil || !Refusal(err).LocalStop || a.Nickname != "" || field != "profile" && hits != 1 || field == "at" && a.AccessToken != "login" || field != "at" && a.RefreshToken != "login" {
					t.Errorf("stale %s hits=%d err=%v", field, hits, err)
				}
			}
		})
	}
}

func TestRefreshGuardDisk(t *testing.T) {
	fp := filepath.Join(t.TempDir(), "auth.json")
	for _, identity := range []string{`"uid":"other"`, `"uid":"u","realm":"global"`, `"uid":"u","domain":"workbuddy.ai"`, `"uid":"u","enterpriseId":"other"`} {
		a := &auth.Auth{UID: "u", FilePath: fp, RefreshToken: "old"}
		if err := os.WriteFile(fp, []byte(`{"accessToken":"a","refreshToken":"r","expiresAt":1999999999,`+identity+`}`), 0600); err != nil {
			t.Fatal(err)
		}
		if a.CheckRefreshSource() == nil || a.RefreshToken != "old" {
			t.Errorf("adopted %s", identity)
		}
	}
}

func TestRefreshGuardWaiter(t *testing.T) {
	for _, ok := range []bool{false, true} {
		a := &auth.Auth{UID: "u", RefreshToken: "old", ExpiresAt: 100}
		f := &refreshFlight{origin: &auth.Auth{UID: "u"}, originalRT: "old", done: make(chan struct{}), ok: ok, refreshed: ok, at: "new", rt: "new", expiresAt: 50}
		close(f.done)
		c := &Client{refreshInFlight: map[string]*refreshFlight{"u": f}}
		if err := c.RefreshToken(a); err == nil {
			t.Errorf("no usable result ok=%t", ok)
		}
	}
}

func TestRefreshGuardRedirect(t *testing.T) {
	for _, domain := range []string{"copilot.tencent.com", "workbuddy.ai"} {
		a := &auth.Auth{UID: "u", Domain: domain, RefreshToken: "old"}
		hits := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			hits++
			if r.URL.Host == "other.example" {
				return jsonResp(401, "denied"), nil
			}
			resp := jsonResp(307, `{"code":0,"data":{"accessToken":"fake"}}`)
			resp.Header.Set("Location", "https://other.example/steal")
			return resp, nil
		})
		c.GlobalEnabled = true
		if c.RefreshToken(a) == nil || c.RefreshToken(a) == nil || hits != 1 {
			t.Errorf("%s redirect hits=%d", domain, hits)
		}
	}
}

func TestRefreshGuardPostSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, domain := range []string{"copilot.tencent.com", "workbuddy.ai"} {
			a := &auth.Auth{UID: "u", Domain: domain, RefreshToken: "old"}
			hits := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				hits++
				return jsonResp(502, "bad gateway"), nil
			})
			c.GlobalEnabled = true
			if c.RefreshToken(a) == nil {
				t.Fatal("missing failure")
			}
			time.Sleep(2 * time.Minute)
			if c.RefreshToken(a) == nil || hits != 1 {
				t.Fatalf("%s replay after cooldown hits=%d", domain, hits)
			}
			// A replacement login must not unlock a stale copy of the uncertain RT.
			fresh := &auth.Auth{UID: "u", Domain: domain, RefreshToken: "new"}
			if c.RefreshToken(fresh) == nil || hits != 2 {
				t.Fatal("new credential blocked")
			}
			if c.RefreshToken(a) == nil || hits != 2 {
				t.Errorf("%s replay hits=%d", domain, hits)
			}
		}
	})
}

func TestRefreshGuardRefusalStopsBeforeDiskFallback(t *testing.T) {
	for _, domain := range []string{"copilot.tencent.com", "workbuddy.ai"} {
		for _, tc := range []struct {
			body    string
			revoked bool
		}{
			{`{"code":12153,"msg":"refresh token revoked"}`, true},
			{`{"code":10001,"msg":"failed","data":{"error":{"code":"12153","message":"refresh token revoked"}}}`, true},
			{`{"code":11140,"msg":"request illegal","error":{"message":"refresh token revoked"}}`, false},
			{`{"code":11140,"msg":"request illegal","requestId":"12153"}`, false},
		} {
			fp := filepath.Join(t.TempDir(), "auth.json")
			disk := &auth.Auth{UID: "u", FilePath: fp, Domain: domain, AccessToken: "disk", RefreshToken: "new", ExpiresAt: 1999999999}
			a := &auth.Auth{UID: "u", FilePath: fp, Domain: domain, RefreshToken: "old"}
			hits := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				hits++
				// Another process publishes while the first request is in flight.
				if err := disk.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				if (r.URL.Host == "global.example") != (domain == "workbuddy.ai") {
					t.Errorf("unexpected route %s", r.URL.Host)
				}
				return jsonResp(401, tc.body), nil
			})
			c.GlobalEnabled = true
			c.ChatBaseGlobal = "https://global.example"
			err := c.RefreshToken(a)
			stop := Refusal(err)
			if hits != 1 || a.RefreshToken != "old" || IsRevokedRefresh(err) != tc.revoked ||
				(RefreshDeadKind(err) == "revoked") != tc.revoked ||
				!tc.revoked && (stop == nil || !stop.AccountRestricted() || !stop.NoRetry) {
				t.Errorf("%s refusal lost: %v hits=%d", domain, err, hits)
			}
		}
	}
}

func TestRefreshGuardRevocationEnvelope(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, kind string
	}{
		{401, `{"error":"invalid_grant","error_description":"refresh token expired","revoked":false}`, "expired"},
		{401, `{"code":12153,"msg":"refresh token revoked"`, "gateway401"},
		{401, `{"error":"invalid_grant","data":{"message":"refresh token revoked"}}`, "invalid_grant"},
		{401, `{"code":12153,"requestId":"revoked"}`, "12153"},
		{401, `{"code":12153,"msg":"refresh token revoked"}`, "revoked"},
		{401, `{"error":{"code":"12153","message":"token has been revoked"}}`, "revoked"},
		{400, `{"error":"invalid_grant","error_description":"refresh token has been revoked"}`, "revoked"},
		{200, `{"error":"invalid_grant","error_description":"refresh token has been revoked"}`, "revoked"},
		{400, `{"msg":"login failed","error":"invalid_grant","error_description":"token has been revoked"}`, "revoked"},
		{401, `{"error":"invalid_grant","error_description":"refresh token not revoked"}`, "invalid_grant"},
		{401, `{"requestId":"` + strings.Repeat("x", 250) + `","error":"invalid_grant","error_description":"refresh token revoked"}`, "revoked"},
		{200, `{"code":12153,"msg":"刷新令牌已撤销"}`, "revoked"},
	} {
		raw := []byte(tc.body)
		env, _, _ := decodeMaintenanceEnvelope(raw)
		err := rpcFailure(jsonResp(tc.status, tc.body), raw, nil, env)
		if got := RefreshDeadKind(err); got != tc.kind || IsRevokedRefresh(err) != (tc.kind == "revoked") {
			t.Errorf("%d %s got kind=%s revoked=%t, want %s", tc.status, tc.body, got, IsRevokedRefresh(err), tc.kind)
		}
	}
}
