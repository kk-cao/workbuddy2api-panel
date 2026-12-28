package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

type loginTransport func(*http.Request) (*http.Response, error)

func (f loginTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Capture the CLI's real failure path without exiting the test process.
func captureLogin(t *testing.T, run func()) (failed bool, diagnostic string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	oldExit, oldErr := exitFunc, os.Stderr
	defer func() { exitFunc, os.Stderr = oldExit, oldErr; f.Close() }()
	os.Stderr = f
	stop := errors.New("exit")
	exitFunc = func(code int) {
		if code != 1 {
			t.Errorf("exit code %d", code)
		}
		panic(stop)
	}
	func() {
		defer func() {
			if v := recover(); v == stop {
				failed = true
			} else if v != nil {
				panic(v)
			}
		}()
		run()
	}()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return failed, string(b)
}

func TestPollAuthorization(t *testing.T) {
	const token = `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600,"domain":"DOMAIN"}}`
	const account = `{"code":0,"data":{"uid":"user_1-a","nickname":"Nick"}}`
	for _, id := range []string{"cn", "intl", "workbuddy"} {
		site := loginsite.For(id)
		other := "www.codebuddy.cn"
		if site.Realm == "cn" {
			other = "www.codebuddy.ai"
		}
		good := strings.Replace(token, "DOMAIN", site.Domain, 1)
		for _, tc := range []struct {
			name, tok, acct string
			status, calls   int
			want            string
		}{
			{"success", good, account, 200, 2, ""},
			{"defaultDomain", strings.Replace(good, site.Domain, "", 1), account, 200, 2, ""},
			{"outputFailure", good, account, 200, 2, "write login result"},
			{"overflowExpiry", strings.Replace(good, "3600", "9223372036854775807", 1), account, 200, 1, "token"},
			{"tokenPending", `{"code":11217,"msg":"secret-msg"}`, "", 200, 1, "waiting"},
			{"unauthorized", good, "secret-body", 401, 2, "401"},
			{"unavailable", good, "secret-body", 503, 2, "503"},
			{"badJSON", good, "secret-body", 200, 2, "account"},
			{"partialDecode", good, `{"code":0,"data":{"uid":"user","nickname":42}}`, 200, 2, "account"},
			{"noUID", good, `{"code":0,"data":{}}`, 200, 2, "uid"},
			{"blankUID", good, `{"code":0,"data":{"uid":" "}}`, 200, 2, "uid"},
			{"unsafeUID", good, `{"code":0,"data":{"uid":"../user"}}`, 200, 2, "uid"},
			{"pending", good, `{"code":12151,"msg":"secret-msg"}`, 200, 2, "12151"},
			{"fatal", good, `{"code":12005,"msg":"secret-msg"}`, 200, 2, "12005"},
			{"unknown", good, `{"code":991,"msg":"secret-msg"}`, 200, 2, "991"},
			{"transport", good, "", 0, 2, "account"},
			{"tokenTransport", "", "", 0, 1, "token"},
			{"tokenRejected", `{"code":999,"msg":"secret-msg"}`, "", 200, 1, "999"},
			{"wrongRealm", strings.Replace(good, site.Domain, other, 1), account, 200, 1, "realm"},
			{"missingRefresh", strings.Replace(good, "secret-refresh", "", 1), account, 200, 1, "token"},
			{"blankAccess", strings.Replace(good, "secret-access", " ", 1), account, 200, 1, "token"},
			{"noExpiry", strings.Replace(good, "3600", "0", 1), account, 200, 1, "token"},
		} {
			t.Run(id+"/"+tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				raw, _ := json.Marshal(loginState{CreatedAt: time.Now().UTC(), State: "secret-state+&#", Realm: site.Realm, Site: id})
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				calls := 0
				client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					body, status := tc.tok, 200
					if r.URL.Query().Get("state") != "secret-state+&#" {
						t.Error("wrong state")
					}
					if calls == 2 {
						if r.URL.Path != "/v2/plugin/login/account" || r.Header.Get("Authorization") != "Bearer secret-access" || r.Header.Get("X-Domain") != site.Domain {
							t.Error("wrong account request")
						}
						body, status = tc.acct, tc.status
					} else if r.URL.Path != "/v2/plugin/auth/token" {
						t.Error("wrong token request")
					}
					if body == "" {
						return nil, errors.New("secret-network")
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				var out bytes.Buffer
				var dst io.Writer = &out
				if tc.name == "outputFailure" {
					dst = failedOutput{}
				}
				failed, msg := captureLogin(t, func() { runPoll(site, path, client, dst) })
				if calls != tc.calls {
					t.Errorf("calls=%d want %d", calls, tc.calls)
				}
				saved, err := os.ReadFile(path)
				if tc.want != "" {
					// Only a pending token exchange is safe to repeat. In particular,
					// an account or output failure must not restore the spent state.
					stateOK := os.IsNotExist(err)
					if tc.name == "tokenPending" {
						stateOK = err == nil && bytes.Equal(saved, raw)
					}
					if !failed || out.Len() != 0 || !stateOK {
						t.Errorf("failed=%v stdout bytes=%d state err=%v", failed, out.Len(), err)
					}
					if strings.Contains(msg, "secret") || !strings.Contains(msg, tc.want) {
						t.Error("unsafe or unexpected diagnostic")
					}
					return
				}
				var result map[string]any
				want := map[string]any{
					"realm": site.Realm, "uid": "user_1-a", "domain": site.Domain,
					"access_token": "secret-access", "refresh_token": "secret-refresh",
					"expires_in": float64(3600), "nickname": "Nick", "enterprise_id": "",
				}
				if failed || msg != "" || !os.IsNotExist(err) || json.Unmarshal(out.Bytes(), &result) != nil || !reflect.DeepEqual(result, want) {
					t.Error("unexpected success output or state")
				}
			})
		}
	}
}

type failedOutput struct{}

func (failedOutput) Write([]byte) (int, error) { return 0, errors.New("secret-output") }

func TestPollRejectsInvalidStateBeforeRequest(t *testing.T) {
	site := loginsite.For("intl")
	for _, st := range []loginState{
		{State: " "},
		{State: "secret-state", Realm: "cn"},
		{State: "secret-state", Realm: "global", Site: "workbuddy"},
	} {
		path := filepath.Join(t.TempDir(), "state.json")
		st.CreatedAt = time.Now().UTC()
		raw, _ := json.Marshal(st)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: loginTransport(func(*http.Request) (*http.Response, error) {
			t.Error("unexpected request")
			return nil, errors.New("unexpected request")
		})}
		var out bytes.Buffer
		failed, msg := captureLogin(t, func() { runPoll(site, path, client, &out) })
		saved, err := os.ReadFile(path)
		if !failed || strings.Contains(msg, "secret") || out.Len() != 0 || !bytes.Equal(saved, raw) || err != nil {
			t.Error("invalid state mishandled")
		}
	}
}
