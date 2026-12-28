package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

func TestPollSave(t *testing.T) {
	for _, id := range []string{"cn", "intl", "workbuddy"} {
		t.Run(id, func(t *testing.T) {
			site := loginsite.For(id)
			root := t.TempDir()
			state, dir := filepath.Join(root, "state.json"), filepath.Join(root, "auths")
			fixtureState(t, state, site, time.Now())
			calls := 0
			client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				var body string
				switch r.URL.Path {
				case "/v2/plugin/auth/token":
					body = `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600}}`
				case "/v2/plugin/login/account":
					body = `{"code":0,"data":{"uid":"secret-user","nickname":"secret-name","enterpriseId":"secret-company"}}`
				default:
					t.Fatal("unexpected non-login request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			var out bytes.Buffer
			if err := poll(site, state, client, &out, dir); err != nil {
				t.Fatal(err)
			}
			if out.String() != "登录凭据已保存。\n" || calls != 2 {
				t.Error("unexpected output or requests")
			}
			if err := poll(site, state, client, &out, dir); err == nil || calls != 2 {
				t.Error("second poll consumed state")
			}
			path := filepath.Join(dir, "workbuddy-secret-user.json")
			info, err := os.Stat(path)
			if err != nil || !private(info) {
				t.Fatal("unsafe credential file")
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			a, err := auth.Parse(raw)
			if err != nil || a.AccessToken != "secret-access" || a.RefreshToken != "secret-refresh" || a.EnterpriseID != "secret-company" || a.Nickname != "secret-name" || a.RealmStored() != site.Realm || a.Domain != site.Domain || !a.ActiveLogin() {
				t.Error("stored credential mismatch")
			}
		})
	}
}

func TestSaveLoginProtection(t *testing.T) {
	for _, mode := range []string{"new-spent", "new-busy", "corrupt", "duplicate", "collision", "wrong-realm", "old-spent", "same", "replacement", "replacement-spent", "same-rt"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "workbuddy-user.json")
			legacy := filepath.Join(dir, "workbuddy-legacy.json")
			ls := loginState{State: "test", CreatedAt: time.Now(), Realm: "cn", Site: "cn"}
			a := &auth.Auth{UID: "user", AccessToken: "new", RefreshToken: "new-refresh", Domain: "www.workbuddy.cn", ExpiresAt: time.Now().Unix() + 3600, FilePath: target}
			old := &auth.Auth{UID: "user", AccessToken: "old", RefreshToken: "old-refresh", Domain: a.Domain, ExpiresAt: a.ExpiresAt, FilePath: legacy, DeviceToken: "device"}
			switch mode {
			case "corrupt":
				if err := os.WriteFile(target, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "collision":
				old.UID = "different"
				old.FilePath = target
			case "wrong-realm":
				old.Domain = "www.workbuddy.ai"
			case "same":
				a.AccessToken = old.AccessToken
				a.RefreshToken = old.RefreshToken
			case "same-rt":
				a.RefreshToken = old.RefreshToken
			}
			if !strings.HasPrefix(mode, "new-") && mode != "corrupt" {
				if err := old.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
			}
			// The replacement cases model a file predating the window. Set an
			// explicit timestamp rather than relying on clock/filesystem resolution.
			if !strings.HasPrefix(mode, "new-") && mode != "corrupt" {
				stamp := ls.CreatedAt.Add(-time.Minute)
				if err := os.Chtimes(old.FilePath, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "duplicate" {
				raw, err := os.ReadFile(legacy)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if strings.HasSuffix(mode, "spent") || mode == "new-busy" {
				rt := a.RefreshToken
				if mode == "old-spent" {
					rt = old.RefreshToken
				}
				l, err := auth.BeginRefresh(a, rt)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Finish(false)
				if mode != "new-busy" {
					if err := l.Finish(false); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, _ := os.ReadFile(legacy)
			original, _ := os.ReadFile(target)
			err := saveLogin(dir, a, ls)
			replace := mode == "replacement" || mode == "old-spent"
			if (err == nil) != (replace || mode == "same") {
				t.Fatalf("unexpected save outcome %v", err)
			}
			after, _ := os.ReadFile(legacy)
			canonical, _ := os.ReadFile(target)
			if !bytes.Equal(original, canonical) {
				t.Error("overwrote target or created duplicate")
			}
			if replace {
				saved, err := auth.Parse(after)
				backup, _ := os.ReadFile(legacy + ".bak")
				if err != nil || saved.RefreshToken != "new-refresh" || saved.DeviceToken != "device" || !bytes.Equal(backup, before) {
					t.Error("unsafe replacement")
				}
			} else if !bytes.Equal(before, after) {
				t.Error("changed original")
			}
		})
	}
}
