package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

func TestSaveLoginIdentity(t *testing.T) {
	for _, id := range []string{"cn", "intl"} {
		site := loginsite.For(id)
		for _, mode := range []string{"shared-access", "shared-refresh", "partial-rt", "partial-uid", "unrelated", "late", "equal", "older-file", "broken-target"} {
			t.Run(id+"/"+mode, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "accounts[1]")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				created := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
				ls := loginState{CreatedAt: created, Realm: site.Realm, Site: id}
				target := filepath.Join(dir, "workbuddy-local.json")
				other := filepath.Join(dir, "workbuddy-other.json")
				fresh := &auth.Auth{UID: "local", AccessToken: "access", RefreshToken: "refresh", Domain: site.Domain, ExpiresAt: time.Now().Unix() + 3600}
				old := &auth.Auth{UID: "other", AccessToken: "other-at", RefreshToken: "other-rt", Domain: site.Domain, ExpiresAt: fresh.ExpiresAt, FilePath: other}
				switch mode {
				case "shared-access":
					old.AccessToken = fresh.AccessToken
				case "shared-refresh":
					old.RefreshToken = fresh.RefreshToken
				case "late", "equal", "older-file":
					old.UID = fresh.UID
				case "broken-target":
					old.FilePath = target
				}
				if mode == "partial-rt" || mode == "partial-uid" {
					payload := `{"uid":"other","refreshToken":"refresh"}`
					if mode == "partial-uid" {
						payload = `{"account":{"uid":"local"},"auth":{"refreshToken":"different"}}`
					}
					if err := os.WriteFile(old.FilePath, []byte(payload), 0600); err != nil {
						t.Fatal(err)
					}
				} else if mode == "unrelated" || mode == "broken-target" {
					if err := os.WriteFile(old.FilePath, []byte("{"), 0600); err != nil {
						t.Fatal(err)
					}
				} else if err := old.SaveAtomic(); err != nil {
					t.Fatal(err)
				}
				stamp := created.Add(-time.Second)
				if mode == "equal" {
					stamp = created
				}
				if mode == "late" {
					stamp = created.Add(time.Second)
				}
				if err := os.Chtimes(old.FilePath, stamp, stamp); err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(old.FilePath)
				if err != nil {
					t.Fatal(err)
				}
				err = saveLogin(dir, fresh, ls)
				accept := mode == "unrelated" || mode == "older-file"
				if (err == nil) != accept {
					t.Errorf("accepted=%v, want %v", err == nil, accept)
				}
				after, err := os.ReadFile(old.FilePath)
				if err != nil || !bytes.Equal(before, after) != (mode == "older-file") {
					t.Error("unexpected change to existing file")
				}
				if old.FilePath != target {
					_, err = os.Stat(target)
					if (err == nil) != (mode == "unrelated") {
						t.Error("unexpected second credential")
					}
				}
			})
		}
	}
}

func TestPollIssued(t *testing.T) {
	for _, id := range []string{"cn", "intl", "workbuddy"} {
		for _, mode := range []string{"short", "access-space", "refresh-space", "lifetime", "token-wait", "profile-wait", "pending-with-token"} {
			t.Run(id+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					site := loginsite.For(id)
					root := t.TempDir()
					state, dir := filepath.Join(root, "state.json"), filepath.Join(root, "auths")
					issued := time.Now()
					fixtureState(t, state, site, issued)
					calls := 0
					client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						h := http.Header{}
						body := `{"code":0,"data":{"uid":"test-user"}}`
						if strings.HasSuffix(r.URL.Path, "/token") {
							body = `{"code":0,"data":{"accessToken":"secret-at","refreshToken":"secret-rt","expiresIn":120}}`
							switch mode {
							case "short":
								time.Sleep(2 * time.Second)
							case "access-space":
								body = strings.Replace(body, "secret-at", " secret-at", 1)
							case "refresh-space":
								body = strings.Replace(body, "secret-rt", "secret-rt ", 1)
							case "lifetime":
								body = strings.Replace(body, "120", "315360000", 1)
							case "token-wait":
								h.Set("Retry-After-Ms", "1")
							case "pending-with-token":
								body = strings.Replace(body, "code\":0", "code\":11217", 1)
							}
						} else if mode == "profile-wait" {
							h.Set("Retry-After", "1")
						}
						return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
					})}
					var out bytes.Buffer
					err := poll(site, state, client, &out, dir)
					if mode == "short" {
						if err != nil || calls != 2 {
							t.Fatal("short login failed")
						}
						list, err := auth.LoadDir(dir)
						if err != nil || len(list) != 1 || list[0].NeedsRefresh(10*time.Minute) {
							t.Fatal("fresh short login immediately needs renewal")
						}
						raw, err := os.ReadFile(list[0].FilePath)
						var fields struct {
							Issued int64 `json:"wb_issued_at"`
						}
						if err != nil || json.Unmarshal(raw, &fields) != nil || fields.Issued != issued.Unix() || list[0].ExpiresAt != issued.Unix()+120 {
							t.Fatal("lifetime extended by transport latency")
						}
						return
					}
					if err == nil || strings.Contains(err.Error(), "secret") || out.Len() != 0 {
						t.Error("unsafe response accepted")
					}
					if _, err := os.Stat(state); !os.IsNotExist(err) {
						t.Error("issued state retained")
					}
					time.Sleep(2 * time.Second)
					_ = poll(site, state, client, io.Discard, dir)
					want := 1
					if mode == "profile-wait" {
						want = 2
					}
					if calls != want {
						t.Errorf("calls=%d want %d", calls, want)
					}
					if _, err := os.Stat(dir); !os.IsNotExist(err) {
						t.Error("invalid result written")
					}
				})
			})
		}
	}
}
