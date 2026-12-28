package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// Finish an OAuth poll after a newer local publish or removal. Hold the
// response at the identity lookup, after the authorization was consumed.
func TestLoginOutOfOrderAndLocalWriteRetry(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		domain := "www.workbuddy.cn"
		if realm == "global" {
			domain = "www.workbuddy.ai"
		}
		for _, mode := range []string{"newer", "removed", "disk", "disk-expired", "disk-then-newer"} {
			t.Run(realm+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var token, profile, extra int
					entered, release := make(chan struct{}), make(chan struct{})
					p := guardPanel(t, realm, func(w http.ResponseWriter, r *http.Request) {
						switch r.URL.Path {
						case "/v2/plugin/auth/token":
							token++
							fmt.Fprintf(w, `{"code":0,"data":{"accessToken":"hidden-access","refreshToken":"hidden-refresh","expiresIn":600,"domain":%q}}`, domain)
						case "/v2/plugin/login/account":
							profile++
							if profile == 1 {
								close(entered)
								<-release
							}
							io.WriteString(w, `{"code":0,"data":{"uid":"person"}}`)
						default:
							extra++
							w.WriteHeader(401)
						}
					})
					finish := make(chan *httptest.ResponseRecorder)
					go func() { finish <- guardPoll(p) }()
					<-entered
					time.Sleep(time.Second)
					path := filepath.Join(p.cfg.AuthDir, "workbuddy-person.json")
					publish := func() {
						next := &auth.Auth{UID: "person", AccessToken: "new", RefreshToken: "new-rt", ExpiresAt: time.Now().Add(time.Hour).Unix(), Domain: domain, FilePath: path}
						next.BackfillRealm()
						if err := p.saveCredential(next, time.Now()); err != nil {
							t.Fatal(err)
						}
					}
					if strings.HasPrefix(mode, "disk") {
						// A real local failure, before any credential can be written.
						if err := os.WriteFile(filepath.Join(p.cfg.AuthDir, "temporarily-full"), []byte("occupied"), 0600); err != nil {
							t.Fatal(err)
						}
						p.cfg.AuthDir = filepath.Join(p.cfg.AuthDir, "temporarily-full")
					} else {
						publish()
						if mode == "removed" {
							if _, err := p.removeCredential("person"); err != nil {
								t.Fatal(err)
							}
						}
					}
					close(release)
					w := <-finish
					if strings.HasPrefix(mode, "disk") {
						if !strings.Contains(w.Body.String(), `"save_pending":true`) || strings.Contains(w.Body.String(), "hidden") || p.cfg.Pool.AuthByUID("person") != nil {
							t.Fatal("local failure did not retain a safe pending result")
						}
						p.cfg.AuthDir = filepath.Dir(p.cfg.AuthDir)
						if mode == "disk-then-newer" {
							publish()
						}
						for range 5 {
							if !strings.Contains(guardPoll(p).Body.String(), `"save_pending":true`) {
								t.Error("premature retry")
							}
						}
						if mode == "disk-expired" {
							time.Sleep(11 * time.Minute)
						} else {
							time.Sleep(6 * time.Second)
						}
						w = guardPoll(p)
					}
					a := p.cfg.Pool.AuthByUID("person")
					switch mode {
					case "disk":
						if w.Code != 200 || a == nil || a.RefreshTokenValue() != "hidden-refresh" || extra != 1 {
							t.Fatal("local save did not recover")
						}
					case "disk-expired", "removed":
						if a != nil || w.Code != 409 && w.Code != 410 || extra != 0 {
							t.Fatal("stale login restored")
						}
						if _, err := os.Stat(path); !os.IsNotExist(err) {
							t.Fatal("file restored")
						}
					default:
						if w.Code != 409 || a == nil || a.RefreshTokenValue() != "new-rt" || extra != 0 {
							t.Fatal("late window displaced a new login")
						}
					}
					if token != 1 || profile != 1 || guardPoll(p).Code != 410 {
						t.Fatal("repeated OAuth exchange or stale pending state")
					}
				})
			})
		}
	}
}

func TestImportRequiresExpiryAndUniqueIdentity(t *testing.T) {
	p := guardPanel(t, "cn", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
	var buf bytes.Buffer
	form := multipart.NewWriter(&buf)
	part, err := form.CreateFormFile("file", "synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(10 * time.Hour).Unix()
	rows := []cockpitAccount{
		{UID: "missing", AccessToken: "a", RefreshToken: "b"},
		{UID: "valid-sec", AccessToken: "c", RefreshToken: "d", ExpiresAt: expiry},
		{UID: "valid-ms", AccessToken: "e", RefreshToken: "f", ExpiresAt: expiry * 1000, Domain: "www.workbuddy.ai"},
		{UID: "expired", AccessToken: "g", RefreshToken: "h", ExpiresAt: 1},
		{UID: "dup", AccessToken: "i", RefreshToken: "j", ExpiresAt: expiry},
		{UID: "dup", AccessToken: "k", RefreshToken: "l", ExpiresAt: expiry},
		{UID: "conflict", AccessToken: "m", RefreshToken: "n", ExpiresAt: expiry, Realm: "cn", Domain: "www.workbuddy.ai"},
		{UID: "shared1", AccessToken: "o", RefreshToken: "q", ExpiresAt: expiry},
		{UID: "shared2", AccessToken: "p", RefreshToken: "q", ExpiresAt: expiry},
	}
	if json.NewEncoder(part).Encode(rows) != nil || form.Close() != nil {
		t.Fatal("fixture")
	}
	r := httptest.NewRequest("POST", "/", &buf)
	r.Header.Set("Content-Type", form.FormDataContentType())
	w := httptest.NewRecorder()
	p.importCockpit(w, r)
	if !strings.Contains(w.Body.String(), `"imported":2`) || !strings.Contains(w.Body.String(), `"skipped":7`) {
		t.Fatal("ambiguous import accepted or valid record dropped")
	}
	for _, uid := range []string{"valid-sec", "valid-ms"} {
		a := p.cfg.Pool.AuthByUID(uid)
		if a == nil || a.ExpiresAtValue() != expiry {
			t.Fatal("expiry changed")
		}
	}
}
