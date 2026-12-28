package panel

import (
	"bytes"
	"fmt"
	"io"
	"log"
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
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func guardPanel(t *testing.T, realm string, handler http.HandlerFunc) *Panel {
	t.Helper()
	old := loginHTTP
	loginHTTP = &http.Client{Transport: pollStopTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Result(), nil
	})}
	pl := pool.New("")
	t.Cleanup(func() { loginHTTP = old; pl.Close() })
	p := New(Config{AuthDir: t.TempDir(), Pool: pl, Upstream: &upstream.Client{HTTP: loginHTTP, GlobalEnabled: true}})
	p.logins["fixture"] = loginSession{created: time.Now(), realm: realm, site: loginsite.ForRealm(realm).ID}
	return p
}

func guardPoll(p *Panel) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	p.loginPoll(w, httptest.NewRequest("GET", "/?state=fixture", nil))
	return w
}

func TestLoginResumeAccount(t *testing.T) {
	for _, mode := range []string{"pending", "wait", "expired", "uncertain", "abandoned"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tokens, accounts := 0, 0
				p := guardPanel(t, "cn", func(w http.ResponseWriter, r *http.Request) {
					if strings.Contains(r.URL.RawQuery, "secret") {
						t.Error("credential in URL")
					}
					switch r.URL.Path {
					case "/v2/plugin/auth/token":
						tokens++
						io.WriteString(w, `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":60}}`)
					case "/v2/plugin/login/account":
						accounts++
						if r.Header.Get("Authorization") != "Bearer secret-access" {
							t.Error("missing credential")
						}
						if accounts == 1 {
							switch mode {
							case "wait":
								w.Header().Set("Retry-After", "30")
								w.WriteHeader(429)
							case "uncertain":
								w.WriteHeader(503)
							default:
								io.WriteString(w, `{"code":12151}`)
							}
							return
						}
						io.WriteString(w, `{"code":0,"data":{"uid":"fixture","enterpriseId":"business"}}`)
					default:
						w.WriteHeader(403)
					}
				})
				issued := time.Now()
				first := guardPoll(p)
				if mode == "uncertain" && !strings.Contains(first.Body.String(), `"fatal":true`) {
					t.Error("uncertain response did not require restart")
				}
				if strings.Contains(first.Body.String(), "secret") {
					t.Error("leaked credential")
				}
				if entries, err := os.ReadDir(p.cfg.AuthDir); err != nil || len(entries) != 0 {
					t.Fatal("unconfirmed login saved")
				}
				switch mode {
				case "wait":
					time.Sleep(29 * time.Second)
					guardPoll(p)
					if accounts != 1 || tokens != 1 {
						t.Fatal("early account retry")
					}
					time.Sleep(time.Second)
				case "expired", "abandoned":
					time.Sleep(time.Minute)
					synctest.Wait()
					if mode == "abandoned" {
						p.loginMu.Lock()
						_, ok := p.logins["fixture"]
						p.loginMu.Unlock()
						if ok {
							t.Error("abandoned credential retained")
						}
						return
					}
				}
				next := guardPoll(p)
				if mode == "expired" || mode == "uncertain" {
					if next.Code != 410 || tokens != 1 || accounts != 1 {
						t.Errorf("not stopped: %d tokens=%d accounts=%d", next.Code, tokens, accounts)
					}
				} else if !strings.Contains(next.Body.String(), `"done":true`) || tokens != 1 || accounts != 2 {
					t.Errorf("tokens=%d accounts=%d status=%d", tokens, accounts, next.Code)
				}
				if mode == "wait" {
					a := p.cfg.Pool.AuthByUID("fixture")
					if a == nil || a.ExpiresAt != issued.Add(time.Minute).Unix() {
						t.Error("account wait extended token lifetime")
					}
				}
				if len(p.logins) != 0 {
					t.Error("session retained")
				}
			})
		})
	}
}

func TestLoginFirstSaveGuard(t *testing.T) {
	for _, mode := range []string{"spent", "pending", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			pl := pool.New("")
			defer pl.Close()
			dir := t.TempDir()
			p := New(Config{Pool: pl, AuthDir: dir})
			a := &auth.Auth{UID: "first", AccessToken: "at", RefreshToken: "rt", ExpiresAt: time.Now().Unix() + 3600, FilePath: filepath.Join(dir, "workbuddy-first.json")}
			lease, err := auth.BeginRefresh(a, a.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Finish(false)
			if mode != "pending" {
				if err := lease.Finish(false); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "corrupt" {
				files, err := os.ReadDir(dir)
				if err != nil || len(files) != 1 {
					t.Fatal("missing ledger")
				}
				if err := os.WriteFile(filepath.Join(dir, files[0].Name()), []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.saveCredential(a, time.Time{}); err == nil || pl.AuthByUID(a.UID) != nil {
				t.Error("unsafe credential accepted")
			}
			if _, err := os.Stat(a.FilePath); !os.IsNotExist(err) {
				t.Error("credential published")
			}
		})
	}
}

func guardImport(t *testing.T, p *Panel, domain string) string {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	f, err := form.CreateFormFile("file", "fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, `[{"uid":"secret-user","expires_at":1950000000000,"access_token":"secret-access","refresh_token":"secret-refresh","domain":%q},{"uid":"second","expires_at":1950000000000,"access_token":"other","refresh_token":"another","domain":%q}]`, domain, domain)
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	w := httptest.NewRecorder()
	p.importCockpit(w, r)
	return w.Body.String()
}

func TestLoginImportStop(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, source := range []string{"oauth", "import"} {
		for _, tc := range []struct {
			realm        string
			step, status int
		}{
			{"cn", 1, 401},     // check-in
			{"cn", 2, 403},     // balance
			{"global", 1, 403}, // registration
			{"global", 2, 429}, // trial
			{"global", 3, 401}, // check-in status
			{"global", 4, 403}, // check-in
			{"global", 5, 401}, // balance summary must not fall back
		} {
			t.Run(fmt.Sprintf("%s/%s/%d", source, tc.realm, tc.step), func(t *testing.T) {
				var logs bytes.Buffer
				prev := log.Writer()
				log.SetOutput(&logs)
				defer log.SetOutput(prev)
				var paths []string
				p := guardPanel(t, tc.realm, func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v2/plugin/auth/token":
						io.WriteString(w, `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600}}`)
						return
					case "/v2/plugin/login/account":
						io.WriteString(w, `{"code":0,"data":{"uid":"secret-user","nickname":"secret-nick"}}`)
						return
					}
					paths = append(paths, r.URL.Path)
					if len(paths) >= tc.step {
						w.WriteHeader(tc.status)
						io.WriteString(w, `{"msg":"secret-upstream"}`)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/register") {
						io.WriteString(w, `{"code":200}`)
						return
					}
					io.WriteString(w, `{"code":0,"data":{}}`)
				})
				if source == "oauth" {
					if w := guardPoll(p); !strings.Contains(w.Body.String(), `"done":true`) || strings.Contains(w.Body.String(), "secret-upstream") {
						t.Error("unexpected login result")
					}
				} else {
					domain := loginsite.ForRealm(tc.realm).Domain
					if !strings.Contains(guardImport(t, p, domain), `"imported":2`) {
						t.Error("batch did not finish")
					}
					if !strings.Contains(guardImport(t, p, domain), `"skipped":2`) {
						t.Error("duplicate import")
					}
				}
				if len(paths) != tc.step {
					t.Errorf("requests=%v want %d", paths, tc.step)
				}
				if strings.Contains(logs.String(), "secret") {
					t.Error("sensitive log")
				}
			})
		}
	}
}

func TestLoginAccountDeadlineAndBusy(t *testing.T) {
	for _, mode := range []string{"late", "excessive", "concurrent"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				entered, release := make(chan struct{}), make(chan struct{})
				p := guardPanel(t, "cn", func(w http.ResponseWriter, r *http.Request) {
					calls++
					switch calls {
					case 1:
						io.WriteString(w, `{"code":0,"data":{"accessToken":"at","refreshToken":"rt","expiresIn":30}}`)
					case 2:
						switch mode {
						case "late":
							time.Sleep(31 * time.Second)
							io.WriteString(w, `{"code":0,"data":{"uid":"late"}}`)
						case "excessive":
							w.Header().Set("Retry-After", "30")
							w.WriteHeader(429)
						case "concurrent":
							io.WriteString(w, `{"code":12151}`)
						}
					case 3:
						if mode != "concurrent" || !strings.HasSuffix(r.URL.Path, "/account") {
							t.Error("unexpected re-exchange")
						}
						close(entered)
						<-release
						w.WriteHeader(403)
					default:
						t.Error("unexpected request")
					}
				})
				first := guardPoll(p)
				switch mode {
				case "late":
					if first.Code != 410 {
						t.Error("late account accepted")
					}
				case "excessive":
					if !strings.Contains(first.Body.String(), `"fatal":true`) {
						t.Error("impossible wait retained")
					}
				case "concurrent":
					done := make(chan struct{})
					go func() { defer close(done); guardPoll(p) }()
					<-entered
					if w := guardPoll(p); !strings.Contains(w.Body.String(), `"done":false`) || calls != 3 {
						t.Error("concurrent poll sent a request")
					}
					close(release)
					<-done
				}
				if guardPoll(p).Code != 410 || len(p.logins) != 0 {
					t.Error("session survived terminal response")
				}
				if entries, err := os.ReadDir(p.cfg.AuthDir); err != nil || len(entries) != 0 {
					t.Fatal("unconfirmed login saved")
				}
			})
		})
	}
}

func TestLoginImportBlockedBeforeMaintenance(t *testing.T) {
	for _, source := range []string{"login", "import"} {
		t.Run(source, func(t *testing.T) {
			p := guardPanel(t, "cn", func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/plugin/auth/token":
					io.WriteString(w, `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600}}`)
				case "/v2/plugin/login/account":
					io.WriteString(w, `{"code":0,"data":{"uid":"secret-user"}}`)
				default:
					t.Error("maintenance for blocked login")
					w.WriteHeader(403)
				}
			})
			for _, rt := range []string{"secret-refresh", "another"} {
				a := &auth.Auth{FilePath: filepath.Join(p.cfg.AuthDir, "previous.json")}
				l, err := auth.BeginRefresh(a, rt)
				if err != nil {
					t.Fatal(err)
				}
				if err := l.Finish(false); err != nil {
					t.Fatal(err)
				}
			}
			var result string
			if source == "login" {
				w := guardPoll(p)
				result = w.Body.String()
				if w.Code == 200 || guardPoll(p).Code != 410 {
					t.Fatal("blocked login replayed")
				}
			} else {
				result = guardImport(t, p, "www.workbuddy.cn")
				if !strings.Contains(result, `"skipped":2`) {
					t.Error("blocked credentials not skipped")
				}
			}
			if strings.Contains(result, "secret") || p.cfg.Pool.AuthByUID("secret-user") != nil {
				t.Error("blocked credential exposed or published")
			}
			if files, err := filepath.Glob(filepath.Join(p.cfg.AuthDir, "*.json")); err != nil || len(files) != 0 {
				t.Error("blocked credentials on disk")
			}
		})
	}
}

func TestLoginAlreadyCheckedIn(t *testing.T) {
	for _, status := range []int{200, 403} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			p := guardPanel(t, "cn", func(w http.ResponseWriter, r *http.Request) {
				calls++
				if strings.HasSuffix(r.URL.Path, "/daily-checkin") {
					w.WriteHeader(status)
					io.WriteString(w, `{"code":10001,"msg":"already checked in today"}`)
					return
				}
				io.WriteString(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[]}}}}`)
			})
			a := &auth.Auth{UID: "local", AccessToken: "at", RefreshToken: "rt", ExpiresAt: time.Now().Unix() + 3600}
			p.cfg.Pool.Add(a)
			result := p.maintainLogin(a)
			st, _ := p.cfg.Pool.Status(a.UID)
			if status == 200 {
				if calls != 2 || !st.CheckinDone || result.stopped || result.message != "" {
					t.Error("normal idempotent check-in blocked")
				}
			} else if calls != 1 || st.CheckinDone || !result.stopped {
				t.Error("refusal hidden by check-in text")
			}
		})
	}
}
