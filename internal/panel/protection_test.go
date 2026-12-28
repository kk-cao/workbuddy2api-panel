package panel

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestRestrictedPanelLoginImportAndRevive(t *testing.T) {
	prevGlobal := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(prevGlobal)
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			var calls atomic.Int32
			domain := "www.codebuddy.cn"
			if realm == "global" {
				domain = "www.workbuddy.ai"
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/plugin/auth/token":
					fmt.Fprintf(w, `{"code":0,"data":{"accessToken":"access","refreshToken":"new","expiresIn":3600,"domain":%q}}`, domain)
				case "/v2/plugin/login/account":
					io.WriteString(w, `{"code":0,"data":{"uid":"restricted","nickname":"test"}}`)
				default:
					calls.Add(1)
					io.WriteString(w, `{"code":0,"data":{}}`)
				}
			}))
			defer srv.Close()
			orig := siteResolver
			defer func() { siteResolver = orig }()
			siteResolver = func(id string) loginSite { s := loginsite.For(id); s.API = srv.URL; return s }
			pl := pool.New("")
			defer pl.Close()
			a := &auth.Auth{UID: "restricted", RefreshToken: "original", Domain: domain}
			a.FilePath = filepath.Join(t.TempDir(), "workbuddy-restricted.json")
			a.AccessToken = "old"
			if err := a.SaveAtomic(); err != nil {
				t.Fatal(err)
			}
			pl.Add(a)
			pl.StopMaintenance(a, 0, true)
			up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
			p := New(Config{Pool: pl, AuthDir: filepath.Dir(a.FilePath), Upstream: up})
			p.logins["fixture"] = loginSession{created: time.Now(), realm: realm, site: loginsite.ForRealm(realm).ID}
			w := httptest.NewRecorder()
			p.loginPoll(w, httptest.NewRequest("GET", "/panel/api/login/poll?state=fixture", nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"done":true`) || pl.AuthByUID(a.UID).RefreshTokenValue() != "new" {
				t.Fatalf("login=%d %s", w.Code, w.Body)
			}
			if err := a.SaveAtomic(); err == nil {
				t.Error("late refresh overwrote login")
			}
			loggedIn := pl.AuthByUID(a.UID)
			var buf bytes.Buffer
			form := multipart.NewWriter(&buf)
			f, err := form.CreateFormFile("file", "accounts.json")
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(f, `[{"uid":"restricted","expires_at":1950000000000,"access_token":"other","refresh_token":"imported","domain":%q}]`, domain)
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "/panel/api/import/cockpit", &buf)
			r.Header.Set("Content-Type", form.FormDataContentType())
			w = httptest.NewRecorder()
			p.importCockpit(w, r)
			if w.Code != 200 || pl.AuthByUID(a.UID).RefreshTokenValue() != "imported" {
				t.Fatalf("import=%d %s", w.Code, w.Body)
			}
			if err := loggedIn.SaveAtomic(); err == nil {
				t.Error("late refresh overwrote import")
			}
			imported := pl.AuthByUID(a.UID)
			r = httptest.NewRequest("POST", "/", nil)
			r.SetPathValue("uid", a.UID)
			w = httptest.NewRecorder()
			p.accountRevive(w, r)
			st, _ := pl.Status(a.UID)
			if w.Code != 409 || calls.Load() != 0 || !st.Disabled || !st.UpstreamRestricted {
				t.Fatalf("revive=%d maintenance=%d restricted=%v disabled=%v", w.Code, calls.Load(), st.UpstreamRestricted, st.Disabled)
			}
			duplicate := filepath.Join(filepath.Dir(a.FilePath), "workbuddy-other.json")
			if err := os.WriteFile(duplicate, []byte("{\"uid\":\"restricted\",\"accessToken\":\"other\"}"), 0600); err != nil {
				t.Fatal(err)
			}
			p.accountRemove(httptest.NewRecorder(), r)
			if _, err := os.Stat(duplicate); err != nil {
				t.Fatal("removed another file with same uid")
			}
			if _, err := os.Stat(a.FilePath + ".bak"); !os.IsNotExist(err) {
				t.Fatal("backup not removed")
			}
			if err := imported.SaveAtomic(); err == nil {
				t.Error("late refresh recreated removed file")
			}
			if _, err := os.Stat(a.FilePath); !os.IsNotExist(err) {
				t.Errorf("removed file exists: %v", err)
			}
		})
	}
}

type pausedLogin struct{ upstream.MaintenancePolicy }

func (pausedLogin) FirewallWait() time.Duration { return time.Minute }

func TestLoginStopsDuringFirewallHold(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()
	p := New(Config{Upstream: &upstream.Client{Maintenance: pausedLogin{}}})
	for _, realm := range []string{"cn", "global"} {
		if _, code, err := p.doJSON(http.MethodGet, srv.URL, nil, nil, loginsite.ForRealm(realm)); code != 503 || err == nil || calls.Load() != 0 {
			t.Fatalf("login was sent during hold, status=%d", code)
		}
	}
}

func TestCredentialFailureAndManualDisable(t *testing.T) {
	pl := pool.New("")
	defer pl.Close()
	dir := t.TempDir()
	p := New(Config{Pool: pl, AuthDir: dir})
	path := filepath.Join(dir, "workbuddy-user.json")
	makeAuth := func(token string) *auth.Auth {
		return &auth.Auth{UID: "user", FilePath: path, AccessToken: token, RefreshToken: token, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	}
	old := makeAuth("old")
	if err := p.saveCredential(old, time.Time{}); err != nil {
		t.Fatal(err)
	}
	pl.Disable(old.UID, "manual")
	expired := makeAuth("expired")
	expired.ExpiresAt = time.Now().Unix()
	incomplete := makeAuth("partial")
	incomplete.RefreshToken = " "
	other := makeAuth("intl")
	other.Domain = "www.codebuddy.ai"
	for _, bad := range []*auth.Auth{expired, incomplete, other} {
		if err := p.saveCredential(bad, time.Time{}); err == nil {
			t.Fatal("accepted invalid replacement")
		}
	}
	if err := p.saveCredential(makeAuth("late"), time.Now().Add(-loginTTL)); err != errLoginExpired {
		t.Fatalf("expired session: %v", err)
	}
	if err := os.Mkdir(path+".bak", 0700); err != nil {
		t.Fatal(err)
	}
	if err := p.saveCredential(makeAuth("failed"), time.Time{}); err == nil {
		t.Fatal("expected backup failure")
	}
	if _, err := p.removeCredential(old.UID); err == nil {
		t.Fatal("unexpected removal")
	}
	if pl.AuthByUID(old.UID) != old {
		t.Fatal("lost current login")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte("old")) {
		t.Fatal("lost original file")
	}
	if err := os.Remove(path + ".bak"); err != nil {
		t.Fatal(err)
	}
	if err := old.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	if err := p.saveCredential(makeAuth("new"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if st, _ := pl.Status(old.UID); !st.Disabled {
		t.Fatal("manual disable lost")
	}
}

func TestConcurrentCredentialChanges(t *testing.T) {
	pl := pool.New("")
	defer pl.Close()
	dir := t.TempDir()
	p := New(Config{Pool: pl, AuthDir: dir})
	path := filepath.Join(dir, "workbuddy-user.json")
	start := make(chan struct{})
	results := make(chan error, 12)
	var all []*auth.Auth
	for i := 0; i < 12; i++ {
		if i%3 == 2 {
			go func() { <-start; _, err := p.removeCredential("user"); results <- err }()
			continue
		}
		token := fmt.Sprint(i)
		a := &auth.Auth{UID: "user", FilePath: path, AccessToken: token, RefreshToken: token, ExpiresAt: time.Now().Add(time.Hour).Unix()}
		all = append(all, a)
		go func() { <-start; results <- p.saveCredential(a, time.Time{}) }()
	}
	close(start)
	for i := 0; i < 12; i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	current := pl.AuthByUID("user")
	for _, a := range all {
		if a != current && a.SaveAtomic() != auth.ErrRetired {
			t.Fatal("stale writer still active")
		}
	}
	files, err := auth.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if current == nil {
		if len(files) != 0 {
			t.Fatal("deleted user reappeared")
		}
	} else if len(files) != 1 || files[0].AccessToken != current.AccessToken {
		t.Fatal("pool and disk disagree")
	}
}

func TestPollExpiredSession(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		p := New(Config{})
		p.logins["late"] = loginSession{created: time.Now().Add(-loginTTL), realm: realm, processing: true}
		w := httptest.NewRecorder()
		p.loginPoll(w, httptest.NewRequest("GET", "/?state=late", nil))
		if w.Code != http.StatusGone || len(p.logins) != 0 {
			t.Fatalf("%s: expired session remained active", realm)
		}
	}
}

func TestPollRejectsInvalidCredentials(t *testing.T) {
	for _, tc := range []struct {
		realm, domain, refresh string
		expires                int
	}{
		{"global", "www.workbuddy.cn", "rt", 3600},
		{"cn", "www.codebuddy.ai", "rt", 3600},
		{"global", "www.workbuddy.ai", "", 3600},
		{"cn", "www.codebuddy.cn", "rt", 0},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v2/plugin/auth/token" {
				t.Error("invalid token sent to account endpoint")
			}
			fmt.Fprintf(w, `{"code":0,"data":{"accessToken":"at","refreshToken":%q,"domain":%q,"expiresIn":%d}}`, tc.refresh, tc.domain, tc.expires)
		}))
		orig := siteResolver
		siteResolver = func(id string) loginSite { s := loginsite.For(id); s.API = srv.URL; return s }
		p := New(Config{})
		p.logins["bad"] = loginSession{created: time.Now(), realm: tc.realm, site: loginsite.ForRealm(tc.realm).ID}
		w := httptest.NewRecorder()
		p.loginPoll(w, httptest.NewRequest("GET", "/?state=bad", nil))
		siteResolver = orig
		srv.Close()
		if w.Code != http.StatusBadGateway {
			t.Errorf("invalid %s token status=%d", tc.realm, w.Code)
		}
	}
}

func TestImportDuringTokenRotation(t *testing.T) {
	for _, domain := range []string{"www.codebuddy.cn", "www.codebuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			pl := pool.New("")
			defer pl.Close()
			dir := t.TempDir()
			var p *Panel
			var hits, maintenance atomic.Int32
			reimport := func() {
				var body bytes.Buffer
				form := multipart.NewWriter(&body)
				f, err := form.CreateFormFile("file", "accounts.json")
				if err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(f, `[{"uid":"u","expires_at":1950000000000,"access_token":"at","refresh_token":"same","domain":%q}]`, domain)
				if err := form.Close(); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest("POST", "/", &body)
				req.Header.Set("Content-Type", form.FormDataContentType())
				w := httptest.NewRecorder()
				p.importCockpit(w, req)
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"skipped":1`) {
					t.Fatalf("duplicate import: %d %s", w.Code, w.Body.String())
				}
			}
			client := &http.Client{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
				body := `{"code":0,"data":{}}`
				switch r.URL.Path {
				case "/v2/plugin/auth/token/refresh":
					if r.Header.Get("X-Refresh-Token") == "same" && hits.Add(1) == 1 {
						reimport()
					}
					body = `{"code":0,"data":{"accessToken":"fresh","refreshToken":"fresh","expiresIn":7200}}`
				case "/console/account":
					body = `{"code":0,"data":{"uid":"u"}}`
				default:
					maintenance.Add(1)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			up := &upstream.Client{HTTP: client, GlobalEnabled: true}
			p = New(Config{Pool: pl, AuthDir: dir, Upstream: up})
			a := &auth.Auth{UID: "u", Domain: domain, FilePath: filepath.Join(dir, "workbuddy-u.json"), AccessToken: "at", RefreshToken: "same", ExpiresAt: time.Now().Add(time.Hour).Unix()}
			_, _ = a.BackfillRealm()
			if err := p.saveCredential(a, time.Time{}); err != nil {
				t.Fatal(err)
			}
			if err := up.RefreshToken(a); err != nil {
				t.Fatal(err)
			}
			reimport()
			disk, err := auth.LoadDir(dir)
			if err != nil || len(disk) != 1 || disk[0].RefreshTokenValue() != "fresh" || pl.AuthByUID("u") != a || a.RefreshTokenValue() != "fresh" {
				t.Error("import displaced rotated credentials")
			}
			if maintenance.Load() != 0 {
				t.Errorf("unexpected maintenance requests: %d", maintenance.Load())
			}
			_ = up.RefreshToken(pl.AuthByUID("u"))
			if hits.Load() != 1 {
				t.Errorf("original refresh token sent %d times", hits.Load())
			}
		})
	}
}

type rotationTransport func(*http.Request) (*http.Response, error)

func (f rotationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoginMaintenanceRequiresCurrentCredential(t *testing.T) {
	pl := pool.New("")
	defer pl.Close()
	dir := t.TempDir()
	p := New(Config{Pool: pl, AuthDir: dir, Upstream: &upstream.Client{}})
	makeAuth := func(token string) *auth.Auth {
		return &auth.Auth{UID: "u", FilePath: filepath.Join(dir, "workbuddy-u.json"), AccessToken: token, RefreshToken: token, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	}
	first, next := makeAuth("first"), makeAuth("next")
	if err := p.saveCredential(first, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if !p.canMaintainLogin(first) {
		t.Fatal("current login should be usable")
	}
	first.Lock()
	first.ExpiresAt = time.Now().Unix()
	first.Unlock()
	if p.canMaintainLogin(first) {
		t.Fatal("expired login allowed")
	}
	if err := p.saveCredential(next, time.Now()); err != nil {
		t.Fatal(err)
	}
	stale := makeAuth("first")
	if err := p.saveCredential(stale, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if pl.AuthByUID("u") != next || p.canMaintainLogin(first) || p.canMaintainLogin(stale) || !p.canMaintainLogin(next) {
		t.Fatal("superseded credential became active")
	}
	if stale.SaveAtomic() != auth.ErrRetired {
		t.Fatal("stale import can overwrite new credentials")
	}
}
