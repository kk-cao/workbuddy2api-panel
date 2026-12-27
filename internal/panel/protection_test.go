package panel

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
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
			pl.Add(a)
			pl.StopMaintenance(a, 0, true)
			up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
			p := New(Config{Pool: pl, AuthDir: t.TempDir(), Upstream: up})
			p.logins["fixture"] = loginSession{created: time.Now(), realm: realm, site: loginsite.ForRealm(realm).ID}
			w := httptest.NewRecorder()
			p.loginPoll(w, httptest.NewRequest("GET", "/panel/api/login/poll?state=fixture", nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"done":true`) || pl.AuthByUID(a.UID).RefreshTokenValue() != "new" {
				t.Fatalf("login=%d %s", w.Code, w.Body)
			}
			var buf bytes.Buffer
			form := multipart.NewWriter(&buf)
			f, err := form.CreateFormFile("file", "accounts.json")
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(f, `[{"uid":"restricted","access_token":"other","refresh_token":"imported","domain":%q}]`, domain)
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
			r = httptest.NewRequest("POST", "/", nil)
			r.SetPathValue("uid", a.UID)
			w = httptest.NewRecorder()
			p.accountRevive(w, r)
			st, _ := pl.Status(a.UID)
			if w.Code != 409 || calls.Load() != 0 || !st.Disabled || !st.UpstreamRestricted {
				t.Fatalf("revive=%d maintenance=%d restricted=%v disabled=%v", w.Code, calls.Load(), st.UpstreamRestricted, st.Disabled)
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
