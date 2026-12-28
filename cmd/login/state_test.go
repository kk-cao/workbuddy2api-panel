package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

func fixtureState(t *testing.T, path string, s loginsite.Site, created time.Time) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"state": "secret-state", "created_at": created.UTC(), "realm": s.Realm, "site": s.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLoginStateReplay(t *testing.T) {
	for _, response := range []string{`{"code":12151}`, `{"code":0,"data":{}}`, "secret-body"} {
		path := filepath.Join(t.TempDir(), "state.json")
		site := loginsite.For("cn")
		fixtureState(t, path, site, time.Now())
		calls := 0
		client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			body := response
			if strings.HasSuffix(r.URL.Path, "/token") {
				body = `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600}}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		for range 2 {
			var out bytes.Buffer
			failed, msg := captureLogin(t, func() { runPoll(site, path, client, &out) })
			if !failed || strings.Contains(msg, "secret") || out.Len() != 0 {
				t.Error("unsafe failure")
			}
		}
		if calls != 2 {
			t.Errorf("requests=%d want 2", calls)
		}
	}
}

func TestLoginStateLifetime(t *testing.T) {
	for _, age := range []time.Duration{15 * time.Minute, 24 * time.Hour, -time.Hour} {
		t.Run(fmt.Sprint(age), func(t *testing.T) {
			site := loginsite.For("intl")
			path := filepath.Join(t.TempDir(), "state.json")
			fixtureState(t, path, site, time.Now().Add(-age))
			client := &http.Client{Transport: loginTransport(func(*http.Request) (*http.Response, error) {
				t.Error("expired state sent")
				return nil, io.EOF
			})}
			failed, _ := captureLogin(t, func() { runPoll(site, path, client, io.Discard) })
			if !failed {
				t.Error("accepted invalid timestamp")
			}
		})
	}
}

func TestLoginExclusiveConsumption(t *testing.T) {
	site := loginsite.For("workbuddy")
	path := filepath.Join(t.TempDir(), "state.json")
	fixtureState(t, path, site, time.Now())
	entered, release := make(chan struct{}), make(chan struct{})
	client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, io.EOF
	})}
	done := make(chan error, 1)
	go func() { done <- poll(site, path, client, io.Discard, "") }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("did not enter: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Error("state not consumed before send")
	}
	if err := poll(site, path, client, io.Discard, ""); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Error("concurrent poll not excluded")
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("lost response accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Error("uncertain state restored")
	}
}

func TestLoginPrivateState(t *testing.T) {
	site := loginsite.For("cn")
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	ls := loginState{CreatedAt: time.Now().UTC(), State: "test", Realm: site.Realm, Site: site.ID}
	if err := saveState(path, ls); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !private(info) {
		t.Fatal("unsafe permissions")
	}
	if _, err := takeState(path, loginsite.For("intl")); err == nil {
		t.Fatal("site mismatch accepted")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if info, err = os.Lstat(path); err == nil && info.Mode().Perm() == 0644 {
		if _, err := takeState(path, site); err == nil {
			t.Fatal("public state accepted")
		}
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err == nil {
		if saveState(link, ls) == nil {
			t.Fatal("symlink accepted")
		}
		if _, err := takeState(link, site); err == nil {
			t.Fatal("symlink consumed")
		}
	}
}

func TestLoginStateRequiresBinding(t *testing.T) {
	site := loginsite.For("intl")
	now := time.Now().UTC()
	for _, ls := range []loginState{
		{State: "s", Site: "intl", Realm: "global"},
		{State: "s", CreatedAt: now, Realm: "global"},
		{State: "s", CreatedAt: now, Site: "intl"},
		{State: "s", CreatedAt: now, Site: "workbuddy", Realm: "global"},
		{State: "s", CreatedAt: now, Site: "intl", Realm: "global", RetryAt: "not a date"},
	} {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := saveState(path, ls); err != nil {
			t.Fatal(err)
		}
		if _, err := takeState(path, site); err == nil {
			t.Error("unbound state accepted")
		}
	}
}

func TestLoginPendingRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		site := loginsite.For("cn")
		created := time.Now()
		fixtureState(t, path, site, created)
		calls := 0
		client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			status, body, h := 200, `{"code":11217}`, http.Header{}
			if calls == 1 {
				status = 429
				h.Set("Retry-After", "30")
			}
			return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		for i, want := range []int{1, 1, 2, 2} {
			if err := poll(site, path, client, io.Discard, ""); err == nil || calls != want {
				t.Fatalf("poll %d calls=%d", i, calls)
			}
			switch i {
			case 0:
				time.Sleep(29 * time.Second)
			case 1:
				time.Sleep(time.Second)
			case 2:
				time.Sleep(time.Until(created.Add(stateTTL)))
			}
		}
	})
}

func TestLoginAccountExpiresInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "state.json")
		site := loginsite.For("cn")
		fixtureState(t, path, site, time.Now())
		client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
			body := `{"code":0,"data":{"accessToken":"secret","refreshToken":"secret","expiresIn":1}}`
			if strings.HasSuffix(r.URL.Path, "/account") {
				time.Sleep(time.Second)
				body = `{"code":0,"data":{"uid":"test"}}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		dst := filepath.Join(dir, "auths")
		var out bytes.Buffer
		if err := poll(site, path, client, &out, dst); err == nil || out.Len() != 0 {
			t.Fatal("expired token saved")
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatal("unexpected save")
		}
	})
}
