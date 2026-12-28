package server

import (
	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCNDirectoryStatusAndVisibility(t *testing.T) {
	set := func(at time.Time) {
		dynamicModelsCache.Lock()
		defer dynamicModelsCache.Unlock()
		dynamicModelsCache.ids = nil
		if !at.IsZero() {
			dynamicModelsCache.ids = []upstream.ModelInfo{{ID: "private", ContextWindow: 24000, MaxTokens: 500}, {ID: "public", ContextWindow: 24000, MaxTokens: 500}}
		}
		dynamicModelsCache.fetched = at
		dynamicModelsCache.lastFail = time.Time{}
	}
	defer set(time.Time{})
	set(time.Now().Add(-time.Minute))
	var calls atomic.Int32
	up := newFakeUpstream(t, func(string) (int, string, bool) { calls.Add(1); return 500, "temporary", false })
	p := testPoolWith(&auth.Auth{UID: "fixture", AccessToken: "test", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, ModelsHidden: []string{"cn:private"}})
	out, status := CNModels(p, up, false)
	if len(out) != 2 || status.Source != "cache" || status.Stale || status.UpdatedAt == nil {
		t.Fatalf("bad cache state: %+v", status)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/models", nil))
	if strings.Contains(rec.Body.String(), "cn:private") || !strings.Contains(rec.Body.String(), "cn:public") {
		t.Fatal("hidden model leaked or visible model missing")
	}
	out, status = CNModels(p, up, true)
	n := calls.Load()
	if len(out) != 2 || status.Source != "fallback" || status.RetryAt == nil || n == 0 {
		t.Fatal("manual refresh did not report fallback")
	}
	_, _ = CNModels(p, up, true)
	if calls.Load() != n {
		t.Fatal("manual request bypassed failure cooldown")
	}
	set(time.Now().Add(-25 * time.Hour))
	out, status = CNModels(p, up, false)
	if len(out) != 0 || !status.Expired || !status.Stale {
		t.Fatalf("expired data still visible %+v", status)
	}
}

func TestDirectoryPrefersRecentSuccessAndSkipsRevoked(t *testing.T) {
	p := testPoolWith(&auth.Auth{UID: "a", AccessToken: "one", ExpiresAt: 9999999999}, &auth.Auth{UID: "b", AccessToken: "two", ExpiresAt: 9999999999})
	up := newFakeUpstream(t, func(string) (int, string, bool) { panic("selection must be local") })
	NewHandler(Config{Pool: p, Upstream: up})
	pick := func() *auth.Auth { return catalogAccount(p, up, p.AvailableUIDsForRealm("cn")) }
	p.NoteSuccess("b")
	if got := pick(); got == nil || got.UID != "b" {
		t.Fatal("ignored recent success")
	}
	p.MarkRenewDead("b", "revoked")
	if got := pick(); got == nil || got.UID != "a" {
		t.Fatal("used revoked renewal")
	}
	p.MarkRenewDead("a", "revoked")
	if pick() != nil {
		t.Fatal("all renewals revoked")
	}
}

func TestDirectory401AfterRestart(t *testing.T) {
	clear := func() {
		dynamicModelsCache.Lock()
		defer dynamicModelsCache.Unlock()
		dynamicModelsCache.ids = nil
		dynamicModelsCache.fetched = time.Time{}
		dynamicModelsCache.lastFail = time.Time{}
		dynamicModelsCache.reason = ""
	}
	clear()
	defer clear()
	var calls atomic.Int32
	up := newFakeUpstream(t, func(string) (int, string, bool) { calls.Add(1); return 401, "<html>private</html>", false })
	up.DirectoryBase = t.TempDir() + "/directory"
	at := time.Now().Add(-time.Hour)
	up.DirectorySnapshot("cn", []upstream.ModelInfo{{ID: "persisted"}}, upstream.CatalogStatus{Source: "upstream", UpdatedAt: &at})
	p := testPoolWith(&auth.Auth{UID: "a", AccessToken: "one", ExpiresAt: 9999999999}, &auth.Auth{UID: "b", AccessToken: "two", ExpiresAt: 9999999999})
	NewHandler(Config{Pool: p, Upstream: up})
	for i := 0; i < 2; i++ {
		rows, s := CNModels(p, up, true)
		if len(rows) != 1 || rows[0].ID != "persisted" || !s.Disk || s.Reason != "status 401" || s.RetryAt == nil || !s.UpdatedAt.Equal(at) || s.Source != "fallback" {
			t.Fatalf("bad fallback %+v", s)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("a directory 401 must stop optional lookups and preserve the cached display, got %d calls", calls.Load())
	}
	if len(cachedModelsSnapshot()) != 0 {
		t.Fatal("display cache leaked into routing hints")
	}
}
