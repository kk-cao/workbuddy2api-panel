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
