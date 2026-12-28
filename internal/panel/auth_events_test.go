package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestAuthEventsBoundedRedacted(t *testing.T) {
	up := &upstream.Client{}
	p := New(Config{AdminKey: "fixture-admin", Upstream: up})
	a := &auth.Auth{UID: "SECRET-uid", AccessToken: "SECRET", RefreshToken: "SECRET", Nickname: "SECRET"}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			up.ObserveFrame(a, &upstream.Error{Status: 401, Code: 401, Msg: "SECRET-body", RetryAfter: 3 * time.Minute})
			_ = up.AuthEvents()
		})
	}
	wg.Wait()
	for _, key := range []string{"", "wrong", "fixture-admin"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/panel/api/auth-events", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		p.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), "SECRET") || strings.Contains(w.Body.String(), "fixture-admin") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unsafe diagnostic export")
		}
		if key != "fixture-admin" {
			if w.Code != 401 || strings.Contains(w.Body.String(), "events") {
				t.Fatal("diagnostics not protected")
			}
			continue
		}
		var doc struct{ Events []upstream.AuthEvent }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &doc) != nil || len(doc.Events) != 64 {
			t.Fatal("ring count or encoding")
		}
		for i, e := range doc.Events {
			if e.Sequence != uint64(37+i) || e.Account == "" || e.HTTP != 200 || e.Code != 401 || e.WaitMS != 180000 || e.Source != "frame" || e.Attempt != 0 {
				t.Fatal("bad record")
			}
		}
	}
}
