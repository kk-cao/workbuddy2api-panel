package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestAuthArchiveAPI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archive")
	origin := new(upstream.Client)
	if err := origin.StartAuthArchive(dir); err != nil {
		t.Fatal(err)
	}
	for _, region := range []string{"cn", "global"} {
		a := &auth.Auth{UID: "secret-id", Nickname: "secret-name", AccessToken: "secret-access", RefreshToken: "secret-refresh"}
		if _, err := auth.BackfillRealmFor(a, region); err != nil {
			t.Fatal(err)
		}
		origin.ObserveFrame(a, &upstream.Error{Status: 401, Code: 12153, Msg: "secret-payload", RetryAfter: time.Minute})
	}
	origin.CloseAuthArchive()
	c := new(upstream.Client)
	if err := c.StartAuthArchive(dir); err != nil {
		t.Fatal(err)
	}
	defer c.CloseAuthArchive()
	p := New(Config{AdminKey: "test-admin-value", Upstream: c})
	call := func(query, key string, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/panel/api/auth-events"+query, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status=%d", w.Code)
		}
		for _, needle := range []string{"secret-", "test-admin-value", dir, "AccessToken", "refresh_token", "Authorization"} {
			if strings.Contains(w.Body.String(), needle) {
				t.Fatal("sensitive output")
			}
		}
		return w.Body.Bytes()
	}
	for _, key := range []string{"", "wrong-key"} {
		if strings.Contains(string(call("?archive=1", key, 401)), "events") {
			t.Fatal("unprotected archive")
		}
	}
	const admin = "test-admin-value"
	for _, query := range []string{"limit=-1", "limit=0", "limit=201", "limit=x", "before=0", "before=-3", "before=9007199254740992"} {
		call("?archive=1&"+query, admin, 400)
	}
	type page struct {
		Events []upstream.AuthEvent       `json:"events"`
		Status upstream.AuthArchiveStatus `json:"archive"`
		More   bool                       `json:"more"`
	}
	read := func(query string) page {
		var out page
		if err := json.Unmarshal(call(query, admin, 200), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	live := read("")
	if len(live.Events) != 0 || !live.Status.Enabled || live.Status.Files != 1 || live.Status.Days != 14 || live.Status.MaxBytes != 10000000 {
		t.Fatal("current process metadata")
	}
	first := read("?archive=1&limit=1")
	if !first.More || len(first.Events) != 1 || first.Events[0].Region != "global" || first.Events[0].WaitMS != 60000 || first.Events[0].Code != 12153 {
		t.Fatal("global page missing")
	}
	next := read("?archive=1&before=" + strconv.FormatUint(first.Events[0].Sequence, 10))
	if next.More || len(next.Events) != 1 || next.Events[0].Region != "cn" {
		t.Fatal("CN page missing")
	}
	c.CloseAuthArchive()
	p = New(Config{AdminKey: admin, Upstream: new(upstream.Client)})
	if disabled := read("?archive=1"); disabled.Status.Enabled || len(disabled.Events) > 0 {
		t.Fatal("disabled state")
	}
	notdir := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(notdir, []byte("secret-content"), 0600); err != nil {
		t.Fatal(err)
	}
	failed := new(upstream.Client)
	if failed.StartAuthArchive(notdir) == nil {
		t.Fatal("required error")
	}
	defer failed.CloseAuthArchive()
	p = New(Config{AdminKey: admin, Upstream: failed})
	call("?archive=1", admin, 503)
	if !read("").Status.Failed {
		t.Fatal("missing error signal")
	}
}
