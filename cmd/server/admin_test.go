package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/livecfg"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestSeparatePersistentAdminKey(t *testing.T) {
	t.Setenv("WB2A_ADMIN_KEY", "")
	os.Unsetenv("WB2A_ADMIN_KEY")
	path := filepath.Join(t.TempDir(), "data", "panel-admin.key")
	key, err := loadAdminKey(path, "fixture")
	if err != nil || len(key) < 32 {
		t.Fatalf("create failed: %v", err)
	}
	again, err := loadAdminKey(path, "fixture")
	if err != nil || again != key {
		t.Fatal("admin key not stable")
	}
	if _, err := loadAdminKey(path, key); err == nil {
		t.Fatal("reused inference credential")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdminKey(path, "fixture"); err == nil {
		t.Fatal("empty file accepted")
	}
	t.Setenv("WB2A_ADMIN_KEY", strings.Repeat("x", 28))
	if got, err := loadAdminKey(path, "fixture"); err != nil || got != os.Getenv("WB2A_ADMIN_KEY") {
		t.Fatal("env override failed")
	}
}

func TestOnlyChangedRestartFieldsAndImmutableInferenceKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, []byte(`{"api_key":"file-key","listen":"127.0.0.1:9000"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WB2A_API_KEY", "client-fixture")
	live := livecfg.New(livecfg.Snapshot{APIKey: "client-fixture"})
	p := pool.New("")
	defer p.Close()
	up := upstream.New()
	sch := scheduler.New(scheduler.Config{})
	save := func(body string) ([]string, error) { return saveConfig([]byte(body), file, live, p, up, sch) }
	for _, s := range []string{`{"api_key":"replacement"}`, `{"API_KEY":null}`, `{"admin_key":"replacement"}`, `null`} {
		if _, err := save(s); err == nil {
			t.Fatal("unexpected key write")
		}
	}
	for _, tc := range []struct {
		body string
		want []string
	}{
		{`{"pool":{"max_in_flight":4}}`, nil},
		{`{"listen":"127.0.0.1:9001","upstream":{"model_header_timeout_seconds":{}}}`, []string{"listen"}},
		{`{"listen":"127.0.0.1:9001"}`, nil},
		{`{"upstream":{"idle_timeout_seconds":145}}`, []string{"upstream.idle_timeout_seconds"}},
	} {
		got, err := save(tc.body)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatalf("%s: restart=%v want=%v err=%v", tc.body, got, tc.want, err)
		}
	}
	raw, _ := os.ReadFile(file)
	if live.Load().APIKey != "client-fixture" || !strings.Contains(string(raw), "file-key") || strings.Contains(string(raw), "client-fixture") {
		t.Fatal("inference key changed")
	}
}
