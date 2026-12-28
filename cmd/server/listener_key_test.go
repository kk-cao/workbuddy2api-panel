package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/livecfg"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestListenerKeyBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, listen, key, envAddr, envKey string
		reject                             bool
	}{
		{"default-all", ":7863", "", "", "", true},
		{"port-only", "7863", "test_key", "", "", true},
		{"ipv4-any", "0.0.0.0:7863", "test_key", "", "", true},
		{"ipv6-any", "[::]:7863", "  \t", "", "", true},
		{"nonlocal", "192.0.2.4:7863", " TEST_KEY ", "", "", true},
		{"hostname", "server.example.invalid:7863", "", "", "", true},
		{"local-v4", "127.0.0.1:7863", "", "", "", false},
		{"local-v4-other", "127.1.2.3:7863", "test_key", "", "", false},
		{"local-v6", "[::1]:7863", "test_key", "", "", false},
		{"local-name", "localhost:7863", "", "", "", false},
		{"explicit-key", ":7863", "fixture-only", "", "", false},
		{"env-key", ":7863", "test_key", "", "fixture-env", false},
		{"env-exposed", "127.0.0.1:7863", "", "0.0.0.0:7863", "", true},
		{"env-local", ":7863", "", "[::1]:7863", "", false},
		{"env-example", ":7863", "fixture-only", "", "test_key", true},
		{"env-blank", ":7863", "fixture-only", "", "   ", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WB2A_LISTEN", tc.envAddr)
			t.Setenv("WB2A_API_KEY", tc.envKey)
			p := filepath.Join(t.TempDir(), "config.json")
			raw, _ := json.Marshal(map[string]string{"listen": tc.listen, "api_key": tc.key})
			if err := os.WriteFile(p, raw, 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if (err != nil) != tc.reject {
				t.Fatal("unexpected listener decision")
			}
			if err != nil && (!strings.Contains(err.Error(), "WB2A_API_KEY") || strings.Contains(err.Error(), "fixture-")) {
				t.Fatal("missing remediation or key leaked")
			}
			if tc.name == "local-name" && cfg.Listen != "127.0.0.1:7863" {
				t.Fatal("weak-key localhost must bind a literal loopback address")
			}
			if err == nil && tc.envKey != "" && cfg.APIKey != tc.envKey {
				t.Fatal("ignored key override")
			}
			if after, err := os.ReadFile(p); err != nil || string(after) != string(raw) {
				t.Fatal("startup rewrote configuration")
			}
		})
	}
}

func TestListenerKeySave(t *testing.T) {
	for _, tc := range []struct {
		name, envAddr, envKey string
		reject                bool
	}{
		{"reject-listen", "", "", true},
		{"inference-from-env", "", "fixture-override", false},
		{"listen-from-env", "127.0.0.1:7777", "", false},
		{"local-name-env", "localhost:7777", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WB2A_LISTEN", tc.envAddr)
			t.Setenv("WB2A_API_KEY", tc.envKey)
			p := filepath.Join(t.TempDir(), "config.json")
			before := `{"listen":"127.0.0.1:7777","api_key":"test_key","custom":true}`
			if err := os.WriteFile(p, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			pl := pool.New("")
			defer pl.Close()
			up := upstream.New()
			sch := scheduler.New(scheduler.Config{Pool: pl, Upstream: up})
			live := livecfg.New(livecfg.Snapshot{APIKey: cfg.APIKey})
			restart, err := saveConfig([]byte(`{"listen":":7777","pool":{"max_in_flight":3}}`), p, live, pl, up, sch)
			if tc.envAddr != "" && len(restart) != 0 {
				t.Fatal("unchanged effective listener requested a restart")
			}
			if (err != nil) != tc.reject {
				t.Fatal("unexpected save decision")
			}
			raw, err := os.ReadFile(p)
			if err != nil || strings.Contains(string(raw), "fixture-override") || live.Load().APIKey != cfg.APIKey {
				t.Fatal("key changed or was persisted")
			}
			if tc.reject {
				if string(raw) != before {
					t.Fatal("failed save touched disk")
				}
				if _, err := os.Stat(p + ".tmp"); !os.IsNotExist(err) {
					t.Fatal("temporary file leaked")
				}
			} else if fresh, err := Load(p); err != nil || fresh.Pool.MaxInFlight != 3 || fresh.APIKey != cfg.APIKey {
				t.Fatal("saved config cannot restart")
			}
		})
	}
}
