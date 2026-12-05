package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestModelHeaderTimeoutConfigNormalize(t *testing.T) {
	// 缺省为空 map（nil），老配置零回归。
	defCfg, err := ParseConfig([]byte(`{}`))
	if err != nil {
		t.Fatalf("parse empty: %v", err)
	}
	if len(defCfg.Upstream.ModelHeaderTimeoutSeconds) != 0 {
		t.Fatalf("default model_header_timeout_seconds=%v want empty", defCfg.Upstream.ModelHeaderTimeoutSeconds)
	}

	// 支持裸名与 realm:model，键自动去空白转小写，边界值 1 与 3600 合法。
	cfg, err := ParseConfig([]byte(`{
		"upstream": {
			"header_timeout_seconds": 90,
			"model_header_timeout_seconds": {
				" DeepSeek-R1 ": 300,
				"GLOBAL:Claude-Opus-4-6": 3600,
				"CN:glm-5.2": 1
			}
		}
	}`))
	if err != nil {
		t.Fatalf("parse valid: %v", err)
	}
	want := map[string]int{
		"deepseek-r1":            300,
		"global:claude-opus-4-6": 3600,
		"cn:glm-5.2":             1,
	}
	if len(cfg.Upstream.ModelHeaderTimeoutSeconds) != len(want) {
		t.Fatalf("len=%d want %d (%v)", len(cfg.Upstream.ModelHeaderTimeoutSeconds), len(want), cfg.Upstream.ModelHeaderTimeoutSeconds)
	}
	for k, v := range want {
		if got := cfg.Upstream.ModelHeaderTimeoutSeconds[k]; got != v {
			t.Errorf("key %q = %d want %d", k, got, v)
		}
	}
}

func TestModelHeaderTimeoutConfigValidationErrors(t *testing.T) {
	badInputs := []struct {
		name string
		raw  string
	}{
		{"zero", `{"upstream":{"model_header_timeout_seconds":{"glm-5.2":0}}}`},
		{"negative", `{"upstream":{"model_header_timeout_seconds":{"glm-5.2":-10}}}`},
		{"over-max", `{"upstream":{"model_header_timeout_seconds":{"glm-5.2":3601}}}`},
		{"empty-key", `{"upstream":{"model_header_timeout_seconds":{"   ":60}}}`},
		{"missing-model-after-colon", `{"upstream":{"model_header_timeout_seconds":{"cn:":60}}}`},
		{"missing-realm-before-colon", `{"upstream":{"model_header_timeout_seconds":{":glm-5.2":60}}}`},
		{"case-conflict", `{"upstream":{"model_header_timeout_seconds":{"DeepSeek-R1":100,"deepseek-r1":200}}}`},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(tc.raw)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.raw)
			}
		})
	}
}

func TestModelHeaderTimeoutApplyAndRestartFields(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{
		"upstream": {
			"header_timeout_seconds": 75,
			"model_header_timeout_seconds": {
				"DeepSeek-R1": 240,
				"global:DeepSeek-R1": 360
			}
		}
	}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	up := upstream.New()
	applyUpstreamHeaderPolicy(up, cfg)

	if got := up.HeaderTimeoutFor("global", "deepseek-r1"); got != 360*time.Second {
		t.Fatalf("global:deepseek-r1=%v want 360s", got)
	}
	if got := up.HeaderTimeoutFor("cn", "deepseek-r1"); got != 240*time.Second {
		t.Fatalf("cn:deepseek-r1=%v want 240s", got)
	}
	if got := up.HeaderTimeoutFor("cn", "other"); got != 75*time.Second {
		t.Fatalf("fallback=%v want 75s", got)
	}
	if !slices.Contains(restartRequiredFields(cfg), "upstream.model_header_timeout_seconds") {
		t.Fatal("upstream.model_header_timeout_seconds missing from restartRequiredFields")
	}
}

func TestConfigExampleJSONParsesCleanly(t *testing.T) {
	examplePath := filepath.Join("..", "..", "config.example.json")
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read config.example.json: %v", err)
	}
	if _, err := ParseConfig(raw); err != nil {
		t.Fatalf("config.example.json failed ParseConfig: %v", err)
	}
}
