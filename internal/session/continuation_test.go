package session

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHermesRecoveryOnly(t *testing.T) {
	const prev = "目前主路由的网络连接已经恢复正常。"
	for _, tc := range []struct {
		message, role, marker string
		tool, want            bool
	}{
		{prev, "assistant", hermesNetworkNudge, false, true},
		{prev, "assistant", "continue", false, false},
		{prev, "assistant", hermesNetworkNudge + " more", false, false},
		{prev, "user", hermesNetworkNudge, false, false},
		{prev, "assistant", hermesNetworkNudge, true, false},
		{"```go\n" + prev, "assistant", hermesNetworkNudge, false, false},
		{strings.Repeat("a", 65537) + prev, "assistant", hermesNetworkNudge, false, false},
	} {
		assistant := map[string]any{"role": tc.role, "content": tc.message}
		if tc.tool {
			assistant["tool_calls"] = []map[string]any{{"function": map[string]string{"name": "read"}}}
		}
		raw, _ := json.Marshal(map[string]any{"model": "cn:test", "messages": []map[string]any{assistant, {"role": "user", "content": tc.marker}}})
		a, err := AnalyzeRequest(raw)
		if err != nil || (a.InterruptedTail != "") != tc.want || tc.want && a.InterruptedTail != prev {
			t.Fatalf("unexpected recovery detection: %v %v", tc.want, err)
		}
	}
}

func TestHermesReceiptsSurviveRepeatedRecovery(t *testing.T) {
	history := []map[string]any{
		{"role": "user", "content": "test"},
		{"role": "assistant", "tool_calls": []any{map[string]any{"id": "call-1", "function": map[string]string{"name": "write", "arguments": "{}"}}}},
		{"role": "tool", "tool_call_id": "call-1", "content": "done"},
	}
	for _, tail := range []string{"line\n", "```go\nx := 1", "more text"} {
		history = append(history, map[string]any{"role": "assistant", "content": tail}, map[string]any{"role": "user", "content": hermesNetworkNudge})
		raw, _ := json.Marshal(map[string]any{"messages": history})
		a, err := AnalyzeRequest(raw)
		if err != nil || !a.Completed.Matches("call-1", "write", []byte("{}")) {
			t.Fatal("receipt lost on repeated recovery", err)
		}
	}
	history = append(history, map[string]any{"role": "user", "content": "please run it again"})
	raw, _ := json.Marshal(map[string]any{"messages": history})
	a, err := AnalyzeRequest(raw)
	if err != nil || len(a.Completed) != 0 {
		t.Fatal("new turn incorrectly blocked")
	}
}
