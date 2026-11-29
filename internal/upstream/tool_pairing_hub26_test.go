package upstream

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestToolPairingHub26Repairs(t *testing.T) {
	run := func(t *testing.T, msgs string) []map[string]any {
		t.Helper()
		const callJSON = `{"id":"IDX","type":"function","function":{"name":"f","arguments":"{}"}}`
		msgs = strings.ReplaceAll(msgs, "CALL0", strings.ReplaceAll(callJSON, "IDX", "c0"))
		msgs = strings.ReplaceAll(msgs, "CALL1", strings.ReplaceAll(callJSON, "IDX", "c1"))
		out := PrepareBodyOpt([]byte(`{"model":"m","messages":`+msgs+`}`), false)
		var obj struct {
			Messages []map[string]any `json:"messages"`
		}
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatalf("出站不是合法 body: %v\n%s", err, out)
		}
		return obj.Messages
	}
	shape := func(msgs []map[string]any) string {
		var parts []string
		for _, m := range msgs {
			role, _ := m["role"].(string)
			if tcs, ok := m["tool_calls"].([]any); ok {
				var ids []string
				for _, tci := range tcs {
					tc, _ := tci.(map[string]any)
					id, _ := tc["id"].(string)
					ids = append(ids, id)
				}
				parts = append(parts, role+".calls("+strings.Join(ids, ",")+")")
				continue
			}
			if role == "tool" {
				id, _ := m["tool_call_id"].(string)
				parts = append(parts, "tool("+id+")")
				continue
			}
			parts = append(parts, role)
		}
		return strings.Join(parts, " | ")
	}
	call := func(id string) map[string]any {
		return map[string]any{"id": id, "type": "function",
			"function": map[string]any{"name": "f", "arguments": "{}"}}
	}

	t.Run("相邻两批并成一批：正文并入前一批的 assistant", func(t *testing.T) {
		got := run(t, `[
			{"role":"user","content":"go"},
			{"role":"assistant","content":"","tool_calls":[CALL0]},
			{"role":"assistant","content":"thinking out loud","tool_calls":[CALL1]},
			{"role":"tool","tool_call_id":"c0","content":"r0"},
			{"role":"tool","tool_call_id":"c1","content":"r1"}]`)
		if s := shape(got); s != `user | assistant.calls(c0,c1) | tool(c0) | tool(c1)` {
			t.Fatalf("shape = %s", s)
		}
		if c, _ := got[1]["content"].(string); c != "thinking out loud" {
			t.Errorf("正文丢了：%q", c)
		}
	})

	t.Run("调用与结果之间的纯正文 assistant 并回调用批", func(t *testing.T) {
		got := run(t, `[
			{"role":"user","content":"go"},
			{"role":"assistant","content":"","tool_calls":[CALL0]},
			{"role":"assistant","content":"mid"},
			{"role":"tool","tool_call_id":"c0","content":"r0"}]`)
		if s := shape(got); s != `user | assistant.calls(c0) | tool(c0)` {
			t.Fatalf("shape = %s", s)
		}
		if c, _ := got[1]["content"].(string); c != "mid" {
			t.Errorf("正文丢了：%q", c)
		}
	})

	t.Run("纯文本相邻回复不合并", func(t *testing.T) {
		got := run(t, `[
			{"role":"user","content":"go"},
			{"role":"assistant","content":"a"},
			{"role":"assistant","content":"b"}]`)
		if s := shape(got); s != `user | assistant | assistant` {
			t.Fatalf("shape = %s", s)
		}
	})

	t.Run("孤儿结果不遮挡本批后续结果", func(t *testing.T) {
		got := run(t, `[
			{"role":"user","content":"go"},
			{"role":"assistant","content":"","tool_calls":[CALL0,CALL1]},
			{"role":"tool","tool_call_id":"c0","content":"r0"},
			{"role":"tool","tool_call_id":"ghost","content":"x"},
			{"role":"user","content":"<image_resize_notice>"},
			{"role":"tool","tool_call_id":"c1","content":"r1"}]`)
		if s := shape(got); s != `user | assistant.calls(c0,c1) | tool(c0) | tool(c1) | user` {
			t.Fatalf("shape = %s", s)
		}
	})

	t.Run("同一 call_id 的重复结果只留第一条", func(t *testing.T) {
		got := run(t, `[
			{"role":"user","content":"go"},
			{"role":"assistant","content":"","tool_calls":[CALL0]},
			{"role":"tool","tool_call_id":"c0","content":"r0"},
			{"role":"tool","tool_call_id":"c0","content":"r0-dup"}]`)
		if s := shape(got); s != `user | assistant.calls(c0) | tool(c0)` {
			t.Fatalf("shape = %s", s)
		}
		if c, _ := got[2]["content"].(string); c != "r0" {
			t.Errorf("应保留第一条结果，实得 %q", c)
		}
	})

	t.Run("非空结构化 content parts 不合并", func(t *testing.T) {
		in := []any{
			map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": "x"}}, "tool_calls": []any{call("c0")}},
			map[string]any{"role": "assistant", "content": "y", "tool_calls": []any{call("c1")}},
		}
		out, changed := mergeAdjacentToolCalls(in)
		if changed || !reflect.DeepEqual(out, in) {
			t.Fatalf("structured content should not merge: changed=%v out=%v", changed, out)
		}
	})

	t.Run("跨轮复用同一 call_id 不被重复去重误删", func(t *testing.T) {
		got := run(t, `[
			{"role":"user","content":"turn1"},
			{"role":"assistant","content":"","tool_calls":[CALL0]},
			{"role":"tool","tool_call_id":"c0","content":"r1"},
			{"role":"assistant","content":"ok1"},
			{"role":"user","content":"turn2"},
			{"role":"assistant","content":"","tool_calls":[CALL0]},
			{"role":"tool","tool_call_id":"c0","content":"r2"},
			{"role":"tool","tool_call_id":"c0","content":"r2-dup"}]`)
		if s := shape(got); s != `user | assistant.calls(c0) | tool(c0) | assistant | user | assistant.calls(c0) | tool(c0)` {
			t.Fatalf("shape = %s", s)
		}
		if got[2]["content"] != "r1" || got[6]["content"] != "r2" {
			t.Fatalf("unexpected tool contents: %v / %v", got[2]["content"], got[6]["content"])
		}
	})

	t.Run("非 assistant 含 tool_calls 不吞并后续 assistant", func(t *testing.T) {
		in := []any{
			map[string]any{"role": "user", "content": "weird", "tool_calls": []any{call("c0")}},
			map[string]any{"role": "assistant", "content": "ok", "tool_calls": []any{call("c1")}},
		}
		out, changed := mergeAdjacentToolCalls(in)
		if changed || len(out) != 2 {
			t.Fatalf("non-assistant should not absorb assistant: changed=%v len=%d", changed, len(out))
		}
	})
}
