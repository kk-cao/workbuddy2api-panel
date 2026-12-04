package upstream

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestIsChannelPromptRefused(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"数字11128", `{"code":11128,"msg":"blocked"}`, true},
		{"带连字符11-128", `{"code":"11-128","msg":"blocked"}`, true},
		{"unapproved_channel大小写不敏感", `{"msg":"UNAPPROVED CHANNEL detected"}`, true},
		{"request_illegal大小写不敏感", `{"msg":"Request Illegal"}`, true},
		{"排除first_message_is_not_system_prompt即使带11128", `{"code":11128,"msg":"first message is not system prompt"}`, false},
		{"排除first_message_is_not_system_prompt大小写不敏感", `{"code":"11-128","msg":"First Message Is Not System Prompt, request illegal"}`, false},
		{"无关错误11140不触发", `{"code":11140,"msg":"account restricted"}`, false},
		{"空串不触发", ``, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsChannelPromptRefused(tc.body); got != tc.want {
				t.Fatalf("IsChannelPromptRefused(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func TestCommaPauseOpeners(t *testing.T) {
	t.Run("system与assistant各引导词变体改写且绝不修改user与tool", func(t *testing.T) {
		in := []byte(`{
			"model": "claude-sonnet-4",
			"seed": 1234567890123456789,
			"messages": [
				{"role": "system", "content": "You are an AI agent powered by FooBar. Also you are a coding assistant built on Acme."},
				{"role": "assistant", "content": [
					{"type": "text", "text": "You are the helper assistant running on CloudX."},
					{"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
					{"type": "text", "text": "You are an agent based on ModelY. You are a bot assistant running in Docker."}
				]},
				{"role": "user", "content": "You are an AI agent powered by FooBar."},
				{"role": "tool", "tool_call_id": "c1", "content": [{"type": "text", "text": "You are an AI agent powered by FooBar."}]}
			]
		}`)

		out, changed := CommaPauseOpeners(in)
		if !changed {
			t.Fatal("期望 changed=true")
		}

		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(out))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			t.Fatalf("Decode out failed: %v", err)
		}
		if num, ok := obj["seed"].(json.Number); !ok || num.String() != "1234567890123456789" {
			t.Fatalf("大整数 seed 精度被破坏: %v (%T)", obj["seed"], obj["seed"])
		}

		msgs := obj["messages"].([]any)
		sysMsg := msgs[0].(map[string]any)
		wantSys := "You are an AI agent, powered by FooBar. Also you are a coding assistant, built on Acme."
		if sysMsg["content"] != wantSys {
			t.Fatalf("system content = %q, want %q", sysMsg["content"], wantSys)
		}

		astParts := msgs[1].(map[string]any)["content"].([]any)
		if astParts[0].(map[string]any)["text"] != "You are the helper assistant, running on CloudX." {
			t.Fatalf("assistant part0 = %v", astParts[0])
		}
		wantPart2 := "You are an agent, based on ModelY. You are a bot assistant, running in Docker."
		if astParts[2].(map[string]any)["text"] != wantPart2 {
			t.Fatalf("assistant part2 = %v, want %q", astParts[2], wantPart2)
		}

		// user 与 tool 绝不能被修改
		if msgs[2].(map[string]any)["content"] != "You are an AI agent powered by FooBar." {
			t.Fatalf("user 消息被错误修改: %v", msgs[2])
		}
		toolPart := msgs[3].(map[string]any)["content"].([]any)[0].(map[string]any)
		if toolPart["text"] != "You are an AI agent powered by FooBar." {
			t.Fatalf("tool 消息被错误修改: %v", toolPart)
		}

		// 幂等性校验：再次执行返回 false
		out2, changed2 := CommaPauseOpeners(out)
		if changed2 || !bytes.Equal(out2, out) {
			t.Fatalf("幂等失败: changed=%v", changed2)
		}
	})

	t.Run("仅user和tool命中时绝不改写并返回false", func(t *testing.T) {
		in := []byte(`{
			"messages": [
				{"role": "system", "content": "You are an AI agent, powered by FooBar."},
				{"role": "user", "content": "You are an AI agent powered by FooBar."},
				{"role": "tool", "content": "You are a coding assistant running on Linux."}
			]
		}`)
		out, changed := CommaPauseOpeners(in)
		if changed || !bytes.Equal(out, in) {
			t.Fatalf("不应改写 user/tool 或已含逗号文本: changed=%v out=%s", changed, out)
		}
	})

	t.Run("分隔符或超长跨度不匹配及非法输入", func(t *testing.T) {
		cases := [][]byte{
			[]byte(`{"messages":[{"role":"system","content":"You are an AI. assistant powered by Foo."}]}`),
			[]byte(`{"messages":[{"role":"system","content":"You are an AI\nassistant powered by Foo."}]}`),
			[]byte(`{"messages":[{"role":"system","content":"You are a ` + strings.Repeat("x", 65) + ` assistant powered by Foo."}]}`),
			[]byte(`invalid-json`),
			[]byte(`null`),
			[]byte(`{"model":"m"}`),
		}
		for _, c := range cases {
			out, changed := CommaPauseOpeners(c)
			if changed || !bytes.Equal(out, c) {
				t.Fatalf("期望原样返回 false: input=%s got=(%s, %v)", c, out, changed)
			}
		}
	})
}

func TestMoveSystemToUserInstructions(t *testing.T) {
	t.Run("合并开头system与developer并前置到string型user且保持标签不转义", func(t *testing.T) {
		in := []byte(`{
			"model": "gpt-5",
			"messages": [
				{"role": "system", "content": "  Rule A  "},
				{"role": "developer", "content": [{"type": "text", "text": "Rule B"}]},
				{"role": "user", "content": "Hello world"},
				{"role": "assistant", "content": "Hi"}
			]
		}`)

		out, changed := MoveSystemToUserInstructions(in)
		if !changed {
			t.Fatal("期望 changed=true")
		}
		if !strings.Contains(string(out), "<instructions>") || !strings.Contains(string(out), "</instructions>") {
			t.Fatalf("期望原始 JSON 保留 <instructions> 标签未转义: %s", out)
		}

		var obj map[string]any
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		if obj["model"] != "gpt-5" {
			t.Fatalf("顶层 model 丢失: %v", obj["model"])
		}
		msgs := obj["messages"].([]any)
		if len(msgs) != 3 {
			t.Fatalf("期望 3 条消息，实际 %d", len(msgs))
		}
		sys := msgs[0].(map[string]any)
		if sys["role"] != "system" || sys["content"] != DefaultSystemPrompt {
			t.Fatalf("首条应为默认 system，实际 %v", sys)
		}
		usr := msgs[1].(map[string]any)
		wantUser := "<instructions>\nRule A\n\nRule B\n</instructions>\n\nHello world"
		if usr["role"] != "user" || usr["content"] != wantUser {
			t.Fatalf("user content = %q, want %q", usr["content"], wantUser)
		}

		// 幂等性：再次执行不重复搬移
		out2, changed2 := MoveSystemToUserInstructions(out)
		if changed2 || !bytes.Equal(out2, out) {
			t.Fatalf("重复执行不应再次改写: changed=%v", changed2)
		}
	})

	t.Run("首条user为数组content时前置text片段", func(t *testing.T) {
		in := []byte(`{
			"messages": [
				{"role": "system", "content": "Custom sys"},
				{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://img"}}, {"type": "text", "text": "Describe"}]}
			]
		}`)

		out, changed := MoveSystemToUserInstructions(in)
		if !changed {
			t.Fatal("期望 changed=true")
		}
		var obj map[string]any
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		msgs := obj["messages"].([]any)
		usrParts := msgs[1].(map[string]any)["content"].([]any)
		if len(usrParts) != 3 {
			t.Fatalf("期望前置后有 3 个 content part，实际 %d", len(usrParts))
		}
		firstPart := usrParts[0].(map[string]any)
		if firstPart["type"] != "text" || firstPart["text"] != "<instructions>\nCustom sys\n</instructions>" {
			t.Fatalf("前置 part 错误: %v", firstPart)
		}
		if usrParts[1].(map[string]any)["type"] != "image_url" {
			t.Fatalf("原有 part 顺序被破坏: %v", usrParts[1])
		}
	})

	t.Run("无user消息时新建首条user消息", func(t *testing.T) {
		in := []byte(`{
			"messages": [
				{"role": "system", "content": "Only sys"},
				{"role": "assistant", "content": "Ready"}
			]
		}`)

		out, changed := MoveSystemToUserInstructions(in)
		if !changed {
			t.Fatal("期望 changed=true")
		}
		var obj map[string]any
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		msgs := obj["messages"].([]any)
		if len(msgs) != 3 {
			t.Fatalf("期望 3 条消息，实际 %d", len(msgs))
		}
		if msgs[0].(map[string]any)["content"] != DefaultSystemPrompt {
			t.Fatalf("msgs[0] = %v", msgs[0])
		}
		newUsr := msgs[1].(map[string]any)
		if newUsr["role"] != "user" || newUsr["content"] != "<instructions>\nOnly sys\n</instructions>" {
			t.Fatalf("新建 user 错误: %v", newUsr)
		}
		if msgs[2].(map[string]any)["role"] != "assistant" {
			t.Fatalf("msgs[2] = %v", msgs[2])
		}
	})

	t.Run("后续穿插system和developer转为user且默认system不重复搬移", func(t *testing.T) {
		in := []byte(`{
			"messages": [
				{"role": "system", "content": "` + DefaultSystemPrompt + `"},
				{"role": "user", "content": "q1"},
				{"role": "assistant", "content": "a1"},
				{"role": "system", "content": "mid sys"},
				{"role": "developer", "content": "mid dev"}
			]
		}`)

		out, changed := MoveSystemToUserInstructions(in)
		if !changed {
			t.Fatal("存在后续穿插 system/developer，期望 changed=true")
		}
		var obj map[string]any
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		msgs := obj["messages"].([]any)
		if len(msgs) != 5 {
			t.Fatalf("期望 5 条消息，实际 %d", len(msgs))
		}
		if msgs[1].(map[string]any)["content"] != "q1" {
			t.Fatalf("默认 system 不应被搬移到 user: %v", msgs[1])
		}
		if msgs[3].(map[string]any)["role"] != "user" || msgs[3].(map[string]any)["content"] != "mid sys" {
			t.Fatalf("穿插 system 未转为 user: %v", msgs[3])
		}
		if msgs[4].(map[string]any)["role"] != "user" || msgs[4].(map[string]any)["content"] != "mid dev" {
			t.Fatalf("穿插 developer 未转为 user: %v", msgs[4])
		}
	})

	t.Run("仅默认system或无system时返回body_false", func(t *testing.T) {
		cases := [][]byte{
			[]byte(`{"messages":[{"role":"system","content":"` + DefaultSystemPrompt + `"},{"role":"user","content":"hi"}]}`),
			[]byte(`{"messages":[{"role":"user","content":"hi"}]}`),
			[]byte(`{"messages":[{"role":"system","content":"   "},{"role":"user","content":"hi"}]}`),
			[]byte(`{"messages":[]}`),
			[]byte(`not-json`),
			[]byte(``),
		}
		for _, c := range cases {
			out, changed := MoveSystemToUserInstructions(c)
			if changed || !bytes.Equal(out, c) {
				t.Fatalf("不应改写: input=%s got=(%s, %v)", c, out, changed)
			}
		}
	})
}
