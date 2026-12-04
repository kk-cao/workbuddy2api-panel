package upstream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestMergeExtraFields(t *testing.T) {
	if got := MergeExtraFields(nil, nil); got != nil {
		t.Fatalf("nil+nil 应返回 nil, got %#v", got)
	}
	if got := MergeExtraFields(map[string]any{}, map[string]any{}); got != nil {
		t.Fatalf("空 map 合并应返回 nil, got %#v", got)
	}

	prev := map[string]any{
		"google": map[string]any{
			"thought_signature": "sig-1",
			"keep":              "v1",
		},
		"scalar": "old",
		"untouched": map[string]any{
			"nested": "ok",
		},
	}
	incoming := map[string]any{
		"google": map[string]any{
			"thought_signature": "sig-2",
			"extra":             true,
		},
		"scalar": "new",
		"added": map[string]any{
			"k": 42,
		},
	}

	merged := MergeExtraFields(prev, incoming)
	if merged == nil {
		t.Fatal("merged 不应为 nil")
	}

	google, ok := merged["google"].(map[string]any)
	if !ok {
		t.Fatalf("merged[google] 类型错误: %T", merged["google"])
	}
	if google["thought_signature"] != "sig-2" || google["keep"] != "v1" || google["extra"] != true {
		t.Fatalf("两层合并结果不符合预期: %#v", google)
	}
	if merged["scalar"] != "new" {
		t.Fatalf("scalar 覆盖失败: %v", merged["scalar"])
	}

	// 验证修改 merged 不会污染入参 prev 和 incoming。
	google["keep"] = "mutated"
	merged["untouched"].(map[string]any)["nested"] = "mutated"
	merged["added"].(map[string]any)["k"] = 99

	if prev["google"].(map[string]any)["keep"] != "v1" {
		t.Fatalf("prev[google] 被污染: %#v", prev["google"])
	}
	if prev["untouched"].(map[string]any)["nested"] != "ok" {
		t.Fatalf("prev[untouched] 被污染: %#v", prev["untouched"])
	}
	if _, exists := incoming["google"].(map[string]any)["keep"]; exists {
		t.Fatalf("incoming[google] 被污染: %#v", incoming["google"])
	}
	if incoming["added"].(map[string]any)["k"] != 42 {
		t.Fatalf("incoming[added] 被污染: %#v", incoming["added"])
	}

	// 非 map 覆盖已有 map。
	overwritten := MergeExtraFields(prev, map[string]any{"google": "override-str"})
	if overwritten["google"] != "override-str" {
		t.Fatalf("非 map 应直接覆盖内层 map, got %#v", overwritten["google"])
	}
}

func TestExtraFieldsScopeIsolation(t *testing.T) {
	if s := ExtraFieldsScope("wb", "u1", "", "c1"); s != "" {
		t.Fatalf("空 model 应返回空 scope, got %q", s)
	}
	if s := ExtraFieldsScope("wb", "u1", "gemini-2.5-pro", ""); s != "" {
		t.Fatalf("空 convID 应返回空 scope, got %q", s)
	}

	base := ExtraFieldsScope("wb", "u1", "gemini-2.5-pro", "conv-1")
	if len(base) != 64 {
		t.Fatalf("scope 应为 64 位 sha256 hex, got len=%d (%q)", len(base), base)
	}
	if again := ExtraFieldsScope("wb", "u1", "gemini-2.5-pro", "conv-1"); again != base {
		t.Fatalf("相同输入应确定性生成同一 scope: %q vs %q", base, again)
	}
	if diffRealm := ExtraFieldsScope("cn", "u1", "gemini-2.5-pro", "conv-1"); diffRealm == base {
		t.Fatal("不同 realm 应生成不同 scope")
	}
	if diffUID := ExtraFieldsScope("wb", "u2", "gemini-2.5-pro", "conv-1"); diffUID == base {
		t.Fatal("不同 uid 应生成不同 scope")
	}
	if diffModel := ExtraFieldsScope("wb", "u1", "claude-sonnet-4", "conv-1"); diffModel == base {
		t.Fatal("不同 model 应生成不同 scope")
	}
	if diffConv := ExtraFieldsScope("wb", "u1", "gemini-2.5-pro", "conv-2"); diffConv == base {
		t.Fatal("不同 convID 应生成不同 scope")
	}

	store := NewExtraFieldsStore()
	scopeA := ExtraFieldsScope("wb", "u1", "gemini-2.5-pro", "conv-1")
	scopeB := ExtraFieldsScope("wb", "u2", "gemini-2.5-pro", "conv-1")
	scopeC := ExtraFieldsScope("wb", "u1", "gemini-3-pro", "conv-1")

	store.Keep(scopeA, map[string]any{"sig": "from-A"}, []string{"call_shared"}, "", "")

	req := []byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_shared"}]}]}`)
	if out, n := store.Inject(req, scopeB); n != 0 || !bytes.Equal(out, req) {
		t.Fatalf("跨账号不应命中缓存: n=%d out=%s", n, out)
	}
	if out, n := store.Inject(req, scopeC); n != 0 || !bytes.Equal(out, req) {
		t.Fatalf("跨模型不应命中缓存: n=%d out=%s", n, out)
	}
	if out, n := store.Inject(req, scopeA); n != 1 {
		t.Fatalf("同 scope 应命中并注入 1 条: n=%d out=%s", n, out)
	}
}

func TestExtraFieldsStoreLRUEvictionByTurnsAndBytes(t *testing.T) {
	// 1. 按条数上限淘汰，且 Inject 命中会刷新 LRU 顺序。
	store := NewExtraFieldsStore()
	store.maxTurns = 2
	store.maxBytes = 1 << 20
	scope := ExtraFieldsScope("wb", "u1", "m1", "c1")

	store.Keep(scope, map[string]any{"sig": "s1"}, []string{"call_1"}, "", "")
	store.Keep(scope, map[string]any{"sig": "s2"}, []string{"call_2"}, "", "")

	// 访问 call_1，将其刷新为最新，call_2 变为最旧。
	req1 := []byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_1"}]}]}`)
	if _, n := store.Inject(req1, scope); n != 1 {
		t.Fatalf("call_1 应命中, n=%d", n)
	}

	// 插入 call_3 触发淘汰：应淘汰 call_2，保留 call_1 与 call_3。
	store.Keep(scope, map[string]any{"sig": "s3"}, []string{"call_3"}, "", "")

	req2 := []byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_2"}]}]}`)
	if _, n := store.Inject(req2, scope); n != 0 {
		t.Fatalf("最旧的 call_2 应已被淘汰, n=%d", n)
	}
	if _, n := store.Inject(req1, scope); n != 1 {
		t.Fatalf("刷新过的 call_1 应仍存在, n=%d", n)
	}
	req3 := []byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_3"}]}]}`)
	if _, n := store.Inject(req3, scope); n != 1 {
		t.Fatalf("新插入的 call_3 应存在, n=%d", n)
	}

	// 2. 按字节上限淘汰及单条超限直接丢弃。
	bStore := NewExtraFieldsStore()
	bStore.maxTurns = 100
	extra1 := map[string]any{"sig": strings.Repeat("a", 20)}
	raw1, _ := json.Marshal(extra1)
	singleSize := len("think") + len(raw1)
	bStore.maxBytes = singleSize + 10 // 最多容纳 1 条

	bStore.Keep(scope, extra1, []string{"c_a"}, "", "think")
	bStore.Keep(scope, extra1, []string{"c_b"}, "", "think")

	if _, n := bStore.Inject([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"c_a"}]}]}`), scope); n != 0 {
		t.Fatalf("超出 maxBytes 后 c_a 应被淘汰, n=%d", n)
	}
	if _, n := bStore.Inject([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"c_b"}]}]}`), scope); n != 1 {
		t.Fatalf("c_b 应保留, n=%d", n)
	}

	// 单条体积超过 maxBytes 直接丢弃，不影响已有缓存。
	oversize := map[string]any{"sig": strings.Repeat("z", 200)}
	bStore.Keep(scope, oversize, []string{"c_huge"}, "", "think")
	if _, n := bStore.Inject([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"c_huge"}]}]}`), scope); n != 0 {
		t.Fatalf("单条超限条目不应入库, n=%d", n)
	}
	if _, n := bStore.Inject([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"c_b"}]}]}`), scope); n != 1 {
		t.Fatalf("丢弃超限条目不应挤掉已有 c_b, n=%d", n)
	}

	// 同 key 更新会先删旧条目，bytes 统计保持一致。
	bStore.Keep(scope, map[string]any{"sig": "new"}, []string{"c_b"}, "", "")
	if bStore.ll.Len() != 1 || bStore.bytes <= 0 || bStore.bytes > bStore.maxBytes {
		t.Fatalf("同 key 覆盖后容量统计异常: len=%d bytes=%d", bStore.ll.Len(), bStore.bytes)
	}
}

func TestExtraFieldsStoreAnchorsInjectAndReasoningRestore(t *testing.T) {
	store := NewExtraFieldsStore()
	scope := ExtraFieldsScope("wb", "u1", "m1", "c1")

	// 1. toolCallIDs 优先于 contentText / reasoningText（因此不会写入 t: 或 r: 锚点）。
	store.Keep(scope, map[string]any{"google": map[string]any{"sig": "tool-sig"}}, []string{"", "call_A", "call_B"}, "call text", "step 1")
	// 2. 无 toolCallIDs 时走 contentText 锚点，并缓存 reasoning。
	store.Keep(scope, map[string]any{"sig": "text-sig"}, nil, "  hello\nworld  ", "deep thought")
	// 3. 无 toolCallIDs 且 contentText 空白时走 reasoningText 锚点。
	store.Keep(scope, map[string]any{"sig": "reason-sig"}, nil, "   ", "  only reasoning  ")

	// 验证存在 tool_call_id 时只建立 c: 锚点，不建立 t: 锚点。
	noToolBody := []byte(`{"messages":[{"role":"assistant","content":"call text"}]}`)
	if _, n := store.Inject(noToolBody, scope); n != 0 {
		t.Fatalf("有 toolCallID 时不应再挂 t: 锚点, n=%d", n)
	}

	// 验证按 tool_call_id、[]any content 拼接、reasoning/reasoning_content 命中及 reasoning 补回、不覆盖已有 extra_fields。
	req := `{
		"seed": 9007199254740993,
		"messages": [
			{"role": "user", "content": "hi"},
			{"role": "assistant", "tool_calls": [{"id": "call_B"}], "reasoning_content": "   "},
			{"role": "assistant", "content": [{"type": "text", "text": "hello\n"}, {"type": "image_url", "image_url": {"url": "x"}}, {"type": "text", "text": "world"}], "reasoning": "", "reasoning_content": ""},
			{"role": "assistant", "content": "", "reasoning_content": "only reasoning"},
			{"role": "assistant", "tool_calls": [{"id": "call_A"}], "extra_fields": {"sig": "client-owned"}, "reasoning": ""},
			{"role": "assistant", "content": [{"type": "text", "text": "hello\nworld"}], "extra_fields": {}}
		]
	}`

	out, n := store.Inject([]byte(req), scope)
	if n != 4 {
		t.Fatalf("应注入 4 条消息（跳过已有非空 extra_fields 的第 4 条 assistant）, got n=%d\nout=%s", n, out)
	}

	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("解析输出 JSON 失败: %v", err)
	}
	if fmt.Sprint(parsed["seed"]) != "9007199254740993" {
		t.Fatalf("大整数精度丢失: %v", parsed["seed"])
	}

	msgs := parsed["messages"].([]any)

	// msg[1]: tool_call call_B 命中，且空白 reasoning_content 被替换为 reasoning="step 1" 并删除 reasoning_content。
	m1 := msgs[1].(map[string]any)
	if m1["extra_fields"].(map[string]any)["google"].(map[string]any)["sig"] != "tool-sig" {
		t.Fatalf("msg[1] extra_fields 不匹配: %#v", m1["extra_fields"])
	}
	if m1["reasoning"] != "step 1" {
		t.Fatalf("msg[1] 未补回 reasoning: %#v", m1["reasoning"])
	}
	if _, hasRC := m1["reasoning_content"]; hasRC {
		t.Fatalf("msg[1] 应删除空的 reasoning_content, got %#v", m1["reasoning_content"])
	}

	// msg[2]: []any content 拼接命中 "hello\nworld"，补回 reasoning="deep thought" 并删空 reasoning_content。
	m2 := msgs[2].(map[string]any)
	if m2["extra_fields"].(map[string]any)["sig"] != "text-sig" {
		t.Fatalf("msg[2] extra_fields 不匹配: %#v", m2["extra_fields"])
	}
	if m2["reasoning"] != "deep thought" {
		t.Fatalf("msg[2] 未补回 reasoning: %#v", m2["reasoning"])
	}
	if _, hasRC := m2["reasoning_content"]; hasRC {
		t.Fatalf("msg[2] 应删除空的 reasoning_content")
	}

	// msg[3]: reasoning_content 命中 "only reasoning"，因已有非空 reasoning_content 不改写也不删除它。
	m3 := msgs[3].(map[string]any)
	if m3["extra_fields"].(map[string]any)["sig"] != "reason-sig" {
		t.Fatalf("msg[3] extra_fields 不匹配: %#v", m3["extra_fields"])
	}
	if m3["reasoning_content"] != "only reasoning" {
		t.Fatalf("msg[3] 已有非空 reasoning_content 不应被修改: %#v", m3["reasoning_content"])
	}
	if _, hasR := m3["reasoning"]; hasR {
		t.Fatalf("msg[3] 不应新建 reasoning 字段: %#v", m3["reasoning"])
	}

	// msg[4]: 已有非空 extra_fields，保持原样不被覆盖。
	m4 := msgs[4].(map[string]any)
	if m4["extra_fields"].(map[string]any)["sig"] != "client-owned" {
		t.Fatalf("已有 extra_fields 被意外覆盖: %#v", m4["extra_fields"])
	}
	if m4["reasoning"] != "" {
		t.Fatalf("未注入消息不应修改 reasoning: %#v", m4["reasoning"])
	}

	// msg[5]: 空 map extra_fields={} 视为未携带有效 extra_fields，应被补回。
	m5 := msgs[5].(map[string]any)
	if m5["extra_fields"].(map[string]any)["sig"] != "text-sig" {
		t.Fatalf("空 extra_fields={} 应被补回: %#v", m5["extra_fields"])
	}
}

func TestExtraFieldsStoreQuickReturnAndForgetScope(t *testing.T) {
	var nilStore *ExtraFieldsStore
	raw := []byte(`{"messages":[{"role":"assistant","content":"hi"}]}`)
	if out, n := nilStore.Inject(raw, "s"); n != 0 || !bytes.Equal(out, raw) {
		t.Fatalf("nil store 应原样返回: n=%d", n)
	}
	nilStore.Keep("s", map[string]any{"a": 1}, []string{"c1"}, "", "")
	nilStore.ForgetScope("s")

	store := NewExtraFieldsStore()
	if out, n := store.Inject(raw, ""); n != 0 || !bytes.Equal(out, raw) {
		t.Fatalf("空 scope 应原样返回: n=%d", n)
	}
	// 空缓存快速路径不重序列化（保持原空格排版）。
	unformatted := []byte("{\n  \"messages\": [ {\"role\": \"assistant\", \"content\": \"hi\"} ]\n}")
	if out, n := store.Inject(unformatted, "some-scope"); n != 0 || !bytes.Equal(out, unformatted) {
		t.Fatalf("空缓存未命中应原样返回原始字节: n=%d out=%q", n, out)
	}

	s1 := ExtraFieldsScope("wb", "u1", "m1", "c1")
	s2 := ExtraFieldsScope("wb", "u1", "m1", "c2")
	store.Keep(s1, map[string]any{"sig": "1"}, []string{"call_1"}, "", "")
	store.Keep(s1, map[string]any{"sig": "1b"}, nil, "text 1", "")
	store.Keep(s2, map[string]any{"sig": "2"}, []string{"call_2"}, "", "")

	store.ForgetScope(s1)
	if _, n := store.Inject([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_1"}]}]}`), s1); n != 0 {
		t.Fatalf("ForgetScope 后 s1 call_1 不应命中, n=%d", n)
	}
	if _, n := store.Inject([]byte(`{"messages":[{"role":"assistant","content":"text 1"}]}`), s1); n != 0 {
		t.Fatalf("ForgetScope 后 s1 content 不应命中, n=%d", n)
	}
	if _, n := store.Inject([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_2"}]}]}`), s2); n != 1 {
		t.Fatalf("ForgetScope 不应影响其他 scope s2, n=%d", n)
	}
	if store.ll.Len() != 1 {
		t.Fatalf("ForgetScope 后链表长度应为 1, got %d", store.ll.Len())
	}
}

func TestExtraFieldsStoreConcurrent(t *testing.T) {
	store := NewExtraFieldsStore()
	store.maxTurns = 16
	scope := ExtraFieldsScope("wb", "u1", "m1", "conv-concurrent")

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				id := fmt.Sprintf("call_%d_%d", gid, i)
				store.Keep(scope, map[string]any{"sig": id}, []string{id}, "", "think")
				req := fmt.Sprintf(`{"messages":[{"role":"assistant","tool_calls":[{"id":%q}]}]}`, id)
				_, _ = store.Inject([]byte(req), scope)
				if i%15 == 0 {
					store.ForgetScope(scope)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestStripExtraFields(t *testing.T) {
	// 无 extra_fields 或仅有非 assistant 消息的 extra_fields 时返回 false 与原 body。
	noAssistExtra := []byte(`{"messages":[{"role":"user","extra_fields":{"u":1}},{"role":"assistant","content":"ok"}]}`)
	if out, changed := StripExtraFields(noAssistExtra); changed || !bytes.Equal(out, noAssistExtra) {
		t.Fatalf("未删除 assistant extra_fields 应返回 false: changed=%v out=%s", changed, out)
	}

	if out, changed := StripExtraFields([]byte(`not-json`)); changed || string(out) != "not-json" {
		t.Fatalf("非法 JSON 应返回 false: changed=%v", changed)
	}

	hasExtra := []byte(`{"seed":1234567890123456789,"messages":[{"role":"user","extra_fields":{"keep":true}},{"role":"assistant","content":"a","extra_fields":{"sig":"x"}},{"role":"assistant","content":"b","extra_fields":null}]}`)
	out, changed := StripExtraFields(hasExtra)
	if !changed {
		t.Fatal("应返回 changed=true")
	}

	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if fmt.Sprint(parsed["seed"]) != "1234567890123456789" {
		t.Fatalf("大整数精度丢失: %v", parsed["seed"])
	}
	msgs := parsed["messages"].([]any)
	if _, exists := msgs[0].(map[string]any)["extra_fields"]; !exists {
		t.Fatal("user 消息的 extra_fields 不应被剥离")
	}
	if _, exists := msgs[1].(map[string]any)["extra_fields"]; exists {
		t.Fatal("assistant[1] extra_fields 应被剥离")
	}
	if _, exists := msgs[2].(map[string]any)["extra_fields"]; exists {
		t.Fatal("assistant[2] extra_fields=null 应被剥离")
	}
}

func TestBadSignatureError(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{name: "empty", body: "   ", want: false},
		{name: "code_11159_int", body: `{"code":11159,"msg":"invalid signature"}`, want: true},
		{name: "code_11159_str", body: `{"code":"11159","message":"bad request"}`, want: true},
		{name: "wrapped_11159_in_11133", body: `{"code":11133,"msg":"upstream fail: {\"code\":11159,\"msg\":\"err\"}"}`, want: true},
		{name: "sig_and_thinking_case_insensitive", body: `{"code":11133,"msg":"Invalid Thinking Signature in block"}`, want: true},
		{name: "sig_and_extra_fields", body: `{"code":11133,"msg":"bad EXTRA_FIELDS thought Signature"}`, want: true},
		{name: "sig_and_bound_conv", body: `{"error":{"message":"Signature is Bound To A Different Conversation"}}`, want: true},
		{name: "plain_11133_image_error", body: `{"code":11133,"msg":"model does not support image"}`, want: false},
		{name: "unrelated_signature_error", body: `{"code":401,"msg":"invalid webhook signature"}`, want: false},
		{name: "digits_containing_11159", body: `{"code":400,"request_id":"11159001"}`, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsBadSignatureError(tc.body); got != tc.want {
				t.Fatalf("IsBadSignatureError(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func TestExtraFieldsTap(t *testing.T) {
	// 1. 无 extra_fields 时 Finish 不入库。
	store := NewExtraFieldsStore()
	scope := ExtraFieldsScope("wb", "u1", "gemini-2.5-pro", "conv-tap")
	emptyTap := NewExtraFieldsTap(store, scope)
	emptyTap.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"index": 0,
				"delta": map[string]any{"content": "no extra"},
			},
		},
	})
	emptyTap.Finish()
	if _, n := store.Inject([]byte(`{"messages":[{"role":"assistant","content":"no extra"}]}`), scope); n != 0 {
		t.Fatalf("无 extra_fields 不应落库, n=%d", n)
	}

	// 2. 流式分片合并、过滤非 0 index、兼容无 index、reasoning_content 优先、tool_calls 去重、Finish 幂等。
	tap := NewExtraFieldsTap(store, scope)
	// index=1 必须被忽略
	tap.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"index": 1,
				"delta": map[string]any{
					"content":           "ignored",
					"reasoning_content": "ignored",
					"extra_fields":      map[string]any{"wrong": true},
					"tool_calls":        []any{map[string]any{"id": "call_ignored"}},
				},
			},
		},
	})
	// index=0 第 1 片：reasoning_content 与同片冗余 reasoning，reasoning_content 应优先且不翻倍
	tap.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"index": float64(0),
				"delta": map[string]any{
					"reasoning_content": "step 1 ",
					"reasoning":         "step 1 ",
					"extra_fields": map[string]any{
						"google": map[string]any{"sig_part_1": "p1"},
					},
					"tool_calls": []any{
						map[string]any{"id": "call_1"},
						map[string]any{"id": ""},
					},
				},
			},
		},
	})
	// 无 index 字段（等同 index==0）：补第 2 段 reasoning、content、同 id 重复 tool_call 与合并 extra_fields
	tap.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"delta": map[string]any{
					"reasoning": "step 2",
					"content":   "hello ",
					"extra_fields": map[string]any{
						"google": map[string]any{"sig_part_2": "p2"},
					},
					"tool_calls": []any{
						map[string]any{"id": "call_1"},
						map[string]any{"id": "call_2"},
						map[string]any{"function": map[string]any{"arguments": "{}"}},
					},
				},
			},
		},
	})
	// message 尾包汇总
	tap.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"index": json.Number("0"),
				"message": map[string]any{
					"content": "world",
				},
			},
		},
	})

	tap.Finish()
	// 幂等验证：提前 ForgetScope 后再次 Finish 不应再次落库。
	store.ForgetScope(scope)
	tap.Finish()
	if store.ll.Len() != 0 {
		t.Fatalf("Finish() 应为幂等操作，二次调用不应再次落库, len=%d", store.ll.Len())
	}

	// 重新走一遍正常 Finish 并验证 Inject 回填完整结果。
	tap2 := NewExtraFieldsTap(store, scope)
	tap2.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"index": 0,
				"delta": map[string]any{
					"reasoning_content": "plan ",
					"reasoning":         "duplicate-ignored",
					"extra_fields":      map[string]any{"google": map[string]any{"a": "1"}},
					"tool_calls":        []any{map[string]any{"id": "call_x"}},
				},
			},
			map[string]any{
				"index": 1,
				"delta": map[string]any{
					"extra_fields": map[string]any{"google": map[string]any{"b": "bad"}},
				},
			},
		},
	})
	tap2.FeedChunk(map[string]any{
		"choices": []any{
			map[string]any{
				"delta": map[string]any{
					"reasoning":    "detail",
					"extra_fields": map[string]any{"google": map[string]any{"b": "2"}},
					"tool_calls":   []any{map[string]any{"id": "call_x"}},
				},
			},
		},
	})
	tap2.Finish()

	req := []byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_x"}]}]}`)
	out, n := store.Inject(req, scope)
	if n != 1 {
		t.Fatalf("Tap->Keep->Inject 应命中 1 条, n=%d", n)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	msg := parsed["messages"].([]any)[0].(map[string]any)
	google := msg["extra_fields"].(map[string]any)["google"].(map[string]any)
	if google["a"] != "1" || google["b"] != "2" {
		t.Fatalf("Tap 合并 extra_fields 失败: %#v", google)
	}
	if msg["reasoning"] != "plan detail" {
		t.Fatalf("Tap 累积 reasoning 失败: %q", msg["reasoning"])
	}
}
