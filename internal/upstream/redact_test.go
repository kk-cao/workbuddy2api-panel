package upstream

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func resetRedactForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { SetRedact(false, nil, nil) })
	SetRedact(false, nil, nil)
}

func TestRedactScopeIsolationAndCollisionSuffix(t *testing.T) {
	resetRedactForTest(t)
	SetRedact(true, []string{"ACME_SECRET", "safe-word"}, []string{"safe-word", "ops@example.com"})

	scopeA := newRedactScope()
	scopeB := newRedactScope()
	cfg := activeRedact.Load()

	// 相邻手机号不吞分隔符，长数字串不误脱敏
	in := "corp=ACME_SECRET keep=safe-word mail=ops@example.com real=alice@acme.io key=sk-1234567890abcdef1234 tel=13800138000 13900139000 big=123138001380004"
	out1 := redactText(in, cfg, scopeA)
	out2 := redactText(in, cfg, scopeA)
	if out1 != out2 {
		t.Fatalf("placeholder must be deterministic within scope: %q vs %q", out1, out2)
	}
	for _, leaked := range []string{"ACME_SECRET", "alice@acme.io", "sk-1234567890abcdef1234", "tel=13800138000", " 13900139000"} {
		if strings.Contains(out1, leaked) {
			t.Fatalf("sensitive value %q leaked in %q", leaked, out1)
		}
	}
	for _, kept := range []string{"safe-word", "ops@example.com", "123138001380004"} {
		if !strings.Contains(out1, kept) {
			t.Fatalf("value %q should stay unredacted in %q", kept, out1)
		}
	}
	if got := restoreRedactText(out1, scopeA, false); got != in {
		t.Fatalf("scopeA restore mismatch:\ngot : %q\nwant: %q", got, in)
	}
	// 跨请求隔离：scopeB 与 nil 不能还原 scopeA 生成的占位符
	ph := scopeA.store("WORD", "ACME_SECRET")
	if got := restoreRedactText(ph, scopeB, false); got != ph {
		t.Fatalf("cross-scope leak via scopeB: got %q want %q", got, ph)
	}
	if got := restoreRedactText(ph, nil, false); got != ph {
		t.Fatalf("nil scope leaked plaintext: got %q want %q", got, ph)
	}

	// 同请求 hash 碰撞自动加 _2 后缀且流式可还原
	s := newRedactScope()
	baseHex := redactHashPrefix("WORD", "beta")
	basePH := "{{WORD_" + baseHex + "}}"
	s.toOrig[basePH] = "alpha"
	s.toPH["WORD\x00alpha"] = basePH
	collided := s.store("WORD", "beta")
	wantCollided := "{{WORD_" + baseHex + "_2}}"
	if collided != wantCollided {
		t.Fatalf("collision placeholder=%q want %q", collided, wantCollided)
	}
	u := &redactStreamUnmasker{scope: s}
	part1 := u.feed(collided[:len(collided)-3])
	part2 := u.feed(collided[len(collided)-3:])
	part3 := u.drain()
	if got := part1 + part2 + part3; got != "beta" {
		t.Fatalf("stream collision restore=%q want beta", got)
	}
}

func TestRedactJSONArgumentsPreservesNonStrings(t *testing.T) {
	resetRedactForTest(t)
	SetRedact(true, []string{"true", `say "hi"`}, nil)
	scope := newRedactScope()
	cfg := activeRedact.Load()

	// \u0022 转义后应命中 `say "hi"`；布尔值 true 绝不能被敏感词 "true" 破坏
	args := `{"enabled":true,"msg":"say \u0022hi\u0022","flag":"true","n":42}`
	masked := redactJSONArguments(args, cfg, scope)
	var m map[string]any
	if err := json.Unmarshal([]byte(masked), &m); err != nil {
		t.Fatalf("masked args invalid JSON: %s (%v)", masked, err)
	}
	if m["enabled"] != true || m["n"] != float64(42) {
		t.Fatalf("non-string values corrupted: %#v", m)
	}
	if m["msg"] == `say "hi"` || m["flag"] == "true" {
		t.Fatalf("string values were not redacted: %#v", m)
	}
	restored := restoreRedactText(masked, scope, true)
	var rm map[string]any
	if err := json.Unmarshal([]byte(restored), &rm); err != nil {
		t.Fatalf("restored args invalid JSON: %s (%v)", restored, err)
	}
	if rm["msg"] != `say "hi"` || rm["flag"] != "true" || rm["enabled"] != true {
		t.Fatalf("restored mismatch: %#v", rm)
	}

	// 非法 JSON 回退文本脱敏
	bad := `{broken "say \"hi\""`
	badMasked := redactJSONArguments(bad, cfg, scope)
	if strings.Contains(badMasked, `say \"hi\"`) {
		t.Fatalf("invalid JSON fallback failed to redact: %s", badMasked)
	}
}

func TestRedactPrepareAggregateAndStreamBuckets(t *testing.T) {
	resetRedactForTest(t)
	secretWord := "QUOTED\"LINE\nBACK\\SLASH"
	SetRedact(true, []string{secretWord, "CorpToken99"}, nil)

	src := []byte(`{"model":"glm-5.2","messages":[` +
		`{"role":"user","content":"use CorpToken99"},` +
		`{"role":"user","content":[{"type":"text","text":"say CorpToken99"}]},` +
		`{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"run","arguments":` + mustJSON(`{"cmd":`+mustJSON(secretWord)+`}`) + `}}]},` +
		`{"role":"tool","tool_call_id":"c1","content":"ok"}` +
		`]}`)
	out, scope, err := PrepareBodyWithRedact(src, PrepareOptions{})
	if err != nil || scope == nil || !scope.HasEntries() {
		t.Fatalf("PrepareBodyWithRedact err=%v scope=%v", err, scope)
	}
	if strings.Contains(string(out), "CorpToken99") || strings.Contains(string(out), "QUOTED") {
		t.Fatalf("outbound body leaked secret: %s", out)
	}
	wordPH := redactPlaceholder("WORD", "CorpToken99")
	quotePH := redactPlaceholder("WORD", secretWord)

	// 非流式 AggregateWithRedact 还原
	sseNonStream := "data: " + `{"id":"1","model":"m","choices":[{"index":0,"delta":{"content":"ok ` + wordPH + `","tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"` + quotePH + `\"}"}}]},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"
	agg, err := AggregateWithRedact(strings.NewReader(sseNonStream), nil, nil, scope)
	if err != nil {
		t.Fatalf("AggregateWithRedact: %v", err)
	}
	msg := agg["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "ok CorpToken99" {
		t.Fatalf("Aggregate content=%q", msg["content"])
	}
	argsStr := msg["tool_calls"].([]map[string]any)[0]["function"].(map[string]any)["arguments"].(string)
	var parsed map[string]string
	if err := json.Unmarshal([]byte(argsStr), &parsed); err != nil || parsed["cmd"] != secretWord {
		t.Fatalf("Aggregate args=%q parsed=%v err=%v", argsStr, parsed, err)
	}

	// 流式双 choice + 跨 chunk 拆分 + finish_reason 前排空该 choice 缓冲（不串 choice）
	dangling0 := "{{KEY_12"
	sseStream := strings.Join([]string{
		`data: {"id":"r1","model":"m","choices":[{"index":0,"delta":{"content":` + mustJSON("c0 "+wordPH[:6]) + `}}]}`,
		`data: {"id":"r1","model":"m","choices":[{"index":1,"delta":{"content":` + mustJSON("c1 "+wordPH[:5]) + `}}]}`,
		`data: {"id":"r1","model":"m","choices":[{"index":0,"delta":{"content":` + mustJSON(wordPH[6:]+" "+dangling0) + `,"tool_calls":[{"index":0,"id":"t0","type":"function","function":{"name":"run","arguments":` + mustJSON(`{"cmd":"`+quotePH[:7]) + `}}]}}]}`,
		`data: {"id":"r1","model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":` + mustJSON(quotePH[7:]+`"}`) + `}}]}}]}`,
		// choice 0 终止帧前必须排空 dangling0，不得带到 choice 1 或 [DONE] 后
		`data: {"id":"r1","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`data: {"id":"r1","model":"m","choices":[{"index":1,"delta":{"content":` + mustJSON(wordPH[5:]+" end") + `},"finish_reason":"stop"}]}`,
		`data: [DONE]`,
		``,
	}, "\n\n")

	var buf bytes.Buffer
	if err := StreamHintWithRedact(&buf, strings.NewReader(sseStream), "m", nil, nil, nil, nil, scope); err != nil {
		t.Fatalf("StreamHintWithRedact: %v", err)
	}
	texts := map[int]string{}
	argsByChoice := map[int]string{}
	finished := map[int]bool{}
	for _, line := range strings.Split(buf.String(), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &obj); err != nil {
			t.Fatalf("invalid JSON frame: %s", line)
		}
		for _, ci := range obj["choices"].([]any) {
			c := ci.(map[string]any)
			idx := int(c["index"].(float64))
			d := c["delta"].(map[string]any)
			if s, ok := d["content"].(string); ok {
				if finished[idx] {
					t.Fatalf("choice %d emitted content after finish_reason: %q", idx, s)
				}
				texts[idx] += s
			}
			if tcs, ok := d["tool_calls"].([]any); ok {
				for _, tci := range tcs {
					if fn, ok := tci.(map[string]any)["function"].(map[string]any); ok {
						if a, ok := fn["arguments"].(string); ok {
							argsByChoice[idx] += a
						}
					}
				}
			}
			if fr, ok := c["finish_reason"].(string); ok && fr != "" {
				finished[idx] = true
			}
		}
	}
	if texts[0] != "c0 CorpToken99 "+dangling0 {
		t.Fatalf("choice 0 text=%q", texts[0])
	}
	if texts[1] != "c1 CorpToken99 end" {
		t.Fatalf("choice 1 text=%q", texts[1])
	}
	var sa map[string]string
	if err := json.Unmarshal([]byte(argsByChoice[0]), &sa); err != nil || sa["cmd"] != secretWord {
		t.Fatalf("choice 0 args=%q parsed=%v err=%v", argsByChoice[0], sa, err)
	}

	// 关闭脱敏后不生成 scope 且出站不替换
	SetRedact(false, nil, nil)
	unchanged, offScope, err := PrepareBodyWithRedact([]byte(`{"model":"glm-5.2","messages":[{"role":"user","content":"CorpToken99"}]}`), PrepareOptions{})
	if err != nil || offScope != nil || !strings.Contains(string(unchanged), "CorpToken99") {
		t.Fatalf("disabled redact unexpected result: scope=%v err=%v body=%s", offScope, err, unchanged)
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestStreamRedactNoOpWhenScopeNil(t *testing.T) {
	resetRedactForTest(t)
	rec := httptest.NewRecorder()
	in := `data: {"id":"1","model":"m","choices":[{"index":0,"delta":{"content":"{{WORD_deadbeef}}"},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
	if err := StreamHint(rec, strings.NewReader(in), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.Body.String(), "{{WORD_deadbeef}}") {
		t.Fatalf("nil scope altered text: %s", rec.Body.String())
	}
}
