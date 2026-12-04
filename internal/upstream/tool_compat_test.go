package upstream

import (
	"encoding/json"
	"reflect"
	"testing"
)

func mustUnmarshalMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal failed: %v\nraw=%s", err, raw)
	}
	return m
}

func TestFixKimiCallOnlyTurns(t *testing.T) {
	t.Run("nil 与非目标模型不动", func(t *testing.T) {
		if FixKimiCallOnlyTurns(nil) {
			t.Fatal("nil map should return false")
		}
		models := []string{
			"",
			"kimi-k3",
			"cn:kimi-k3",
			"kimi-k3-pro",
			"kimi-k2.5",
			"deepseek-v4",
			"global:glm-5",
		}
		for _, model := range models {
			obj := map[string]any{
				"model": model,
				"messages": []any{
					map[string]any{
						"role":       "assistant",
						"content":    "",
						"tool_calls": []any{map[string]any{"id": "1"}},
					},
				},
			}
			if FixKimiCallOnlyTurns(obj) {
				t.Fatalf("model %q should not be modified", model)
			}
			msg := obj["messages"].([]any)[0].(map[string]any)
			if msg["content"] != "" {
				t.Fatalf("model %q unexpectedly changed content=%v", model, msg["content"])
			}
		}
	})

	t.Run("命中模型前缀且含前导 realm/大小写时补齐空 content", func(t *testing.T) {
		models := []string{
			"kimi-k3.1-pro",
			"cn:kimi-k3.1-pro",
			"global:kimi-k3.1-pro-highspeed",
			"CN:Kimi-K3.1-Pro-Preview",
		}
		for _, model := range models {
			obj := map[string]any{
				"model": model,
				"messages": []any{
					map[string]any{"role": "user", "content": ""},
					// content 缺失
					map[string]any{
						"role":       "assistant",
						"tool_calls": []any{map[string]any{"id": "c1"}},
					},
					// content 为 nil
					map[string]any{
						"role":       "assistant",
						"content":    nil,
						"tool_calls": []any{map[string]any{"id": "c2"}},
					},
					// content 为 ""
					map[string]any{
						"role":       "assistant",
						"content":    "",
						"tool_calls": []any{map[string]any{"id": "c3"}},
					},
					// 已有非空文本（含仅空格）不应再改
					map[string]any{
						"role":       "assistant",
						"content":    "已有文本",
						"tool_calls": []any{map[string]any{"id": "c4"}},
					},
					// 数组 content 一律不改
					map[string]any{
						"role":       "assistant",
						"content":    []any{},
						"tool_calls": []any{map[string]any{"id": "c5"}},
					},
					// tool_calls 为空数组不改
					map[string]any{
						"role":       "assistant",
						"content":    "",
						"tool_calls": []any{},
					},
					// 非 assistant 角色不改
					map[string]any{
						"role":       "tool",
						"content":    "",
						"tool_calls": []any{map[string]any{"id": "c6"}},
					},
				},
			}

			if !FixKimiCallOnlyTurns(obj) {
				t.Fatalf("model %q expected modified=true", model)
			}
			msgs := obj["messages"].([]any)
			if msgs[0].(map[string]any)["content"] != "" {
				t.Fatalf("user message should remain empty")
			}
			for _, idx := range []int{1, 2, 3} {
				got := msgs[idx].(map[string]any)["content"]
				if got != " " {
					t.Fatalf("model %q msg[%d] content = %#v, want %q", model, idx, got, " ")
				}
			}
			if msgs[4].(map[string]any)["content"] != "已有文本" {
				t.Fatalf("non-empty text modified unexpectedly")
			}
			if arr, ok := msgs[5].(map[string]any)["content"].([]any); !ok || len(arr) != 0 {
				t.Fatalf("array content modified unexpectedly: %#v", msgs[5].(map[string]any)["content"])
			}
			if msgs[6].(map[string]any)["content"] != "" {
				t.Fatalf("empty tool_calls message should not be modified")
			}
			if msgs[7].(map[string]any)["content"] != "" {
				t.Fatalf("tool role message should not be modified")
			}

			// 幂等性：再次执行应返回 false
			if FixKimiCallOnlyTurns(obj) {
				t.Fatalf("model %q second pass should return false", model)
			}
		}
	})

	t.Run("已是单个空格时不触发修改", func(t *testing.T) {
		obj := map[string]any{
			"model": "kimi-k3.1-pro",
			"messages": []any{
				map[string]any{
					"role":       "assistant",
					"content":    " ",
					"tool_calls": []any{map[string]any{"id": "1"}},
				},
			},
		}
		if FixKimiCallOnlyTurns(obj) {
			t.Fatal("existing single space should return false")
		}
	})
}

func TestToolNameMap(t *testing.T) {
	t.Run("零开销快速路径：全部合法返回 nil", func(t *testing.T) {
		if got := NormalizeToolNames(nil); got != nil {
			t.Fatalf("nil obj expected nil, got %#v", got)
		}
		if got := NormalizeToolNames(map[string]any{}); got != nil {
			t.Fatalf("missing tools expected nil, got %#v", got)
		}
		obj := mustUnmarshalMap(t, `{
			"tools": [
				{"type":"function","function":{"name":"read_file-v2"}},
				{"type":"custom","name":"tool_ABC_09"}
			],
			"tool_choice": "read_file-v2"
		}`)
		if got := NormalizeToolNames(obj); got != nil {
			t.Fatalf("all valid tools expected nil, got %#v", got)
		}
		// nil receiver 安全检查
		var nilMap *ToolNameMap
		if nilMap.RestoreName("read_file-v2") != "read_file-v2" {
			t.Fatal("nil RestoreName should return input")
		}
		nilMap.RestoreFrame(map[string]any{"choices": []any{}})
	})

	t.Run("非法名规范化、冲突后缀避让与全链路替换", func(t *testing.T) {
		obj := mustUnmarshalMap(t, `{
			"tools": [
				{"type":"function","function":{"name":"a_b"}},
				{"type":"function","function":{"name":"a.b"}},
				{"type":"function","function":{"name":"a:b"}},
				{"type":"function","function":{"name":"a_b_4"}},
				{"type":"function","function":{"name":"a/b"}},
				{"type":"custom","name":""},
				{"type":"function","function":{"name":"mcp.fs.read"}}
			],
			"tool_choice": {"type":"function","function":{"name":"mcp.fs.read"}},
			"messages": [
				{
					"role": "assistant",
					"tool_calls": [
						{"id":"1","type":"function","function":{"name":"a.b","arguments":"{}"}},
						{"id":"2","type":"function","function":{"name":"a_b","arguments":"{}"}}
					],
					"function_call": {"name":"a:b","arguments":"{}"}
				},
				{"role":"tool","tool_call_id":"1","name":"a.b","content":"ok"},
				{"role":"function","name":"mcp.fs.read","content":"ok"},
				{"role":"user","name":"a.b","content":"do not touch user name"}
			]
		}`)

		m := NormalizeToolNames(obj)
		if m == nil {
			t.Fatal("expected non-nil ToolNameMap")
		}

		wantForward := map[string]string{
			"a.b":         "a_b_2",
			"a:b":         "a_b_3",
			"a/b":         "a_b_5", // 跳过已存在的 a_b_4
			"":            "tool",
			"mcp.fs.read": "mcp_fs_read",
		}
		if !reflect.DeepEqual(m.Forward, wantForward) {
			t.Fatalf("Forward mismatch:\ngot  %#v\nwant %#v", m.Forward, wantForward)
		}
		for orig, safe := range wantForward {
			if m.RestoreName(safe) != orig {
				t.Fatalf("RestoreName(%q) = %q, want %q", safe, m.RestoreName(safe), orig)
			}
		}
		if m.RestoreName("unknown_tool") != "unknown_tool" {
			t.Fatal("unmapped name should be returned unchanged")
		}

		// 检查 tools 原地更新
		tools := obj["tools"].([]any)
		gotToolNames := []string{
			tools[0].(map[string]any)["function"].(map[string]any)["name"].(string),
			tools[1].(map[string]any)["function"].(map[string]any)["name"].(string),
			tools[2].(map[string]any)["function"].(map[string]any)["name"].(string),
			tools[3].(map[string]any)["function"].(map[string]any)["name"].(string),
			tools[4].(map[string]any)["function"].(map[string]any)["name"].(string),
			tools[5].(map[string]any)["name"].(string),
			tools[6].(map[string]any)["function"].(map[string]any)["name"].(string),
		}
		wantToolNames := []string{"a_b", "a_b_2", "a_b_3", "a_b_4", "a_b_5", "tool", "mcp_fs_read"}
		if !reflect.DeepEqual(gotToolNames, wantToolNames) {
			t.Fatalf("tool names = %v, want %v", gotToolNames, wantToolNames)
		}

		// 检查 tool_choice 对象更新
		tc := obj["tool_choice"].(map[string]any)
		if got := tc["function"].(map[string]any)["name"]; got != "mcp_fs_read" {
			t.Fatalf("tool_choice.function.name = %v, want mcp_fs_read", got)
		}

		// 检查 messages 更新
		msgs := obj["messages"].([]any)
		assist := msgs[0].(map[string]any)
		tcs := assist["tool_calls"].([]any)
		if tcs[0].(map[string]any)["function"].(map[string]any)["name"] != "a_b_2" {
			t.Fatalf("assistant tool_calls[0] not rewritten")
		}
		if tcs[1].(map[string]any)["function"].(map[string]any)["name"] != "a_b" {
			t.Fatalf("valid assistant tool_calls[1] should remain a_b")
		}
		if assist["function_call"].(map[string]any)["name"] != "a_b_3" {
			t.Fatalf("assistant function_call not rewritten")
		}
		if msgs[1].(map[string]any)["name"] != "a_b_2" {
			t.Fatalf("tool message name not rewritten")
		}
		if msgs[2].(map[string]any)["name"] != "mcp_fs_read" {
			t.Fatalf("function message name not rewritten")
		}
		if msgs[3].(map[string]any)["name"] != "a.b" {
			t.Fatalf("user message name should not be rewritten")
		}
	})

	t.Run("tool_choice 字符串与顶层 name 对象形态以及重复工具名", func(t *testing.T) {
		obj1 := mustUnmarshalMap(t, `{
			"tools": [
				{"type":"function","function":{"name":"mcp.weather.get"},"name":"mcp.weather.get"}
			],
			"tool_choice": "mcp.weather.get"
		}`)
		m1 := NormalizeToolNames(obj1)
		if m1 == nil {
			t.Fatal("expected non-nil map")
		}
		if obj1["tool_choice"] != "mcp_weather_get" {
			t.Fatalf("string tool_choice = %v, want mcp_weather_get", obj1["tool_choice"])
		}
		tool := obj1["tools"].([]any)[0].(map[string]any)
		if tool["name"] != "mcp_weather_get" || tool["function"].(map[string]any)["name"] != "mcp_weather_get" {
			t.Fatalf("duplicate tool name should reuse same safe name: %#v", tool)
		}

		obj2 := mustUnmarshalMap(t, `{
			"tools": [{"type":"custom","name":"tool.v1"}],
			"tool_choice": {"type":"function","name":"tool.v1"}
		}`)
		if NormalizeToolNames(obj2) == nil {
			t.Fatal("expected non-nil map")
		}
		if obj2["tool_choice"].(map[string]any)["name"] != "tool_v1" {
			t.Fatalf("top-level tool_choice.name not rewritten")
		}

		// Unicode 多字节工具名按 rune 替换，合法 tool_choice 不被误改
		obj3 := mustUnmarshalMap(t, `{
			"tools": [
				{"type":"function","function":{"name":"keep_ok"}},
				{"type":"function","function":{"name":"天气"}}
			],
			"tool_choice": "keep_ok"
		}`)
		m3 := NormalizeToolNames(obj3)
		if m3 == nil || m3.Forward["天气"] != "__" || m3.RestoreName("__") != "天气" {
			t.Fatalf("unicode tool name mapping mismatch: %#v", m3)
		}
		if obj3["tool_choice"] != "keep_ok" {
			t.Fatalf("valid tool_choice should not be altered, got %v", obj3["tool_choice"])
		}
	})

	t.Run("RestoreFrame 还原 delta 与 message 中的工具名", func(t *testing.T) {
		m := &ToolNameMap{
			Forward: map[string]string{"mcp.db.query": "mcp_db_query", "a.b": "a_b"},
			Reverse: map[string]string{"mcp_db_query": "mcp.db.query", "a_b": "a.b"},
		}
		frame := mustUnmarshalMap(t, `{
			"choices": [
				{
					"delta": {
						"tool_calls": [
							{"index":0,"function":{"name":"mcp_db_query","arguments":"{"}},
							{"index":1,"function":{"arguments":"\"x\":1}"}},
							{"index":2,"function":{"name":"keep_valid"}}
						],
						"function_call": {"name":"a_b","arguments":"{}"}
					}
				},
				{
					"message": {
						"tool_calls": [{"id":"1","function":{"name":"a_b"}}],
						"function_call": {"name":"mcp_db_query"}
					}
				}
			]
		}`)
		m.RestoreFrame(frame)
		choices := frame["choices"].([]any)
		delta := choices[0].(map[string]any)["delta"].(map[string]any)
		dtcs := delta["tool_calls"].([]any)
		if dtcs[0].(map[string]any)["function"].(map[string]any)["name"] != "mcp.db.query" {
			t.Fatalf("delta tool_calls[0] name not restored")
		}
		if _, hasName := dtcs[1].(map[string]any)["function"].(map[string]any)["name"]; hasName {
			t.Fatalf("delta chunk without name should not gain name key")
		}
		if dtcs[2].(map[string]any)["function"].(map[string]any)["name"] != "keep_valid" {
			t.Fatalf("unmapped name should remain keep_valid")
		}
		if delta["function_call"].(map[string]any)["name"] != "a.b" {
			t.Fatalf("delta function_call name not restored")
		}

		msg := choices[1].(map[string]any)["message"].(map[string]any)
		if msg["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["name"] != "a.b" {
			t.Fatalf("message tool_calls[0] name not restored")
		}
		if msg["function_call"].(map[string]any)["name"] != "mcp.db.query" {
			t.Fatalf("message function_call name not restored")
		}
	})
}

func TestFitSchemaCompatNode(t *testing.T) {
	t.Run("代理项范围正则清理", func(t *testing.T) {
		for _, pat := range []string{`^[^\uD800-\uDFFF]*$`, `^[^\x{D800}-\x{DFFF}]*$`} {
			n := map[string]any{"type": "string", "pattern": pat}
			FitSchemaCompatNode(n)
			if _, exists := n["pattern"]; exists {
				t.Fatalf("surrogate pattern %q should be deleted", pat)
			}
		}
		// 非代理项普通正则保持不变
		keep := map[string]any{"type": "string", "pattern": `^[a-z0-9]+$`}
		FitSchemaCompatNode(keep)
		if keep["pattern"] != `^[a-z0-9]+$` {
			t.Fatalf("normal pattern altered: %v", keep["pattern"])
		}
	})

	t.Run("反斜杠0正则转义修正边界", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{`\0`, `\u0000`},
			{`a\0b\0`, `a\u0000b\u0000`},
			{`\\0`, `\\0`},       // 前面有奇数(1)个反斜杠：实际是字面 '\' + '0'
			{`\\\0`, `\\\u0000`}, // 前面有偶数(2)个反斜杠：字面 '\\' + 转义 '\0'
			{`\\\\0`, `\\\\0`},   // 4个反斜杠：字面 '\\\\' + '0'
			{`\01`, `\01`},       // 后面跟数字 0-9，不替换
			{`\09`, `\09`},       // 后面跟数字 0-9，不替换
			{`\0a`, `\u0000a`},   // 后面跟非数字，替换
			{`\\01\0z`, `\\01\u0000z`},
		}
		for _, tc := range cases {
			n := map[string]any{"type": "string", "pattern": tc.in}
			FitSchemaCompatNode(n)
			if n["pattern"] != tc.want {
				t.Errorf("pattern %q -> %q, want %q", tc.in, n["pattern"], tc.want)
			}
		}
	})

	t.Run("type 清理、别名映射、大小写与数组标准化", func(t *testing.T) {
		cases := []struct {
			name     string
			in       any
			want     any
			wantKeep bool
		}{
			{"Python str", "str", "string", true},
			{"Python INT 大写", " INT ", "integer", true},
			{"Python float", "Float", "number", true},
			{"Python bool", "bool", "boolean", true},
			{"Python dict", "dict", "object", true},
			{"Python list", "list", "array", true},
			{"标准类型大小写", "String", "string", true},
			{"合法 null", "NULL", "null", true},
			{"未知单类型删除", "any", nil, false},
			{"数组去重过滤未知并压为单元素", []any{"String", "str", "any", "unknown"}, "string", true},
			{"数组全部未知则删除", []any{"any", "custom", 123}, nil, false},
			{"多合法类型保持数组并去重", []any{"Str", "NULL", "string"}, []any{"string", "null"}, true},
			{"非字符串非数组类型删除", 42, nil, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				n := map[string]any{"type": tc.in}
				FitSchemaCompatNode(n)
				got, ok := n["type"]
				if ok != tc.wantKeep {
					t.Fatalf("has type=%v (%#v), want %v", ok, got, tc.wantKeep)
				}
				if tc.wantKeep && !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("type = %#v, want %#v", got, tc.want)
				}
			})
		}
	})

	t.Run("单节点原地规整不深入递归子节点，且可幂等调用", func(t *testing.T) {
		n := map[string]any{
			"type":    []any{"Dict", "any"},
			"pattern": `\0`,
			"properties": map[string]any{
				"flag": true,
				"nested": map[string]any{
					"type": "Str",
				},
			},
		}
		FitSchemaCompatNode(n)
		if n["type"] != "object" {
			t.Fatalf("root type = %v, want object", n["type"])
		}
		props := n["properties"].(map[string]any)
		if !reflect.DeepEqual(props["flag"], map[string]any{}) {
			t.Fatalf("direct bool child should be converted: %#v", props["flag"])
		}
		// nested 节点自身不应被 FitSchemaCompatNode 递归修改
		if props["nested"].(map[string]any)["type"] != "Str" {
			t.Fatalf("FitSchemaCompatNode should not deeply recurse into child schema nodes")
		}
		// 幂等性检查
		snapshot := mustUnmarshalMap(t, func() string {
			b, _ := json.Marshal(n)
			return string(b)
		}())
		FitSchemaCompatNode(n)
		after := mustUnmarshalMap(t, func() string {
			b, _ := json.Marshal(n)
			return string(b)
		}())
		if !reflect.DeepEqual(snapshot, after) {
			t.Fatalf("FitSchemaCompatNode not idempotent:\nbefore=%#v\nafter =%#v", snapshot, after)
		}
	})
}

func TestFitBoolSubSchemas(t *testing.T) {
	n := map[string]any{
		// SUB_ONE
		"items":            true,
		"additionalItems":  false,
		"unevaluatedItems": true,
		"contains":         false,
		"not":              true,
		"if":               false,
		"then":             true,
		"else":             false,
		"propertyNames":    true,
		// 必须排除的布尔开关
		"additionalProperties":  false,
		"unevaluatedProperties": true,
		// SUB_LIST
		"anyOf":       []any{true, map[string]any{"type": "string"}, false},
		"oneOf":       []any{false},
		"allOf":       []any{true},
		"prefixItems": []any{true, false},
		// SUB_MAP
		"properties":        map[string]any{"a": true, "b": false},
		"patternProperties": map[string]any{"^x": false},
		"$defs":             map[string]any{"T": true},
		"definitions":       map[string]any{"D": false},
		"dependentSchemas":  map[string]any{"dep": true},
	}

	FitSchemaCompatNode(n)

	trueSchema := map[string]any{}
	falseSchema := map[string]any{"not": map[string]any{}}

	for _, k := range []string{"items", "unevaluatedItems", "not", "then", "propertyNames"} {
		if !reflect.DeepEqual(n[k], trueSchema) {
			t.Errorf("%s = %#v, want {}", k, n[k])
		}
	}
	for _, k := range []string{"additionalItems", "contains", "if", "else"} {
		if !reflect.DeepEqual(n[k], falseSchema) {
			t.Errorf("%s = %#v, want {\"not\":{}}", k, n[k])
		}
	}
	if n["additionalProperties"] != false {
		t.Errorf("additionalProperties should stay bool false, got %#v", n["additionalProperties"])
	}
	if n["unevaluatedProperties"] != true {
		t.Errorf("unevaluatedProperties should stay bool true, got %#v", n["unevaluatedProperties"])
	}

	anyOf := n["anyOf"].([]any)
	if !reflect.DeepEqual(anyOf[0], trueSchema) ||
		!reflect.DeepEqual(anyOf[1], map[string]any{"type": "string"}) ||
		!reflect.DeepEqual(anyOf[2], falseSchema) {
		t.Errorf("anyOf mismatch: %#v", anyOf)
	}
	if !reflect.DeepEqual(n["oneOf"].([]any)[0], falseSchema) {
		t.Errorf("oneOf mismatch: %#v", n["oneOf"])
	}
	if !reflect.DeepEqual(n["allOf"].([]any)[0], trueSchema) {
		t.Errorf("allOf mismatch: %#v", n["allOf"])
	}
	if !reflect.DeepEqual(n["prefixItems"].([]any), []any{trueSchema, falseSchema}) {
		t.Errorf("prefixItems mismatch: %#v", n["prefixItems"])
	}

	props := n["properties"].(map[string]any)
	if !reflect.DeepEqual(props["a"], trueSchema) || !reflect.DeepEqual(props["b"], falseSchema) {
		t.Errorf("properties bool mismatch: %#v", props)
	}
	if !reflect.DeepEqual(n["patternProperties"].(map[string]any)["^x"], falseSchema) {
		t.Errorf("patternProperties mismatch")
	}
	if !reflect.DeepEqual(n["$defs"].(map[string]any)["T"], trueSchema) {
		t.Errorf("$defs mismatch")
	}
	if !reflect.DeepEqual(n["definitions"].(map[string]any)["D"], falseSchema) {
		t.Errorf("definitions mismatch")
	}
	if !reflect.DeepEqual(n["dependentSchemas"].(map[string]any)["dep"], trueSchema) {
		t.Errorf("dependentSchemas mismatch")
	}
}

func TestFitEnumSchema(t *testing.T) {
	t.Run("enum 非数组或空数组直接删除", func(t *testing.T) {
		for _, bad := range []any{"abc", 123, nil, map[string]any{}, []any{}} {
			n := map[string]any{"type": "string", "enum": bad}
			FitEnumSchema(n)
			if _, ok := n["enum"]; ok {
				t.Fatalf("bad enum %#v should be deleted", bad)
			}
		}
	})

	t.Run("已有合法单非空类型或 nullable 单类型保持不动", func(t *testing.T) {
		n1 := map[string]any{"type": "string", "enum": []any{"a", 1}}
		FitEnumSchema(n1)
		if n1["type"] != "string" || len(n1["enum"].([]any)) != 2 {
			t.Fatalf("valid single type should stay unchanged: %#v", n1)
		}

		n2 := map[string]any{"type": []any{"string", "null"}, "enum": []any{"a", nil}}
		FitEnumSchema(n2)
		if !reflect.DeepEqual(n2["type"], []any{"string", "null"}) || len(n2["enum"].([]any)) != 2 {
			t.Fatalf("valid nullable single type should stay unchanged: %#v", n2)
		}
	})

	t.Run("仅含 null 设 type 为 null", func(t *testing.T) {
		n := map[string]any{"enum": []any{nil}}
		FitEnumSchema(n)
		if n["type"] != "null" {
			t.Fatalf("got type=%v, want null", n["type"])
		}
	})

	t.Run("单非空类型与含 null 补齐 type", func(t *testing.T) {
		nStr := map[string]any{"enum": []any{"a", "b"}}
		FitEnumSchema(nStr)
		if nStr["type"] != "string" {
			t.Fatalf("got %v, want string", nStr["type"])
		}

		nNullable := map[string]any{"enum": []any{"a", nil}}
		FitEnumSchema(nNullable)
		if !reflect.DeepEqual(nNullable["type"], []any{"string", "null"}) {
			t.Fatalf("got %#v, want [string null]", nNullable["type"])
		}

		// integer + number 合并为 number
		nNum := mustUnmarshalMap(t, `{"enum":[1, 2.5, 3]}`)
		FitEnumSchema(nNum)
		if nNum["type"] != "number" {
			t.Fatalf("mixed int+float should merge to number, got %#v", nNum["type"])
		}

		nNumNull := mustUnmarshalMap(t, `{"enum":[1, 2.5, null]}`)
		FitEnumSchema(nNumNull)
		if !reflect.DeepEqual(nNumNull["type"], []any{"number", "null"}) {
			t.Fatalf("got %#v, want [number null]", nNumNull["type"])
		}
	})

	t.Run("多非空类型拆分为 anyOf 并删除原 enum 与 type", func(t *testing.T) {
		n := mustUnmarshalMap(t, `{
			"type": ["string", "number"],
			"enum": ["auto", 1, 2.5, true, [1,2], {"k":"v"}, null]
		}`)
		FitEnumSchema(n)

		if _, ok := n["enum"]; ok {
			t.Fatal("enum should be deleted after split")
		}
		if _, ok := n["type"]; ok {
			t.Fatal("type should be deleted after split")
		}
		wantAnyOf := []any{
			map[string]any{"type": "string", "enum": []any{"auto"}},
			map[string]any{"type": "number", "enum": []any{float64(1), 2.5}},
			map[string]any{"type": "boolean", "enum": []any{true}},
			map[string]any{"type": "array", "enum": []any{[]any{float64(1), float64(2)}}},
			map[string]any{"type": "object", "enum": []any{map[string]any{"k": "v"}}},
			map[string]any{"type": "null"},
		}
		if !reflect.DeepEqual(n["anyOf"], wantAnyOf) {
			t.Fatalf("anyOf mismatch:\ngot  %#v\nwant %#v", n["anyOf"], wantAnyOf)
		}
	})

	t.Run("节点已有 anyOf 时把拆分结果追加进 allOf", func(t *testing.T) {
		n := mustUnmarshalMap(t, `{
			"enum": ["a", 1, null],
			"anyOf": [{"minLength": 1}],
			"allOf": [{"title": "existing"}]
		}`)
		FitEnumSchema(n)

		if _, ok := n["enum"]; ok {
			t.Fatal("enum should be deleted")
		}
		wantExistingAnyOf := []any{map[string]any{"minLength": float64(1)}}
		if !reflect.DeepEqual(n["anyOf"], wantExistingAnyOf) {
			t.Fatalf("existing anyOf should be preserved, got %#v", n["anyOf"])
		}
		wantSplit := []any{
			map[string]any{"type": "string", "enum": []any{"a"}},
			map[string]any{"type": "integer", "enum": []any{float64(1)}},
			map[string]any{"type": "null"},
		}
		wantAllOf := []any{
			map[string]any{"title": "existing"},
			map[string]any{"anyOf": wantSplit},
		}
		if !reflect.DeepEqual(n["allOf"], wantAllOf) {
			t.Fatalf("allOf mismatch:\ngot  %#v\nwant %#v", n["allOf"], wantAllOf)
		}

		// 节点已有 anyOf 且原先无 allOf 时新建 allOf
		nNoAllOf := mustUnmarshalMap(t, `{
			"enum": ["x", true],
			"anyOf": [{"maxLength": 5}]
		}`)
		FitEnumSchema(nNoAllOf)
		allOfCreated, ok := nNoAllOf["allOf"].([]any)
		if !ok || len(allOfCreated) != 1 {
			t.Fatalf("expected newly created allOf of len 1, got %#v", nNoAllOf["allOf"])
		}
		if _, hasEnum := nNoAllOf["enum"]; hasEnum {
			t.Fatal("enum should be deleted")
		}
	})

	t.Run("FitSchemaCompatNode 清洗未知 type 后联动 FitEnumSchema", func(t *testing.T) {
		n := mustUnmarshalMap(t, `{
			"type": "any",
			"enum": ["a", 1]
		}`)
		FitSchemaCompatNode(n)
		if _, hasType := n["type"]; hasType {
			t.Fatalf("invalid type should be cleaned and enum split: %#v", n)
		}
		if _, hasEnum := n["enum"]; hasEnum {
			t.Fatalf("mixed enum should be split into anyOf: %#v", n)
		}
		if len(n["anyOf"].([]any)) != 2 {
			t.Fatalf("expected 2 branches in anyOf, got %#v", n["anyOf"])
		}
	})
}
