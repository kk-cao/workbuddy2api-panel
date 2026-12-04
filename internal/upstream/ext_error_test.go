package upstream

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFormatExtErrorMessage(t *testing.T) {
	t.Run("展开message并保留原有顶层字段与剔除RequestResponse", func(t *testing.T) {
		raw := `{
			"code": 11133,
			"msg": "bad request",
			"requestId": "req-abc-123",
			"displayMsg": {"en": "Bad request"},
			"extError": {
				"code": 11133,
				"message": "  invalid   field\n\tvalue  ",
				"Request": "{\"messages\":[{\"role\":\"user\",\"content\":\"secret_prompt\"}]}",
				"Response": "{\"raw\":\"secret_response\"}",
				"request": "lower_req",
				"response": "lower_resp",
				"type": "invalid_request_error"
			}
		}`

		got, changed := FormatExtErrorMessage(raw)
		if !changed {
			t.Fatal("期望 changed=true，实际为 false")
		}
		if strings.Contains(got, "secret_prompt") || strings.Contains(got, "secret_response") ||
			strings.Contains(got, "lower_req") || strings.Contains(got, "lower_resp") {
			t.Fatalf("输出泄露了 Request/Response 字段: %s", got)
		}

		var parsed map[string]any
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("输出不是合法 JSON: %v", err)
		}
		if parsed["msg"] != "bad request: invalid field value" {
			t.Fatalf("msg = %q, want %q", parsed["msg"], "bad request: invalid field value")
		}
		if parsed["requestId"] != "req-abc-123" {
			t.Fatalf("顶层 requestId 丢失: %v", parsed["requestId"])
		}
		if _, ok := parsed["displayMsg"].(map[string]any); !ok {
			t.Fatalf("顶层 displayMsg 丢失: %v", parsed["displayMsg"])
		}

		ext, ok := parsed["extError"].(map[string]any)
		if !ok {
			t.Fatalf("extError 丢失或类型错误: %T", parsed["extError"])
		}
		for _, forbidden := range []string{"Request", "Response", "request", "response"} {
			if _, exists := ext[forbidden]; exists {
				t.Fatalf("extError 中仍残留敏感键 %q", forbidden)
			}
		}
		if ext["type"] != "invalid_request_error" {
			t.Fatalf("extError 非敏感字段应保留，type=%v", ext["type"])
		}
	})

	t.Run("message加param加不同于顶层的provider_code", func(t *testing.T) {
		raw := `{
			"code": 11133,
			"msg": "bad param",
			"extError": {
				"code": "model_param_invalid",
				"message": "temperature out of range",
				"param": "  temperature  "
			}
		}`
		got, changed := FormatExtErrorMessage(raw)
		if !changed {
			t.Fatal("期望 changed=true")
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		want := "bad param: temperature out of range (param temperature, model provider's code model_param_invalid)"
		if parsed["msg"] != want {
			t.Fatalf("msg = %q, want %q", parsed["msg"], want)
		}
	})

	t.Run("数值型extError_code与顶层字符串code相等时不重复附加", func(t *testing.T) {
		raw := `{
			"code": "400001",
			"msg": "upstream rejected",
			"extError": {
				"code": 400001,
				"param": "tools[0].name"
			}
		}`
		got, changed := FormatExtErrorMessage(raw)
		if !changed {
			t.Fatal("期望 changed=true")
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		want := "upstream rejected (param tools[0].name)"
		if parsed["msg"] != want {
			t.Fatalf("msg = %q, want %q", parsed["msg"], want)
		}
	})

	t.Run("仅有泛化extError_code无message和param时不改写", func(t *testing.T) {
		raw := `{"code":11133,"msg":"bad request","extError":{"code":400001,"Request":"raw"}}`
		got, changed := FormatExtErrorMessage(raw)
		if changed || got != raw {
			t.Fatalf("仅泛化 code 时应原样返回 false，got changed=%v body=%s", changed, got)
		}
	})

	t.Run("message大小写不敏感已包含在顶层msg中时不重复追加", func(t *testing.T) {
		rawOnlyDup := `{"code":11133,"msg":"Request Failed: INVALID TOKEN","extError":{"code":400001,"message":"invalid token"}}`
		got, changed := FormatExtErrorMessage(rawOnlyDup)
		if changed || got != rawOnlyDup {
			t.Fatalf("仅重复 message 且无 param 时应返回 rawBody, false; got changed=%v body=%s", changed, got)
		}

		rawDupWithParam := `{"code":11133,"msg":"INVALID TOKEN","extError":{"code":99999,"message":"invalid token","param":"api_key"}}`
		got2, changed2 := FormatExtErrorMessage(rawDupWithParam)
		if !changed2 {
			t.Fatal("存在 param 时应改写")
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(got2), &parsed); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		want := "INVALID TOKEN (param api_key, model provider's code 99999)"
		if parsed["msg"] != want {
			t.Fatalf("msg = %q, want %q", parsed["msg"], want)
		}
	})

	t.Run("多字节中文按rune截断到300且不产生乱码", func(t *testing.T) {
		exact300 := strings.Repeat("中", 300)
		rawExact := `{"code":1,"msg":"err","extError":{"message":"` + exact300 + `"}}`
		gotExact, changedExact := FormatExtErrorMessage(rawExact)
		if !changedExact {
			t.Fatal("恰好 300 rune 应正常展开")
		}
		var parsedExact map[string]any
		if err := json.Unmarshal([]byte(gotExact), &parsedExact); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		if parsedExact["msg"] != "err: "+exact300 {
			t.Fatal("恰好 300 rune 不应加省略号")
		}

		over300Msg := strings.Repeat("汉", 305)
		over300Param := strings.Repeat("参", 310)
		rawOver := `{"code":1,"msg":"err","extError":{"message":"` + over300Msg + `","param":"` + over300Param + `"}}`
		gotOver, changedOver := FormatExtErrorMessage(rawOver)
		if !changedOver {
			t.Fatal("超长中文应展开并截断")
		}
		if !utf8.ValidString(gotOver) {
			t.Fatal("截断结果不是合法 UTF-8")
		}
		var parsedOver map[string]any
		if err := json.Unmarshal([]byte(gotOver), &parsedOver); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		want := "err: " + strings.Repeat("汉", 300) + "… (param " + strings.Repeat("参", 300) + "…)"
		if parsedOver["msg"] != want {
			t.Fatalf("中文 rune 截断不符合预期:\ngot : %q\nwant: %q", parsedOver["msg"], want)
		}
	})

	t.Run("无效输入与跳过条件均返回rawBody_false", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{"空串", ""},
			{"非JSON", "not json"},
			{"JSON数组", `[1,2,3]`},
			{"JSON_null", `null`},
			{"尾随垃圾", `{"msg":"ok","extError":{"message":"x"}} trailing`},
			{"顶层已含error对象", `{"error":{"message":"already"},"msg":"bad","extError":{"message":"x"}}`},
			{"顶层已含error字符串", `{"error":"already","msg":"bad","extError":{"message":"x"}}`},
			{"缺少msg", `{"code":1,"extError":{"message":"x"}}`},
			{"msg非字符串", `{"msg":123,"extError":{"message":"x"}}`},
			{"msg为空白", `{"msg":"   ","extError":{"message":"x"}}`},
			{"无extError", `{"msg":"bad"}`},
			{"extError为字符串", `{"msg":"bad","extError":"x"}`},
			{"extError为null", `{"msg":"bad","extError":null}`},
			{"extError为空对象", `{"msg":"bad","extError":{}}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, changed := FormatExtErrorMessage(tc.raw)
				if changed || got != tc.raw {
					t.Fatalf("case %q: got (%q, %v), want (%q, false)", tc.name, got, changed, tc.raw)
				}
			})
		}
	})
}

func TestExtractUpstreamRequestID(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "顶层requestId优先于其他所有字段",
			raw:  `{"requestId":" top-camel ","request_id":"top-snake","data":{"requestId":"data-camel","request_id":"data-snake"}}`,
			want: "top-camel",
		},
		{
			name: "顶层requestId为空白时回退顶层request_id",
			raw:  `{"requestId":"   ","request_id":" top-snake ","data":{"requestId":"data-camel"}}`,
			want: "top-snake",
		},
		{
			name: "顶层均无时提取data_requestId",
			raw:  `{"code":500,"data":{"requestId":" data-camel ","request_id":"data-snake"}}`,
			want: "data-camel",
		},
		{
			name: "data_requestId为空时回退data_request_id",
			raw:  `{"data":{"requestId":"","request_id":"\tdata-snake\n"}}`,
			want: "data-snake",
		},
		{
			name: "无任何requestId字段",
			raw:  `{"code":400,"msg":"bad","data":{"foo":"bar"}}`,
			want: "",
		},
		{
			name: "requestId非字符串忽略",
			raw:  `{"requestId":12345,"data":{"request_id":null}}`,
			want: "",
		},
		{
			name: "非法JSON或空串",
			raw:  `not-json`,
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractUpstreamRequestID(tc.raw); got != tc.want {
				t.Fatalf("ExtractUpstreamRequestID() = %q, want %q", got, tc.want)
			}
		})
	}
}
