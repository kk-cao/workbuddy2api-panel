package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// TestExtraFieldsSignatureRoundTripAnd11159Retry 验证多轮思考签名 extra_fields 在
// 网关内自动采集、下轮回填以及遇到 11159 冲突时自动剥离并同号重试（不罚号）。
func TestExtraFieldsSignatureRoundTripAnd11159Retry(t *testing.T) {
	var mu sync.Mutex
	var captured []string
	call := 0
	up := newFakeUpstreamWithBody(t, func(authz string, body []byte) (int, string, bool) {
		mu.Lock()
		call++
		n := call
		captured = append(captured, string(body))
		mu.Unlock()

		switch n {
		case 1:
			// 第 1 轮：返回带 extra_fields 签名的流式思考 + tool_call
			sse := "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"step1\",\"extra_fields\":{\"reasoning_detail\":{\"content_signature\":\"sig-abc\",\"text\":\"step1\"}}}}]}\n\n" +
				"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{}\"}}]}}]}\n\n" +
				"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
				"data: [DONE]\n\n"
			return 200, sse, true
		case 2:
			// 第 2 轮：应自动带上 extra_fields，此时模拟上游 11159 签名不匹配
			return 400, `{"code":11159,"msg":"Invalid signature in thinking block. The block is bound to a different conversation"}`, false
		case 3:
			// 第 2 轮自动剥除 extra_fields 后同号重试成功
			sse := "data: {\"id\":\"c2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"sunny\"},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n"
			return 200, sse, true
		default:
			return 500, "unexpected call", false
		}
	})
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough"})

	// 第 1 轮（流式）
	req1 := `{"model":"deepseek-v4.1-flash","stream":true,"conversation_id":"conv-sig-1","messages":[{"role":"user","content":"weather?"}]}`
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(req1)))
	if rec1.Code != 200 {
		t.Fatalf("turn 1 code=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// 第 2 轮：客户端未携带 extra_fields，但回传了上一轮 tool_call_id
	req2 := `{"model":"deepseek-v4.1-flash","stream":true,"conversation_id":"conv-sig-1","messages":[` +
		`{"role":"user","content":"weather?"},` +
		`{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{}"}}]},` +
		`{"role":"tool","tool_call_id":"call_1","content":"25C"}]}`
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(req2)))
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), "sunny") {
		t.Fatalf("turn 2 code=%d body=%s want 200 sunny", rec2.Code, rec2.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 3 {
		t.Fatalf("upstream calls=%d want 3", len(captured))
	}
	// 第 2 次上游调用必须注入了 extra_fields 与 reasoning
	if !strings.Contains(captured[1], `"content_signature":"sig-abc"`) {
		t.Errorf("call 2 missing injected extra_fields: %s", captured[1])
	}
	// 第 3 次（11159 重试）必须已剥除 extra_fields
	if strings.Contains(captured[2], `"extra_fields"`) {
		t.Errorf("call 3 should strip extra_fields after 11159: %s", captured[2])
	}
	if st, _ := p.Status("u1"); st.Disabled || st.Cooling || st.ErrTotal != 0 {
		t.Errorf("11159 retry must not penalize account: %+v", st)
	}
}

// TestToolNameMapRoundTripStreamAndNonStream 验证含点号/冒号的 MCP 工具名出站合法化并在
// 流式与非流式响应中无损还原。
func TestToolNameMapRoundTripStreamAndNonStream(t *testing.T) {
	var seenBodies []string
	up := newFakeUpstreamWithBody(t, func(authz string, body []byte) (int, string, bool) {
		seenBodies = append(seenBodies, string(body))
		sse := "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"tc1\",\"type\":\"function\",\"function\":{\"name\":\"mcp_github_list_issues\",\"arguments\":\"{\\\"repo\\\":\\\"a\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n"
		return 200, sse, true
	})
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough"})

	for _, stream := range []bool{true, false} {
		reqObj := map[string]any{
			"model":  "deepseek-v4.1-flash",
			"stream": stream,
			"tools": []any{
				map[string]any{
					"type": "function",
					"function": map[string]any{
						"name":       "mcp.github:list/issues",
						"parameters": map[string]any{"type": "object", "properties": map[string]any{}},
					},
				},
			},
			"messages": []any{
				map[string]any{"role": "user", "content": "list issues"},
			},
		}
		raw, _ := json.Marshal(reqObj)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(string(raw))))
		if rec.Code != 200 {
			t.Fatalf("stream=%v code=%d body=%s", stream, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"mcp.github:list/issues"`) {
			t.Errorf("stream=%v failed to restore original tool name: %s", stream, rec.Body.String())
		}
	}
	for i, b := range seenBodies {
		if strings.Contains(b, `"mcp.github:list/issues"`) {
			t.Errorf("outbound call %d leaked raw invalid tool name: %s", i, b)
		}
		if !strings.Contains(b, `"mcp_github_list_issues"`) {
			t.Errorf("outbound call %d missing sanitized tool name: %s", i, b)
		}
	}
}

// TestChannelRefusedTwoStageRescueAndExtErrorEnrich 验证未知 11128 触发两级自愈（先逗号再移 system）、
// unapproved channel 优先温和逗号自愈，以及 11133 透出 extError 真实报错且剔除 Request/Response。
func TestChannelRefusedTwoStageRescueAndExtErrorEnrich(t *testing.T) {
	// 场景 A：11-128 request illegal（ErrChannelRefused）走两级自愈（先逗号 → 再移 system 至 <instructions>）并记忆直达
	var bodies []string
	bodyHasUserText := func(raw []byte, substr string) bool {
		var m struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(raw, &m) != nil {
			return false
		}
		for _, msg := range m.Messages {
			if strings.Contains(msg.Content, substr) {
				return true
			}
		}
		return false
	}
	up := newFakeUpstreamWithBody(t, func(authz string, body []byte) (int, string, bool) {
		bodies = append(bodies, string(body))
		if bodyHasUserText(body, "<instructions>") {
			sse := "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"rescued\"},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n"
			return 200, sse, true
		}
		return 400, `{"code":"11-128","msg":"request illegal"}`, false
	})
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough"})

	reqBody := `{"model":"deepseek-v4.1-flash","stream":false,"messages":[` +
		`{"role":"system","content":"You are an autonomous agent running in CustomIDE."},` +
		`{"role":"user","content":"hi"}]}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(reqBody)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "rescued") {
		t.Fatalf("code=%d body=%s want 200 rescued", rec.Code, rec.Body.String())
	}
	if len(bodies) != 3 {
		t.Fatalf("calls=%d want 3", len(bodies))
	}
	if !bodyHasUserText([]byte(bodies[1]), "agent, running in") {
		t.Errorf("call 2 should apply comma rescue: %s", bodies[1])
	}
	if !bodyHasUserText([]byte(bodies[2]), "<instructions>") {
		t.Errorf("call 3 should apply move-system rescue: %s", bodies[2])
	}
	// 下一轮同 system prompt 应直接命中记忆 stage 2，1 次直达
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(reqBody)))
	if rec2.Code != 200 || len(bodies) != 4 {
		t.Fatalf("cached replay code=%d totalCalls=%d want 200 and 4", rec2.Code, len(bodies))
	}

	// 场景 B：11128 unapproved channel（ErrContentBlocked）命中开场白优先温和加逗号即过，不破坏 system 槽位
	var unapprovedBodies []string
	up2 := newFakeUpstreamWithBody(t, func(authz string, body []byte) (int, string, bool) {
		s := string(body)
		unapprovedBodies = append(unapprovedBodies, s)
		if strings.Contains(s, "agent, running in") {
			sse := "data: {\"id\":\"c2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"comma_ok\"},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n"
			return 200, sse, true
		}
		return 400, `{"code":11128,"msg":"Illegal API invocation from an unapproved channel"}`, false
	})
	h2 := NewHandler(Config{Pool: testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999}), Upstream: up2, PromptMode: "passthrough"})
	recB := httptest.NewRecorder()
	h2.ServeHTTP(recB, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(reqBody)))
	if recB.Code != 200 || !strings.Contains(recB.Body.String(), "comma_ok") || len(unapprovedBodies) != 2 {
		t.Fatalf("unapproved gentle comma failed: code=%d calls=%d body=%s", recB.Code, len(unapprovedBodies), recB.Body.String())
	}

	// 验证 extError 展开与防泄露 Request/Response
	upErr := newFakeUpstream(t, func(authz string) (int, string, bool) {
		return 400, `{"code":11133,"msg":"Invalid request parameters","requestId":"req-99","extError":{"code":"invalid_tool","message":"bad enum in tools[0]","param":"tools[0].enum","Request":"SECRET_REQ","Response":"SECRET_RESP"}}`, false
	})
	hErr := NewHandler(Config{Pool: testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999}), Upstream: upErr})
	recErr := httptest.NewRecorder()
	hErr.ServeHTTP(recErr, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`)))
	if recErr.Code != 400 {
		t.Fatalf("err code=%d want 400", recErr.Code)
	}
	out := recErr.Body.String()
	if !strings.Contains(out, "bad enum in tools[0]") || !strings.Contains(out, "param tools[0].enum") {
		t.Errorf("expected enriched extError details in response: %s", out)
	}
	if strings.Contains(out, "SECRET_REQ") || strings.Contains(out, "SECRET_RESP") {
		t.Errorf("extError leaked Request/Response: %s", out)
	}
}

// newFakeUpstreamWithBody 供测试捕获发往上游的完整请求体。
func newFakeUpstreamWithBody(t *testing.T, fn func(authz string, body []byte) (int, string, bool)) *upstream.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		code, body, isSSE := fn(r.Header.Get("Authorization"), b)
		if isSSE {
			w.Header().Set("Content-Type", "text/event-stream")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c := upstream.New()
	c.HTTP = srv.Client()
	c.ChatBaseCN = srv.URL
	c.BillingBaseCN = srv.URL
	return c
}
