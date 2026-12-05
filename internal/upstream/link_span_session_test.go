package upstream

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

var (
	reHex32Lower = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reHex16Lower = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func TestSessionTraceAndParentSpanStableAcrossTurns(t *testing.T) {
	c := &Client{}
	acct := &auth.Auth{UID: "uid-session-1", AccessToken: "at"}
	meta := ChatMeta{ConversationID: "conv-session-1"}

	wantTrace := sessionTraceID(acct.UID, meta.ConversationID)
	wantParent := sessionParentSpanID(acct.UID, meta.ConversationID)
	if !reHex32Lower.MatchString(wantTrace) {
		t.Fatalf("sessionTraceID = %q, want 32 lowercase hex", wantTrace)
	}
	if !reHex16Lower.MatchString(wantParent) {
		t.Fatalf("sessionParentSpanID = %q, want 16 lowercase hex", wantParent)
	}
	if got := effectiveTraceID(acct.UID, meta); got != wantTrace {
		t.Fatalf("effectiveTraceID = %q, want %q", got, wantTrace)
	}

	seenSpans := make(map[string]bool)
	for i := 0; i < 5; i++ {
		req, err := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
		if err != nil {
			t.Fatal(err)
		}
		c.ChatHeaders(req, acct, "", meta)

		traceID := req.Header.Get("X-Trace-ID")
		b3Trace := req.Header.Get("X-B3-TraceId")
		parentSpan := req.Header.Get("X-B3-ParentSpanId")
		spanID := req.Header.Get("X-B3-SpanId")
		b3 := req.Header.Get("b3")
		tp := req.Header.Get("traceparent")

		if traceID != wantTrace || b3Trace != wantTrace {
			t.Fatalf("turn %d: trace mismatch X-Trace-ID=%q X-B3-TraceId=%q want %q", i, traceID, b3Trace, wantTrace)
		}
		if parentSpan != wantParent {
			t.Fatalf("turn %d: X-B3-ParentSpanId=%q want %q", i, parentSpan, wantParent)
		}
		if !reHex16Lower.MatchString(spanID) {
			t.Fatalf("turn %d: X-B3-SpanId=%q want 16 lowercase hex", i, spanID)
		}
		if seenSpans[spanID] {
			t.Fatalf("turn %d: X-B3-SpanId %q repeated across turns", i, spanID)
		}
		seenSpans[spanID] = true

		if wantB3 := wantTrace + "-" + spanID + "-1-" + wantParent; b3 != wantB3 {
			t.Fatalf("turn %d: b3=%q want %q", i, b3, wantB3)
		}
		if wantTP := "00-" + wantTrace + "-" + spanID + "-01"; tp != wantTP {
			t.Fatalf("turn %d: traceparent=%q want %q", i, tp, wantTP)
		}
	}

	// CacheKeyID 作为次选会话键稳定派生；同时有 ConversationID 时优先 ConversationID。
	metaCache := ChatMeta{CacheKeyID: "cache-key-1"}
	reqA, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
	reqB, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
	c.ChatHeaders(reqA, acct, "", metaCache)
	c.ChatHeaders(reqB, acct, "", metaCache)
	if reqA.Header.Get("X-Trace-ID") != reqB.Header.Get("X-Trace-ID") {
		t.Errorf("CacheKeyID fallback X-Trace-ID not stable: %q vs %q", reqA.Header.Get("X-Trace-ID"), reqB.Header.Get("X-Trace-ID"))
	}
	if reqA.Header.Get("X-B3-ParentSpanId") != reqB.Header.Get("X-B3-ParentSpanId") {
		t.Errorf("CacheKeyID fallback X-B3-ParentSpanId not stable: %q vs %q", reqA.Header.Get("X-B3-ParentSpanId"), reqB.Header.Get("X-B3-ParentSpanId"))
	}
	if reqA.Header.Get("X-B3-SpanId") == reqB.Header.Get("X-B3-SpanId") {
		t.Errorf("CacheKeyID fallback X-B3-SpanId should vary per request")
	}

	metaBoth := ChatMeta{ConversationID: meta.ConversationID, CacheKeyID: metaCache.CacheKeyID}
	if got := effectiveTraceID(acct.UID, metaBoth); got != wantTrace {
		t.Errorf("ConversationID must take precedence over CacheKeyID: got %q want %q", got, wantTrace)
	}
}

func TestSessionTraceIsolationAndEmptySessionNoCollision(t *testing.T) {
	c := &Client{}
	acct1 := &auth.Auth{UID: "uid-a", AccessToken: "at"}
	acct2 := &auth.Auth{UID: "uid-b", AccessToken: "at"}

	// 跨会话不碰撞
	t1 := sessionTraceID(acct1.UID, "conv-1")
	t2 := sessionTraceID(acct1.UID, "conv-2")
	p1 := sessionParentSpanID(acct1.UID, "conv-1")
	p2 := sessionParentSpanID(acct1.UID, "conv-2")
	if t1 == t2 || p1 == p2 {
		t.Fatalf("different sessions collided: trace=(%q,%q) parent=(%q,%q)", t1, t2, p1, p2)
	}

	// 跨账号不碰撞
	tOther := sessionTraceID(acct2.UID, "conv-1")
	pOther := sessionParentSpanID(acct2.UID, "conv-1")
	if t1 == tOther || p1 == pOther {
		t.Fatalf("different accounts collided: trace=(%q,%q) parent=(%q,%q)", t1, tOther, p1, pOther)
	}

	// 无会话键（空或纯空白）退回单轮随机，不发生跨请求碰撞
	for _, meta := range []ChatMeta{{}, {ConversationID: "   ", CacheKeyID: "\t"}} {
		req1, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
		req2, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
		c.ChatHeaders(req1, acct1, "", meta)
		c.ChatHeaders(req2, acct1, "", meta)
		if req1.Header.Get("X-Trace-ID") == req2.Header.Get("X-Trace-ID") {
			t.Errorf("empty sessionKey X-Trace-ID collided: %q", req1.Header.Get("X-Trace-ID"))
		}
		if req1.Header.Get("X-B3-ParentSpanId") == req2.Header.Get("X-B3-ParentSpanId") {
			t.Errorf("empty sessionKey X-B3-ParentSpanId collided: %q", req1.Header.Get("X-B3-ParentSpanId"))
		}
	}
}

func TestInboundTraceIDTakesPrecedence(t *testing.T) {
	c := &Client{}
	acct := &auth.Auth{UID: "uid-inbound", AccessToken: "at"}
	const inbound = "7458e488eb564b059622db42023ae293"
	meta := ChatMeta{
		ConversationID: "conv-inbound",
		TraceID:        "  " + inbound + "  ",
	}

	if got := effectiveTraceID(acct.UID, meta); got != inbound {
		t.Fatalf("effectiveTraceID = %q, want %q", got, inbound)
	}

	req1, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
	req2, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
	c.ChatHeaders(req1, acct, "", meta)
	c.ChatHeaders(req2, acct, "", meta)

	for _, req := range []*http.Request{req1, req2} {
		if req.Header.Get("X-Trace-ID") != inbound {
			t.Errorf("X-Trace-ID = %q, want %q", req.Header.Get("X-Trace-ID"), inbound)
		}
		if req.Header.Get("X-B3-TraceId") != inbound {
			t.Errorf("X-B3-TraceId = %q, want %q", req.Header.Get("X-B3-TraceId"), inbound)
		}
		if !strings.HasPrefix(req.Header.Get("traceparent"), "00-"+inbound+"-") {
			t.Errorf("traceparent = %q, want prefix 00-%s-", req.Header.Get("traceparent"), inbound)
		}
	}
	if req1.Header.Get("X-B3-ParentSpanId") != req2.Header.Get("X-B3-ParentSpanId") {
		t.Errorf("ParentSpanId should stay stable for session even with inbound TraceID")
	}
	if req1.Header.Get("X-B3-SpanId") == req2.Header.Get("X-B3-SpanId") {
		t.Errorf("SpanId should vary across requests")
	}

	// 非 hex 入站 TraceID：X-Trace-ID 原样保留，B3 沿用合法性兜底（messageID）
	reqCustom, _ := http.NewRequest(http.MethodPost, "https://example.com/v2/chat/completions", nil)
	c.ChatHeaders(reqCustom, acct, "", ChatMeta{ConversationID: "conv-inbound", TraceID: "custom-non-hex"})
	if reqCustom.Header.Get("X-Trace-ID") != "custom-non-hex" {
		t.Errorf("non-hex X-Trace-ID = %q, want custom-non-hex", reqCustom.Header.Get("X-Trace-ID"))
	}
	if reqCustom.Header.Get("X-B3-TraceId") != reqCustom.Header.Get("X-Conversation-Message-ID") {
		t.Errorf("non-hex B3 fallback = %q, want messageID %q", reqCustom.Header.Get("X-B3-TraceId"), reqCustom.Header.Get("X-Conversation-Message-ID"))
	}
}

func TestStampHistoryTrace(t *testing.T) {
	const traceID = "7458e488eb564b059622db42023ae293"

	in := []byte(`{
		"model":"glm-5.2",
		"messages":[
			{"role":"system","content":"sys"},
			{"role":"user","content":"q1"},
			{"role":"assistant","content":"a1"},
			{"role":"tool","tool_call_id":"c1","content":"r1"},
			{"role":"assistant","content":"a2","traceId":"keep-asst-trace"},
			{"role":"tool","tool_call_id":"c2","content":"r2","traceId":"keep-tool-trace","agent":"custom-agent"},
			{"role":"tool","tool_call_id":"c3","content":"r3","traceId":"keep-tool-trace-only"},
			{"role":"user","content":"q2"}
		]
	}`)

	out := stampHistoryTrace(in, traceID)
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	msgs := obj["messages"].([]any)

	// system 与 user 不被污染
	for _, idx := range []int{0, 1, 7} {
		m := msgs[idx].(map[string]any)
		if _, ok := m["traceId"]; ok {
			t.Errorf("msg[%d] (%v) must not get traceId", idx, m["role"])
		}
		if _, ok := m["agent"]; ok {
			t.Errorf("msg[%d] (%v) must not get agent", idx, m["role"])
		}
	}

	// assistant 补 traceId，不补 agent，不伪造动态字段
	asst1 := msgs[2].(map[string]any)
	if asst1["traceId"] != traceID {
		t.Errorf("asst1 traceId=%v want %q", asst1["traceId"], traceID)
	}
	for _, forbidden := range []string{"agent", "messageId", "stepSeq", "model"} {
		if _, ok := asst1[forbidden]; ok {
			t.Errorf("asst1 must not fabricate %s", forbidden)
		}
	}

	// tool 补 traceId 与 agent="cli"，不伪造动态字段
	tool1 := msgs[3].(map[string]any)
	if tool1["traceId"] != traceID || tool1["agent"] != agentCLI {
		t.Errorf("tool1 got traceId=%v agent=%v, want %q / %q", tool1["traceId"], tool1["agent"], traceID, agentCLI)
	}
	for _, forbidden := range []string{"messageId", "stepSeq", "model"} {
		if _, ok := tool1[forbidden]; ok {
			t.Errorf("tool1 must not fabricate %s", forbidden)
		}
	}

	// 已有值不覆盖
	asst2 := msgs[4].(map[string]any)
	if asst2["traceId"] != "keep-asst-trace" {
		t.Errorf("existing assistant traceId overwritten: %v", asst2["traceId"])
	}
	tool2 := msgs[5].(map[string]any)
	if tool2["traceId"] != "keep-tool-trace" || tool2["agent"] != "custom-agent" {
		t.Errorf("existing tool fields overwritten: %v", tool2)
	}
	tool3 := msgs[6].(map[string]any)
	if tool3["traceId"] != "keep-tool-trace-only" || tool3["agent"] != agentCLI {
		t.Errorf("tool3 partial stamp mismatch: %v", tool3)
	}

	// 无变更时原样返回原切片（不重序列化）
	noChangeCases := [][]byte{
		[]byte(`{ "messages" : [ {"role":"system","content":"s"}, {"role":"user","content":"u"} ] }`),
		[]byte(`{ "messages" : [ {"role":"assistant","traceId":"t1"}, {"role":"tool","traceId":"t2","agent":"cli"} ] }`),
		[]byte(`not-json`),
		nil,
	}
	for i, tc := range noChangeCases {
		got := stampHistoryTrace(tc, traceID)
		if !bytes.Equal(got, tc) {
			t.Errorf("noChange case %d modified bytes:\ngot:  %q\nwant: %q", i, got, tc)
		}
	}
	if got := stampHistoryTrace(in, ""); !bytes.Equal(got, in) {
		t.Errorf("empty traceID should return input unchanged")
	}
	if got := stampHistoryTrace(in, "   "); !bytes.Equal(got, in) {
		t.Errorf("blank traceID should return input unchanged")
	}
}
