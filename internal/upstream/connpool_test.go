package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// newLocalPoolTestClient 构造连接本地 httptest.Server 的 Client（保留真实 *http.Transport，便于测 TCP 连接复用与隔离）。
func newLocalPoolTestClient(srv *httptest.Server) *Client {
	c := New()
	c.ChatBaseCN = srv.URL
	c.BillingBaseCN = srv.URL
	c.ChatBaseGlobal = srv.URL
	c.BillingBaseGlobal = srv.URL
	// 禁用环境代理，避免宿主机 HTTP_PROXY 干扰回环测试。
	c.SetProxy(nil)
	return c
}

func TestConnPoolSameAccountReusesAndDifferentAccountsIsolateTCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: {\"remote\":%q}\n\n", r.RemoteAddr)
		case "/v2/billing/meter/get-user-resource":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"PackageName":%q,"CapacityRemain":10,"CapacitySize":10}]}}}}`, r.RemoteAddr)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()

	readRemoteFromChat := func(a *auth.Auth) string {
		t.Helper()
		rc, status, _, err := c.ChatStream(a, []byte(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}]}`), "", ChatMeta{})
		if err != nil || status != http.StatusOK {
			t.Fatalf("ChatStream(%s): status=%d err=%v", authUID(a), status, err)
		}
		raw, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			t.Fatalf("read chat body: %v", rerr)
		}
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(raw)), "data:"))
		var payload struct {
			Remote string `json:"remote"`
		}
		if err := json.Unmarshal([]byte(line), &payload); err != nil || payload.Remote == "" {
			t.Fatalf("parse remote addr from %q: %v", string(raw), err)
		}
		return payload.Remote
	}

	acctA := &auth.Auth{UID: "u-alpha", AccessToken: "at-a"}
	acctB := &auth.Auth{UID: "u-beta", AccessToken: "at-b"}

	chatA1 := readRemoteFromChat(acctA)
	chatA2 := readRemoteFromChat(acctA)
	if chatA1 != chatA2 {
		t.Fatalf("同账号 ChatStream 应复用同一 TCP 连接: first=%s second=%s", chatA1, chatA2)
	}

	chatB1 := readRemoteFromChat(acctB)
	chatB2 := readRemoteFromChat(acctB)
	if chatB1 != chatB2 {
		t.Fatalf("同账号 ChatStream 应复用同一 TCP 连接: first=%s second=%s", chatB1, chatB2)
	}
	if chatA1 == chatB1 {
		t.Fatalf("不同账号绝不能复用同一 TCP 连接: acctA=%s acctB=%s", chatA1, chatB1)
	}

	// 短 RPC（doJSON）路径同样按账号隔离并同账号复用。
	readRemoteFromRPC := func(a *auth.Auth) string {
		t.Helper()
		packs, _, _, err := c.CreditPackages(a)
		if err != nil || len(packs) == 0 {
			t.Fatalf("CreditPackages(%s): packs=%v err=%v", authUID(a), packs, err)
		}
		return packs[0].Name
	}

	rpcA1 := readRemoteFromRPC(acctA)
	rpcA2 := readRemoteFromRPC(acctA)
	if rpcA1 != rpcA2 {
		t.Fatalf("同账号 RPC 应复用同一 TCP 连接: first=%s second=%s", rpcA1, rpcA2)
	}
	rpcB1 := readRemoteFromRPC(acctB)
	rpcB2 := readRemoteFromRPC(acctB)
	if rpcB1 != rpcB2 {
		t.Fatalf("同账号 RPC 应复用同一 TCP 连接: first=%s second=%s", rpcB1, rpcB2)
	}
	if rpcA1 == rpcB1 {
		t.Fatalf("不同账号 RPC 绝不能复用同一 TCP 连接: acctA=%s acctB=%s", rpcA1, rpcB1)
	}
}

func TestConnPoolSearchIsolatesAccountsTCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != searchPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"query":"q","provider":%q,"results":[]}`, r.RemoteAddr)
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()

	searchRemote := func(a *auth.Auth) string {
		t.Helper()
		out, err := c.Search(context.Background(), a, "hello", 5, ChatMeta{})
		if err != nil || out == nil || out.Provider == "" {
			t.Fatalf("Search(%s): out=%+v err=%v", authUID(a), out, err)
		}
		return out.Provider
	}

	acctA := &auth.Auth{UID: "u-search-a", AccessToken: "at-a"}
	acctB := &auth.Auth{UID: "u-search-b", AccessToken: "at-b"}

	sA1 := searchRemote(acctA)
	sA2 := searchRemote(acctA)
	if sA1 != sA2 {
		t.Fatalf("同账号 Search 应复用同一 TCP 连接: %s vs %s", sA1, sA2)
	}
	sB1 := searchRemote(acctB)
	sB2 := searchRemote(acctB)
	if sB1 != sB2 {
		t.Fatalf("同账号 Search 应复用同一 TCP 连接: %s vs %s", sB1, sB2)
	}
	if sA1 == sB1 {
		t.Fatalf("不同账号 Search 绝不能复用同一 TCP 连接: acctA=%s acctB=%s", sA1, sB1)
	}
}

func TestConnPoolEmptyUIDFallsBackToDefaultSlotWithoutCollision(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "%s", r.RemoteAddr)
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()

	call := func(a *auth.Auth) string {
		t.Helper()
		rc, status, _, err := c.ChatStream(a, []byte(`{"model":"m"}`), "", ChatMeta{})
		if err != nil || status != http.StatusOK {
			t.Fatalf("ChatStream: status=%d err=%v", status, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		return string(b)
	}

	def1 := call(&auth.Auth{UID: "", AccessToken: "at"})
	def2 := call(nil)
	if def1 != def2 {
		t.Fatalf("空 UID 与 nil auth 应共用 default 槽位复用 TCP: %s vs %s", def1, def2)
	}
	literalDefault := call(&auth.Auth{UID: "_default", AccessToken: "at"})
	if literalDefault == def1 {
		t.Fatalf("真实 UID \"_default\" 不得与空 UID default 槽位碰撞: %s", literalDefault)
	}
}

func TestConnPoolPreservesCustomRoundTripper(t *testing.T) {
	var httpHits, chatHits atomic.Int32
	c := New()
	c.HTTP.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		httpHits.Add(1)
		return jsonResp(200, `{"code":0,"data":{"Response":{"Data":{"Accounts":[]}}}}`), nil
	})
	c.ChatHTTP.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		chatHits.Add(1)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: [DONE]\n\n")),
		}, nil
	})

	a := &auth.Auth{UID: "u-custom", AccessToken: "at"}
	if _, _, _, err := c.CreditPackages(a); err != nil {
		t.Fatalf("CreditPackages custom rt: %v", err)
	}
	rc, status, _, err := c.ChatStream(a, []byte(`{"model":"m"}`), "", ChatMeta{})
	if err != nil || status != 200 {
		t.Fatalf("ChatStream custom rt: status=%d err=%v", status, err)
	}
	_ = rc.Close()

	if httpHits.Load() != 1 || chatHits.Load() != 1 {
		t.Fatalf("自定义 RoundTripper 未命中: http=%d chat=%d", httpHits.Load(), chatHits.Load())
	}
	if got := c.connPool.slotCount(); got != 0 {
		t.Fatalf("非 *http.Transport 不应创建派生池槽位，got=%d", got)
	}
}

func TestConnPoolRebuildSetProxyCloseIdleAndEviction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "%s", r.RemoteAddr)
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()

	call := func(uid string) string {
		t.Helper()
		rc, status, _, err := c.ChatStream(&auth.Auth{UID: uid, AccessToken: "at"}, []byte(`{"model":"m"}`), "", ChatMeta{})
		if err != nil || status != 200 {
			t.Fatalf("ChatStream(%s): status=%d err=%v", uid, status, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		return string(b)
	}

	// 1) CloseIdleConnections 后应重建新 TCP 连接。
	addr1 := call("u1")
	c.CloseIdleConnections()
	addr2 := call("u1")
	if addr1 == addr2 {
		t.Fatalf("CloseIdleConnections 后不应复用旧 TCP 连接: %s", addr1)
	}

	// 2) rebuildTLSDialer / SetTLSFingerprint 应清空并失效重建派生池。
	if err := c.SetTLSFingerprint(TLSFingerprintGo); err != nil {
		t.Fatalf("SetTLSFingerprint: %v", err)
	}
	if got := c.connPool.slotCount(); got != 0 {
		t.Fatalf("rebuildTLSDialer 后派生池应已清空，got=%d", got)
	}
	addr3 := call("u1")
	if addr3 == addr2 {
		t.Fatalf("rebuildTLSDialer 后不应复用旧连接: %s", addr3)
	}

	// 3) SetProxy 应同步重建失效派生池并生效新代理函数。
	var proxyCalls atomic.Int32
	c.SetProxy(func(r *http.Request) (*url.URL, error) {
		proxyCalls.Add(1)
		return nil, nil // 直连，但可观测到派生池使用了新 Proxy 函数
	})
	if got := c.connPool.slotCount(); got != 0 {
		t.Fatalf("SetProxy 后派生池应已清空，got=%d", got)
	}
	addr4 := call("u1")
	if addr4 == addr3 {
		t.Fatalf("SetProxy 后不应复用旧连接: %s", addr4)
	}
	if proxyCalls.Load() == 0 {
		t.Fatal("SetProxy 注入的代理函数未被新派生池调用")
	}

	// 4) 槽位上限淘汰：限制 maxSlots=3，写入 6 个账号后槽位数恒 <= 3。
	c.SetProxy(nil)
	c.connPool.maxSlots = 3
	for i := 0; i < 6; i++ {
		_ = call(fmt.Sprintf("evict-%d", i))
	}
	if got := c.connPool.slotCount(); got > 3 {
		t.Fatalf("派生池槽位数=%d 超过上限 3", got)
	}
}

func TestConnPoolDetectsBaseTransportReplacement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "%s", r.RemoteAddr)
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()

	a := &auth.Auth{UID: "u-swap", AccessToken: "at"}
	call := func() string {
		t.Helper()
		rc, status, _, err := c.ChatStream(a, []byte(`{"model":"m"}`), "", ChatMeta{})
		if err != nil || status != 200 {
			t.Fatalf("ChatStream: status=%d err=%v", status, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		return string(b)
	}

	addr1 := call()
	// 外部替换为全新 *http.Transport 实例，必须感知并重派生。
	fresh := newTransport()
	fresh.Proxy = nil
	c.ChatHTTP.Transport = fresh
	addr2 := call()
	if addr1 == addr2 {
		t.Fatalf("替换基础 *http.Transport 后不应复用旧派生连接: %s", addr1)
	}
}

func TestConnPoolConcurrentSafety(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: ok\n\n"))
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()
	c.connPool.maxSlots = 4

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			a := &auth.Auth{UID: fmt.Sprintf("u-%d", id%6), AccessToken: "at"}
			for i := 0; i < 6; i++ {
				rc, status, _, err := c.ChatStream(a, []byte(`{"model":"glm-5.2"}`), "", ChatMeta{})
				if err == nil && status == 200 {
					_, _ = io.Copy(io.Discard, rc)
					_ = rc.Close()
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			c.SetProxy(nil)
			c.rebuildTLSDialer()
			c.CloseIdleConnections()
			c.SetHeaderPolicy(5*time.Second, map[string]time.Duration{"glm-5.2": 10 * time.Second})
			_ = c.HeaderTimeoutFor("cn", "glm-5.2")
		}
	}()
	wg.Wait()
}

func TestHeaderTimeoutForPriorityAndFallback(t *testing.T) {
	var nilClient *Client
	if got := nilClient.HeaderTimeoutFor("cn", "m"); got != responseHeaderTimeout {
		t.Fatalf("nil client fallback=%v want %v", got, responseHeaderTimeout)
	}

	c := New()
	if got := c.HeaderTimeoutFor("cn", "glm-5.2"); got != responseHeaderTimeout {
		t.Fatalf("default fallback=%v want %v", got, responseHeaderTimeout)
	}

	// 向后兼容：直接设 HeaderTimeout 字段。
	c.HeaderTimeout = 45 * time.Second
	if got := c.HeaderTimeoutFor("cn", "glm-5.2"); got != 45*time.Second {
		t.Fatalf("HeaderTimeout field=%v want 45s", got)
	}

	// SetHeaderPolicy 优先级：realm:model > 裸名 > 默认 HeaderTimeout > responseHeaderTimeout。
	c.SetHeaderPolicy(30*time.Second, map[string]time.Duration{
		"DeepSeek-R1":           180 * time.Second,
		"GLOBAL:DeepSeek-R1":    240 * time.Second,
		"cn:glm-5.2":            90 * time.Second,
		"ignored-zero":          0,
		"ignored-negative":      -5 * time.Second,
		"bad:":                  10 * time.Second,
		":bad":                  10 * time.Second,
		"   ":                   10 * time.Second,
	})
	if c.HeaderTimeout != 30*time.Second {
		t.Fatalf("SetHeaderPolicy 未同步 HeaderTimeout=%v want 30s", c.HeaderTimeout)
	}

	cases := []struct {
		realm, model string
		want         time.Duration
	}{
		{"global", "deepseek-r1", 240 * time.Second},
		{"GLOBAL", "DEEPSEEK-R1", 240 * time.Second},
		{"", "global:deepseek-r1", 240 * time.Second},
		{"cn", "deepseek-r1", 180 * time.Second},
		{"", "deepseek-r1", 180 * time.Second},
		{"cn", "glm-5.2", 90 * time.Second},
		{"", "cn:glm-5.2", 90 * time.Second},
		{"global", "glm-5.2", 30 * time.Second}, // 只配了 cn:glm-5.2，global 回落默认
		{"cn", "unknown-model", 30 * time.Second},
		{"cn", "ignored-zero", 30 * time.Second},
	}
	for _, tc := range cases {
		if got := c.HeaderTimeoutFor(tc.realm, tc.model); got != tc.want {
			t.Errorf("HeaderTimeoutFor(%q, %q)=%v want %v", tc.realm, tc.model, got, tc.want)
		}
	}

	// 恒返回正值。
	c.HeaderTimeout = 0
	c.SetHeaderPolicy(0, nil)
	if got := c.HeaderTimeoutFor("cn", "any"); got <= 0 || got != responseHeaderTimeout {
		t.Fatalf("zero policy fallback=%v want %v", got, responseHeaderTimeout)
	}
}

func TestChatStreamPerModelHeaderTimeoutEnforcement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body.Model {
		case "fast-timeout":
			// 响应头延迟 300ms，触发 80ms 首字节超时。
			select {
			case <-time.After(300 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusOK)
		case "slow-model":
			// 响应头延迟 180ms，超过默认 80ms，但低于该模型 500ms 配置。
			select {
			case <-time.After(180 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: slow-ok\n\n"))
		case "stream-after-header":
			// 15ms 内即发响应头，后续流耗时 200ms（大于 80ms 首字节超时），必须不被截断。
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-time.After(200 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("data: stream-done\n\n"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c := newLocalPoolTestClient(srv)
	defer c.CloseIdleConnections()
	c.SetHeaderPolicy(80*time.Millisecond, map[string]time.Duration{
		"global:slow-model":   500 * time.Millisecond,
		"stream-after-header": 80 * time.Millisecond,
	})

	cnAuth := &auth.Auth{UID: "u-cn", AccessToken: "at"}
	globalAuth, err := auth.Parse([]byte(`{"uid":"u-gl","accessToken":"at","realm":"global","domain":"www.workbuddy.ai"}`))
	if err != nil {
		t.Fatalf("parse global auth: %v", err)
	}

	// 并发运行三条请求，验证按模型首字节超时互不干扰：
	// 1) fast-timeout 超时失败（DeadlineExceeded）
	// 2) global:slow-model 不被默认 80ms 误杀，成功返回
	// 3) stream-after-header 拿头后流式读耗时超 80ms，不被首字节超时截断
	var (
		wg            sync.WaitGroup
		errFast       error
		slowBody      string
		errSlow       error
		streamBody    string
		errStreamRead error
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		rc, _, _, err := c.ChatStreamContext(context.Background(), cnAuth, []byte(`{"model":"fast-timeout"}`), "", ChatMeta{})
		if rc != nil {
			_ = rc.Close()
		}
		errFast = err
	}()
	go func() {
		defer wg.Done()
		rc, status, _, err := c.ChatStreamContext(context.Background(), globalAuth, []byte(`{"model":"slow-model"}`), "", ChatMeta{})
		if err != nil {
			errSlow = err
			return
		}
		if status != 200 {
			errSlow = fmt.Errorf("status=%d", status)
			_ = rc.Close()
			return
		}
		b, rerr := io.ReadAll(rc)
		_ = rc.Close()
		slowBody, errSlow = string(b), rerr
	}()
	go func() {
		defer wg.Done()
		rc, status, _, err := c.ChatStreamContext(context.Background(), cnAuth, []byte(`{"model":"stream-after-header"}`), "", ChatMeta{})
		if err != nil {
			errStreamRead = err
			return
		}
		if status != 200 {
			errStreamRead = fmt.Errorf("status=%d", status)
			_ = rc.Close()
			return
		}
		b, rerr := io.ReadAll(rc)
		_ = rc.Close()
		streamBody, errStreamRead = string(b), rerr
	}()
	wg.Wait()

	if errFast == nil || !errors.Is(errFast, context.DeadlineExceeded) {
		t.Fatalf("fast-timeout 应触发首字节超时(DeadlineExceeded)，got=%v", errFast)
	}
	if errSlow != nil || !strings.Contains(slowBody, "slow-ok") {
		t.Fatalf("global:slow-model 应按模型 500ms 成功返回，err=%v body=%q", errSlow, slowBody)
	}
	if errStreamRead != nil || !strings.Contains(streamBody, "stream-done") {
		t.Fatalf("拿到响应头后的流式读取不应被首字节超时截断，err=%v body=%q", errStreamRead, streamBody)
	}
}

func TestChatStreamTraceContractWiring(t *testing.T) {
	var (
		gotHeaderTrace string
		gotBody        []byte
	)
	c := New()
	c.ChatHTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		gotHeaderTrace = r.Header.Get("X-Trace-ID")
		gotBody, _ = io.ReadAll(r.Body)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: [DONE]\n\n")),
		}, nil
	})}

	// 即使无会话键（单轮随机 trace），HTTP 头 X-Trace-ID 与 body 历史消息 traceId 也必须严格一致。
	inBody := []byte(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"echo","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"res"}]}`)
	rc, status, _, err := c.ChatStreamContext(context.Background(), &auth.Auth{UID: "u-trace", AccessToken: "at"}, inBody, "", ChatMeta{})
	if err != nil || status != 200 {
		t.Fatalf("ChatStreamContext: status=%d err=%v", status, err)
	}
	_ = rc.Close()

	if gotHeaderTrace == "" {
		t.Fatal("X-Trace-ID 头不应为空")
	}
	var parsed struct {
		Messages []map[string]any `json:"messages"`
	}
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatalf("unmarshal sent body: %v", err)
	}
	if len(parsed.Messages) != 3 {
		t.Fatalf("messages len=%d want 3", len(parsed.Messages))
	}
	if got := parsed.Messages[1]["traceId"]; got != gotHeaderTrace {
		t.Fatalf("assistant traceId=%v want header X-Trace-ID %q", got, gotHeaderTrace)
	}
	if got := parsed.Messages[2]["traceId"]; got != gotHeaderTrace {
		t.Fatalf("tool traceId=%v want header X-Trace-ID %q", got, gotHeaderTrace)
	}
	if got := parsed.Messages[2]["agent"]; got != "cli" {
		t.Fatalf("tool agent=%v want cli", got)
	}
	if _, has := parsed.Messages[0]["traceId"]; has {
		t.Fatalf("user 消息不应被注入 traceId: %v", parsed.Messages[0])
	}
}
