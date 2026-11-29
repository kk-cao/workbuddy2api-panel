package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestRescueMemoryIsolationExpiryCapacity(t *testing.T) {
	key := func(body, realm, model, mode string) string { return rescueKey([]byte(body), realm, model, mode, "") }
	a := `{"messages":[{"role":"system","content":"A"}],"tools":[{"name":"one"}]}`
	k := key(a, "cn", "m", "passthrough")
	for _, other := range []string{
		key(strings.Replace(a, `"A"`, `"B"`, 1), "cn", "m", "passthrough"),
		key(a, "global", "m", "passthrough"),
		key(a, "cn", "other", "passthrough"),
		key(a, "cn", "m", "append"),
		key(strings.Replace(a, "one", "two", 1), "cn", "m", "passthrough"),
	} {
		if other == k {
			t.Fatal("unrelated input shared a rescue key")
		}
	}
	var m rescueMemory
	if !m.empty() {
		t.Fatal("fresh rescueMemory should be empty")
	}
	now := time.Now()
	m.remember(k, 2, now)
	if m.empty() {
		t.Fatal("rescueMemory should not be empty after remember")
	}
	if got := m.lookup(k, now); got != 2 {
		t.Fatalf("got step=%d want 2", got)
	}
	m.remember(k, 3, now.Add(29*time.Minute))
	if got := m.lookup(k, now.Add(30*time.Minute)); got != 0 {
		t.Fatal("cache hits extended raw probe deadline")
	}
	for i := 0; i < 1025; i++ {
		m.remember(fmt.Sprint(i), 1, now.Add(time.Duration(i)))
	}
	if len(m.entries) != 1024 || m.lookup("0", now) != 0 {
		t.Fatal("LRU capacity not enforced")
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.remember("race", 2, now)
				m.lookup("race", now)
				m.forget("race")
			}
		}()
	}
	wg.Wait()
}

func TestRescueLearningReplayAndInvalidation(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			var bodies []string
			blockAll := false
			up := &upstream.Client{ChatBaseCN: "https://fake.example", HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				raw, _ := io.ReadAll(r.Body)
				bodies = append(bodies, string(raw))
				var req struct {
					Messages []struct{ Role, Content string }
				}
				_ = json.Unmarshal(raw, &req)
				blocked := blockAll
				for _, m := range req.Messages {
					if m.Role == "system" && strings.Contains(m.Content, "RESCUE") {
						blocked = true
					}
				}
				if blocked {
					return &http.Response{StatusCode: 400, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"code":"11-128","msg":"blocked by security policy"}`))}, nil
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sseOK))}, nil
			})}}
			h := NewHandler(Config{Pool: testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999}), Upstream: up, PromptMode: "passthrough"})
			call := func(sys string) *httptest.ResponseRecorder {
				t.Helper()
				rec := httptest.NewRecorder()
				body := fmt.Sprintf(`{"model":"glm-5.2","stream":%t,"messages":[{"role":"system","content":%q},{"role":"user","content":"hi"}]}`, stream, sys)
				h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body)))
				return rec
			}
			// 第二句含指纹：验证 Stage 1 拆句后仍拦，Stage 2 从 baseBody 完整搬移全部两句不留残句在 system。
			const system = "Clean first sentence. RESCUE second sentence."
			if rec := call(system); rec.Code != 200 || len(bodies) != 3 {
				t.Fatalf("first code=%d calls=%d body=%s", rec.Code, len(bodies), rec.Body)
			}
			if !strings.Contains(bodies[2], "RESCUE second sentence.") {
				t.Fatalf("stage 2 should preserve full system text in user: %s", bodies[2])
			}
			learnedBody := bodies[2]
			bodies = nil
			if rec := call(system); rec.Code != 200 || len(bodies) != 1 || bodies[0] != learnedBody {
				t.Fatalf("did not replay exact successful sequence: code=%d calls=%d", rec.Code, len(bodies))
			}
			bodies = nil
			if rec := call("Unrelated single sentence"); rec.Code != 200 || len(bodies) != 1 || !strings.Contains(bodies[0], `"content":"Unrelated single sentence","role":"system"`) {
				t.Fatalf("unrelated input modified: %v", bodies)
			}
			blockAll = true
			bodies = nil
			if rec := call(system); rec.Code != 400 || len(bodies) > 3 {
				t.Fatalf("stale memory code=%d calls=%d", rec.Code, len(bodies))
			}
			if !h.rescue.empty() {
				t.Fatal("failed memory retained or upgraded")
			}
			bodies = nil
			if rec := call(system); rec.Code != 400 || len(bodies) != 4 {
				t.Fatalf("expected all four forms, code=%d calls=%d", rec.Code, len(bodies))
			}
		})
	}
}

func TestRescueStage3ClearsFingerprintMovedInStage2(t *testing.T) {
	var bodies []string
	up := &upstream.Client{ChatBaseCN: "https://fake.example", HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		if strings.Contains(string(raw), "TOXIC_FINGERPRINT") {
			return &http.Response{StatusCode: 400, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"code":"11-128","msg":"blocked by security policy"}`))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sseOK))}, nil
	})}}
	h := NewHandler(Config{Pool: testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999}), Upstream: up, PromptMode: "passthrough"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"system","content":"TOXIC_FINGERPRINT"},{"role":"user","content":"hi"}]}`)))
	if rec.Code != 200 || len(bodies) != 3 {
		t.Fatalf("want stage3 200 after 3 calls (raw -> move -> degraded), got code=%d calls=%d body=%s", rec.Code, len(bodies), rec.Body)
	}
	if strings.Contains(bodies[2], "TOXIC_FINGERPRINT") {
		t.Fatalf("stage 3 must derive from clean baseBody without stage 2 user pollution: %s", bodies[2])
	}
}

func TestRescueCrossRealmFallbackDoesNotPollutePreferredRealm(t *testing.T) {
	calls := 0
	up := &upstream.Client{
		ChatBaseCN:     "https://cn.example",
		ChatBaseGlobal: "https://global.example",
		GlobalEnabled:  true,
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{StatusCode: 400, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"code":"11-128","msg":"blocked by security policy"}`))}, nil
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sseOK))}, nil
		})},
	}
	p := testPoolWith(&auth.Auth{UID: "g1", Domain: "www.workbuddy.ai", AccessToken: "at-g1", ExpiresAt: 9999999999})
	p.SetCrossDomainFallback(true)
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough", GlobalEnabled: true})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"system","content":"S"},{"role":"user","content":"hi"}]}`)))
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if !h.rescue.empty() {
		t.Fatal("cross-realm fallback to global should not write rescue cache under preferred cn realm")
	}
}

func TestRescueBoundWithAccountFailures(t *testing.T) {
	calls := 0
	up := &upstream.Client{ChatBaseCN: "https://fake.example", HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		status, body := 400, `{"code":"11-128","msg":"blocked by security policy"}`
		if calls >= 4 {
			status, body = 500, `{"msg":"server unavailable"}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999}, &auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough", MaxRotate: 2})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[{"role":"system","content":"First sentence. Second sentence."},{"role":"user","content":"hi"}]}`)))
	if calls != 5 || rec.Code != 503 {
		t.Fatalf("calls=%d want MaxRotate+3=5; code=%d", calls, rec.Code)
	}
	if !h.rescue.empty() {
		t.Fatal("learned unsuccessful rescue")
	}
}

func TestChatNonJSONBodyRejectedLocally(t *testing.T) {
	var gotBody string
	up := &upstream.Client{ChatBaseCN: "https://fake.example", HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sseOK))}, nil
	})}}
	h := NewHandler(Config{
		Pool:     testPoolWith(&auth.Auth{UID: "j1", AccessToken: "at-j1", ExpiresAt: 9999999999}),
		Upstream: up,
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader("POST /v2/chat HTTP/1.1\nHost: example\n")))
	if rec.Code != 400 || gotBody != "" {
		t.Fatalf("code=%d gotBody=%q body=%s", rec.Code, gotBody, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"invalid_request"`) || !strings.Contains(rec.Body.String(), "POST /v2/chat") {
		t.Fatalf("unexpected error body: %s", rec.Body)
	}

	// BOM + 前后空白的合法 JSON：剥 BOM 写回后正常解析 cn: 前缀并送上游合法无 BOM JSON。
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader("\xef\xbb\xbf\n{\"model\":\"cn:glm-5.2\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}\n")))
	if rec2.Code != 200 {
		t.Fatalf("valid JSON with BOM rejected: code=%d body=%s", rec2.Code, rec2.Body)
	}
	if strings.HasPrefix(gotBody, "\xef\xbb\xbf") {
		t.Fatalf("outbound body still contains BOM: %q", gotBody)
	}
	if !strings.Contains(gotBody, `"model":"glm-5.2"`) {
		t.Fatalf("BOM broke model rewrite: %s", gotBody)
	}
}
