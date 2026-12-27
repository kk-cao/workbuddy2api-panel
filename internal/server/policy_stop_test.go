package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestPolicyStopAcrossRegionsAndModes(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, stream := range []bool{true, false} {
			for _, result := range []struct {
				status int
				body   string
			}{
				{400, `{"code":"11-128","msg":"blocked by security policy"}`},
				{400, `{"code":11128,"msg":"Illegal API invocation from an unapproved channel"}`},
				{400, `{"code":11128,"msg":"request illegal"}`},
				{500, `{"retry":false}`},
				{500, `{"data":{"error":{"retry":"FALSE"}}}`},
				{500, `{"retry_policy":{"retry":false}}`},
			} {
				h, n := guardedTestHandler(t, 3, func(int) (int, string, bool) { return result.status, result.body, false })
				for _, mode := range []string{"passthrough", "append", "custom"} {
					h.cfg.PromptMode = mode
					h.cfg.PromptText = "Check the request."
					for attempt := 0; attempt < 2; attempt++ {
						req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"%s:glm-5.2","stream":%t,"messages":[{"role":"system","content":"Be concise. Be precise."},{"role":"user","content":"hello"}]}`, realm, stream)))
						req.Header.Set("Idempotency-Key", mode)
						w := httptest.NewRecorder()
						before := n.Load()
						h.ServeHTTP(w, req)
						if w.Code != result.status || n.Load()-before != int32(1-attempt) || w.Header().Get("X-Should-Retry") != "false" {
							t.Fatalf("%s %s: %s attempt=%d calls=%d status=%d header=%v", realm, mode, result.body, attempt, n.Load()-before, w.Code, w.Header())
						}
					}
				}
			}
		}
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
