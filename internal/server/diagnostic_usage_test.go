package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
)

func TestDiagnosticUsageThroughGateway(t *testing.T) {
	for _, tc := range []struct {
		name, usage       string
		billed            int
		credit            float64
		priced, hit, miss int64
	}{
		{"missing_credit", `{"total_tokens":1000}`, 0, 0, 0, 0, 0},
		{"null_credit", `{"total_tokens":1000,"credit":null}`, 0, 0, 0, 0, 0},
		{"free", `{"total_tokens":1000,"credit":0}`, 1, 0, 1000, 0, 0},
		{"no_tokens", `{"credit":2}`, 1, 2, 0, 0, 0},
		{"incomplete", `{"credit":2,"completion_tokens":10}`, 1, 2, 0, 0, 0},
		{"both_counts", `{"prompt_tokens":990,"completion_tokens":10,"credit":2}`, 1, 2, 1000, 0, 0},
		{"nested", `{"prompt_tokens":1000,"prompt_tokens_details":{"cached_tokens":900}}`, 0, 0, 0, 900, 100},
		{"conflicting", `{"prompt_tokens":1000,"prompt_cache_hit_tokens":0,"cache_read_input_tokens":500,"prompt_tokens_details":{"cached_tokens":800}}`, 0, 0, 0, 800, 200},
		{"explicit_zero", `{"prompt_tokens":1000,"prompt_cache_hit_tokens":0}`, 0, 0, 0, 0, 1000},
		{"absent", `{"prompt_tokens":1000}`, 0, 0, 0, 0, 0},
		{"input_alias", `{"prompt_tokens":1000,"input_tokens_details":{"cached_tokens":750}}`, 0, 0, 0, 750, 250},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", tc.name, stream), func(t *testing.T) {
				sse := strings.Replace(sseOK, `{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}`, tc.usage, 1)
				up := newFakeUpstream(t, func(string) (int, string, bool) { return 200, sse, true })
				p := testPoolWith(&auth.Auth{UID: "a", AccessToken: "test", ExpiresAt: 9999999999})
				defer p.Close()
				r := reqlog.New(reqlog.Config{})
				defer r.Close()
				h := NewHandler(Config{Pool: p, Upstream: up, RequestLog: r})
				req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"glm-5.2","stream":%t,"messages":[{"role":"user","content":"test"}]}`, stream)))
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				g := r.Diagnostics(time.Hour).Totals
				if rec.Code != 200 || g.Requests != 1 || g.Failures != 0 || g.CreditSamples != tc.billed || g.Credits != tc.credit || g.PricedTokens != tc.priced || g.HitTokens != tc.hit || g.MissTokens != tc.miss {
					t.Fatalf("status %d, totals %+v", rec.Code, g)
				}
			})
		}
	}
}
