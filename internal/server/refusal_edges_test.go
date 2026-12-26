package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestNestedOperationWaitAndStop(t *testing.T) {
	for _, global := range []bool{false, true} {
		for _, op := range []string{upstream.OpRefresh, upstream.OpSearch} {
			for _, tc := range []struct {
				name, body string
				wantWait   bool
			}{
				{"seconds", `{"code":0,"data":{"error":{"code":429,"retry_after":7200}}}`, true},
				{"no retry", `{"code":0,"data":{"error":{"code":503,"retry_policy":{"retry":false}}}}`, false},
			} {
				t.Run(fmt.Sprintf("%t/%s/%s", global, op, tc.name), func(t *testing.T) {
					var hits atomic.Int32
					h, _, a := maintenanceFixture(t, global, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, tc.body) })
					if op == upstream.OpRefresh {
						a.ExpiresAt = time.Now().Unix() + 10
					}
					for i := 0; i < 2; i++ {
						if op == upstream.OpSearch {
							doMessages(t, h, "", messagesBody("Perform a web search for the query: sample", true))
						} else {
							protectedChat(h, a.Realm()+":glm-5.2", fmt.Sprint(i), false, "")
						}
					}
					if got := h.OperationWait(a, op); hits.Load() != 1 || got <= 0 || tc.wantWait && got < 119*time.Minute {
						t.Fatalf("calls=%d wait=%v", hits.Load(), got)
					}
				})
			}
		}
	}
}

func TestFormattedPermission403(t *testing.T) {
	for _, body := range []string{`{"code" : 403, "msg" : "not eligible"}`, `{ "error": { "code" : "403", "message" : "not eligible" } }`} {
		h, _, a := maintenanceFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(403)
			fmt.Fprint(w, body)
		})
		_, _ = h.cfg.Upstream.ClaimGift(a)
		if !h.AllowMaintenance(a) || h.OperationWait(a, "gift") <= 0 {
			t.Fatal("formatted business 403 was not isolated")
		}
	}
}

func TestChangedLongToolWithSameByteCounts(t *testing.T) {
	old := "abab" + strings.Repeat("x", 2400)
	arg := fmt.Sprintf(`{"x":%q,"y":1}`, old)
	next := strings.Replace(arg, "abab", "baba", 1)
	history := fmt.Sprintf(`,{"role":"assistant","tool_calls":[{"id":"same","type":"function","function":{"name":"test","arguments":%q}}]},{"role":"tool","tool_call_id":"same","content":"done"}`, arg)
	var wire strings.Builder
	for i := 0; i < len(next); i++ {
		fields := ""
		if i == 0 {
			fields = `"id":"same","type":"function",`
		}
		fmt.Fprintf(&wire, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{%s"index":0,"function":{"name":"test","arguments":%q}}]}}]}`+"\n\n", fields, next[i:i+1])
	}
	wire.WriteString(`data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"total_tokens":5}}` + "\n\ndata: [DONE]\n\n")
	for _, realm := range []string{"cn", "global"} {
		h, _ := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, wire.String(), true })
		rec := protectedChat(h, realm+":glm-5.2", "", true, history)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"same"`) || strings.Contains(rec.Body.String(), "tool_review_limit") {
			t.Fatalf("%s changed long call lost: status=%d", realm, rec.Code)
		}
	}
}
