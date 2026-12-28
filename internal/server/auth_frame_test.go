package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAuthErrorFramesStop(t *testing.T) {
	for _, region := range []string{"cn", "global"} {
		for _, stream := range []bool{false, true} {
			for _, tc := range []struct {
				code, status int
				disabled     bool
			}{
				{401, 503, false}, {12153, 503, true}, {403, 403, false}, {429, 429, false},
			} {
				t.Run(fmt.Sprintf("%s/%t/%d", region, stream, tc.code), func(t *testing.T) {
					h, calls := guardedTestHandler(t, 2, func(int) (int, string, bool) {
						return http.StatusOK, fmt.Sprintf("data: {\"error\":{\"code\":%d,\"message\":\"secret-should-stay-local\"}}\n\ndata: [DONE]\n\n", tc.code), true
					})
					w := protectedChat(h, region+":glm-5.2", "same-frame", stream, "")
					if w.Header().Get("X-Should-Retry") != "false" || !stream && w.Code != tc.status {
						t.Errorf("status=%d retry=%q", w.Code, w.Header().Get("X-Should-Retry"))
					}
					if (tc.code == 401 || tc.code == 12153) && strings.Contains(w.Body.String(), "secret-should-stay-local") {
						t.Error("leaked auth frame")
					}
					_ = protectedChat(h, region+":glm-5.2", "same-frame", stream, "")
					if calls.Load() != 1 {
						t.Fatalf("replayed auth error: %d", calls.Load())
					}
					var disabled, paused int
					for _, st := range h.cfg.Pool.List() {
						if st.Disabled {
							disabled++
						}
						if st.CoolKind == "auth" && st.ConsecutiveFails == 1 {
							paused++
						}
					}
					if tc.disabled != (disabled == 1) || tc.code == 401 && paused != 1 {
						t.Fatalf("disabled=%d auth=%d", disabled, paused)
					}
				})
			}
		}
	}
}
