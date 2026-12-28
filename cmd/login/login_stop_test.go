package main

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

func TestLoginPollStop(t *testing.T) {
	for _, stage := range []int{1, 2} {
		for _, tc := range []struct {
			name       string
			status     int
			body, wait string
			terminal   bool
		}{
			{"unauthorized", 401, "secret-body", "900", true},
			{"forbidden", 403, "secret-body", "", true},
			{"limited", 429, "secret-body", "", true},
			{"redirect", 307, "secret-body", "", true},
			{"business", 200, `{"code":"401","msg":"secret-body"}`, "", true},
			{"restricted", 200, `{"code":11140,"msg":"secret-body"}`, "", true},
			{"nested", 200, `{"data":{"error":{"code":403}}}`, "", true},
			{"policy", 200, `{"code":11217,"error":{"retry_policy":{"retry":false}}}`, "", true},
			{"explicit", 200, `{"code":11217,"data":{"retry_policy":{"retry":false}}}`, "120", true},
			{"header", 200, `{"code":12151}`, "stop", true},
			{"limitedWait", 429, "secret-body", "120", false},
			{"wait", 503, "secret-body", "120", false},
			{"pendingWait", 200, `{"code":11217,"msg":"secret-body","retry_after":120}`, "", false},
		} {
			t.Run(fmt.Sprintf("%d/%s", stage, tc.name), func(t *testing.T) {
				calls := 0

				path := filepath.Join(t.TempDir(), "state.json")
				fixtureState(t, path, loginsite.For("cn"), time.Now())
				client := &http.Client{Transport: loginTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					body, status, h := tc.body, tc.status, http.Header{}
					if stage == 2 && strings.HasSuffix(r.URL.Path, "/token") {
						body, status = `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600}}`, 200
					} else if status == 307 {
						h.Set("Location", "/secret-redirect")
					} else if tc.wait == "stop" {
						h.Set("X-Should-Retry", "false")
					} else if tc.wait != "" {
						h.Set("Retry-After", tc.wait)
					}
					return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				for i := 0; i < 2; i++ {
					failed, msg := captureLogin(t, func() { runPoll(loginsite.For("cn"), path, client, io.Discard) })
					if !failed || strings.Contains(msg, "secret") || !tc.terminal && (stage == 1 || i == 0) && !strings.Contains(msg, "retry_at") {
						t.Error("unexpected diagnostic")
					}
				}
				if calls != stage {
					t.Errorf("calls=%d want %d", calls, stage)
				}
			})
		}
	}
}
