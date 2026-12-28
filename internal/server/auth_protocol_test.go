package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type cancelledAuthBody struct{ cancel context.CancelFunc }

func (b cancelledAuthBody) Read([]byte) (int, error) { b.cancel(); return 0, context.Canceled }
func (b cancelledAuthBody) Close() error             { return nil }

func TestAuthProtocolMixedStatus(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			name string
			http int
			body string
			want int
		}{
			{"server", 502, `{"code":12153,"msg":"Offline user session not found"}`, 502},
			{"business401", 400, `{"code":401}`, 503},
			{"business403", 400, `{"code":403}`, 403},
			{"business429", 400, `{"error":{"code":429}}`, 429},
			{"redirect", 302, "", 403},
			{"cancel", 401, "", 499},
			{"search-cancel", 0, "", 499},
			{"search-401", 401, `{"code":14017,"msg":"trial not activated"}`, 503},
			{"search-wait", 200, `{"code":"denied","msg":"retry later"}`, 503},
		} {
			t.Run(realm+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				calls := 0
				h, _ := guardedTestHandler(t, 2, func(int) (int, string, bool) { t.Fatal("unexpected transport"); return 0, "", false })
				up := h.cfg.Upstream
				up.Maintenance = h
				for _, s := range h.cfg.Pool.List() {
					if s.Realm != realm {
						h.cfg.Pool.Pause(s.UID)
					}
				}
				up.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					resp := &http.Response{StatusCode: tc.http, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}
					switch tc.name {
					case "redirect":
						resp.Header.Set("Location", "/other")
					case "cancel":
						resp.Header.Set("Retry-After", "10800")
						resp.Body = cancelledAuthBody{cancel}
					case "search-cancel":
						cancel()
						return nil, context.Canceled
					case "search-wait":
						resp.Header.Set("Retry-After", "10800")
					}
					return resp, nil
				})
				var code int
				if strings.HasPrefix(tc.name, "search-") {
					_, failure := h.runSearch(ctx, "test", 1, upstream.ChatMeta{})
					if failure == nil {
						t.Fatal("missing rejection")
					}
					code = failure.status
				} else {
					w := httptest.NewRecorder()
					r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"`+realm+`:glm-5.2","messages":[{"role":"user","content":"hello"}]}`)).WithContext(ctx)
					h.ServeHTTP(w, r)
					code = w.Code
				}
				if code != tc.want || calls != 1 {
					t.Fatalf("status=%d calls=%d", code, calls)
				}
				var fails int
				for _, s := range h.cfg.Pool.List() {
					if s.Disabled || s.UpstreamRestricted || s.InFlight != 0 {
						t.Fatal("unexpected account impact")
					}
					fails += s.ConsecutiveFails
				}
				if tc.name == "search-cancel" && fails != 0 {
					t.Fatal("cancellation was penalized")
				}
				if tc.name == "cancel" || tc.name == "search-wait" {
					events := up.AuthEvents()
					if len(events) != 1 || events[0].WaitMS < (3*time.Hour-time.Second).Milliseconds() {
						t.Fatal("upstream deadline lost")
					}
				}
			})
		}
	}
}
