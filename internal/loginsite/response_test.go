package loginsite

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestResponsePolicy(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		headers http.Header
		fatal   bool
		wait    time.Duration
	}{
		{"success", 200, `{"code":0,"data":{"uid":"ok","metadata":{"retry":false}}}`, nil, false, 0},
		{"pending", 200, `{"code":"11217","msg":"secret"}`, nil, false, 0},
		{"denied", 200, `{"error":"access_denied","msg":"secret"}`, nil, true, 0},
		{"restriction", 200, `{"code":11140}`, nil, true, 0},
		{"nested", 200, `{"code":12151,"data":{"retry_policy":{"retry":" false ","retry_after":"12.5"}}}`, nil, true, 12500 * time.Millisecond},
		{"longest", 429, `{"retry_policy":{"retry_after":120}}`, http.Header{"Retry-After": {"1"}, "Retry-After-Ms": {"1250"}}, false, 120 * time.Second},
		{"nestedError", 200, `{"error":{"error":{"data":{"retry_policy":{"retry":false,"retry_after":"4"}}}}}`, nil, true, 4 * time.Second},
		{"long", 503, "secret", http.Header{"Retry-After": {"10800"}}, false, 3 * time.Hour},
		{"ms", 429, "", http.Header{"Retry-After-Ms": {"1250"}}, false, 1250 * time.Millisecond},
		{"date", 429, "", http.Header{"Retry-After": {now.Add(time.Minute).Format(http.TimeFormat)}}, false, time.Minute},
		{"forbid", 503, "secret", http.Header{"X-Should-Retry": {"false"}}, true, 0},
		{"expired", 429, "", http.Header{"Retry-After": {now.Add(-time.Second).Format(http.TimeFormat)}}, true, 0},
		{"overflow", 429, "", http.Header{"Retry-After": {"9999999999999999999999"}}, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := decodeResponse(tc.status, tc.headers, []byte(tc.body), now)
			if tc.name == "success" {
				if err != nil || !strings.Contains(string(data), "ok") {
					t.Fatal("lost successful response")
				}
				return
			}
			var failure *ResponseError
			if !errors.As(err, &failure) || failure.Fatal != tc.fatal || data != nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("unexpected policy %+v", failure)
			}
			if tc.wait == 0 && !failure.RetryAt.IsZero() || tc.wait > 0 && !failure.RetryAt.Equal(now.Add(tc.wait)) {
				t.Fatalf("deadline %v want wait %v", failure.RetryAt, tc.wait)
			}
		})
	}
}
