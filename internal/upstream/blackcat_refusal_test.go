package upstream

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestNightChatRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"auth", 401, "denied"}, {"forbidden", 403, "forbidden"}, {"rate", 429, "wait"},
		{"stream-auth", 200, "data: {\"error\":{\"code\":401,\"msg\":\"unauthorized\"}}\n\n"},
		{"stream-rate", 200, "data: {\"error\":{\"code\":429,\"message\":\"too many requests\"}}\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.Path)
				status := tc.status
				if len(paths) > 1 {
					status = 403
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			c := &Client{HTTP: client, ChatHTTP: client, ChatBaseCN: "http://127.0.0.1"}
			count, err := c.RunNightChats(&auth.Auth{UID: "synthetic", AccessToken: "fake"}, 2)
			if count != 0 || len(paths) != 1 || (!IsAuthRejected(err) && !MaintenanceStopped(err)) {
				t.Fatalf("paths=%v count=%d err=%v", paths, count, err)
			}
		})
	}
}
