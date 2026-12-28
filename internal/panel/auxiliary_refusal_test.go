package panel

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/server"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestAuxiliaryChatRefusal(t *testing.T) {
	old := reportGap
	reportGap = 0
	defer func() { reportGap = old }()
	const denied = `{"error":{"code":11140,"message":"request illegal private-marker"}}`
	const start = "data: " + `{"id":"0123456789abcdef0123456789abcdef","choices":[{"delta":{"content":"ok"}}]}` + "\n\n"
	for _, mode := range []string{"model", "expert", "night"} {
		for _, tc := range []struct {
			name, body string
			restricted bool
		}{
			{"late", start + "data: " + denied + "\n\ndata: [DONE]\n\n", true},
			{"compact", "data:" + denied + "\r\n\r\n", true},
			{"json", denied, true},
			{"auth", `{"code":401,"msg":"private-marker"}`, false},
			{"rate", "data:" + `{"error":{"code":11140,"message":"model rate limit private-marker"}}` + "\n\n", false},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				calls := 0
				client := &http.Client{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					status, body, ct := 200, `{"code":0,"data":{}}`, "application/json"
					switch {
					case strings.HasSuffix(r.URL.Path, "expert/list"):
						body = `{"code":0,"data":{"experts":[{"expert_id":"one"},{"expert_id":"two"}]}}`
					case strings.HasSuffix(r.URL.Path, "chat/completions"):
						body = tc.body
						if strings.HasPrefix(body, "data:") {
							ct = "text/event-stream"
						}
					case strings.HasSuffix(r.URL.Path, "/report") && (mode != "expert" || calls > 2):
						status = 403
					}
					return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {ct}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				const base = "http://127.0.0.1"
				up := &upstream.Client{HTTP: client, ChatHTTP: client, ChatBaseCN: base, WebBaseCN: base, BillingBaseCN: base}
				pl := pool.New("")
				defer pl.Close()
				a := &auth.Auth{UID: "synthetic", AccessToken: "fake", RefreshToken: "fake", ExpiresAt: 9999999999}
				pl.Add(a)
				pl.SetCredits(a.UID, 1000, 0)
				up.Maintenance = server.NewHandler(server.Config{Upstream: up, Pool: pl})
				p := &Panel{cfg: Config{Pool: pl, Upstream: up}}
				var err error
				want := 1
				switch mode {
				case "model":
					want = 2
					_, err = runModelChat(p, a)
				case "expert":
					want = 3
					_, err = runExpertBatch(p, a, "agent", 2)
				case "night":
					_, err = up.RunNightChats(a, 2)
				}
				st, _ := pl.Status(a.UID)
				events := up.AuthEvents()
				if calls != want || !taskStopped(err) || st.UpstreamRestricted != tc.restricted || len(events) != 1 || events[0].Source != "frame" || events[0].HTTP != 200 || tc.restricted && events[0].Result != "restricted" {
					t.Errorf("calls=%d want=%d stopped=%t restricted=%t events=%d", calls, want, taskStopped(err), st.UpstreamRestricted, len(events))
				}
				if err != nil && strings.Contains(err.Error(), "private-marker") {
					t.Error("response leaked")
				}
			})
		}
	}
}
