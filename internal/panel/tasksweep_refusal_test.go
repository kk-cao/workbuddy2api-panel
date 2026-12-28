package panel

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestTaskSweepRefusalPerAccount(t *testing.T) {
	for _, tc := range []struct {
		name         string
		step, status int
	}{
		{"mp-list", 2, 401}, {"accept", 3, 403}, {"mp-accept", 4, 429}, {"claim", 5, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pl := pool.New("")
			defer pl.Close()
			for _, uid := range []string{"refused", "healthy"} {
				pl.Add(&auth.Auth{UID: uid, AccessToken: uid})
			}
			var mu sync.Mutex
			calls := map[string]int{}
			client := &http.Client{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
				mu.Lock()
				defer mu.Unlock()
				uid := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				calls[uid]++
				status, body := 200, `{"code":0,"data":{"credit":1}}`
				if uid == "refused" && calls[uid] >= tc.step {
					status, body = tc.status, "denied"
				} else if strings.HasSuffix(r.URL.Path, "/tasks") {
					if r.Header.Get("X-Client-Platform") == "miniprogram" {
						body = sweepTasksBody([]map[string]any{sweepTask("mp", 1, 0, "not_accepted", nil)})
					} else {
						body = sweepTasksBody([]map[string]any{sweepTask("pending", 1, 0, "not_accepted", nil), sweepTask("one", 1, 1, "accepted", nil), sweepTask("two", 1, 1, "accepted", nil)})
					}
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			const base = "http://127.0.0.1"
			p := &Panel{cfg: Config{Pool: pl, Upstream: &upstream.Client{HTTP: client, ChatBaseCN: base, WebBaseCN: base}}}
			st := p.RunTaskSweepOnce()
			if calls["refused"] != tc.step || calls["healthy"] != 6 || st.Errors != 1 || st.Claimed != 2 {
				t.Fatalf("calls=%v stats=%+v", calls, st)
			}
		})
	}
}
