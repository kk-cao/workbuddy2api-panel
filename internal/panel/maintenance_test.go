package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestGrowthQueueRechecksBeforeAction(t *testing.T) {
	for _, tc := range []string{"completed", "paused", "turned-off"} {
		t.Run(tc, func(t *testing.T) {
			a := &auth.Auth{UID: "local", AccessToken: "test"}
			pl := pool.New("")
			defer pl.Close()
			pl.Add(a)
			var actions, claims, reads atomic.Int32
			sch := scheduler.New(scheduler.Config{Pool: pl})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/tasks"):
					reads.Add(1)
					n := 0
					switch tc {
					case "completed":
						n = 1
					case "paused":
						pl.Pause(a.UID)
					case "turned-off":
						sch.Reconfigure(nil, nil, nil, nil, nil, nil, false, true, true, false, true, true)
					}
					fmt.Fprintf(w, `{"code":0,"data":{"tasks":[{"task_code":"Model_chat_GLM5.2","current":%d,"target":1}]}}`, n)
				case strings.HasSuffix(r.URL.Path, "/claim"):
					claims.Add(1)
					fmt.Fprint(w, `{"code":0,"data":{}}`)
				default:
					actions.Add(1)
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			defer srv.Close()
			up := &upstream.Client{HTTP: srv.Client(), ChatHTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, WebBaseCN: srv.URL}
			p := New(Config{Pool: pl, Scheduler: sch, Upstream: up})
			_, err := p.runGrowthQueued(a, "Model_chat_GLM5.2", true)
			if err != nil || reads.Load() != 1 || actions.Load() != 0 || (claims.Load() == 1) != (tc == "completed") {
				t.Fatalf("reads=%d actions=%d claims=%d error=%v", reads.Load(), actions.Load(), claims.Load(), err)
			}
		})
	}
}
