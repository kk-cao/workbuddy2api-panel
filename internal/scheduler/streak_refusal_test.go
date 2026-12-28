package scheduler

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestStreakRefusalStopsRound(t *testing.T) {
	for _, tc := range []struct {
		path         string
		step, status int
	}{
		{"/heatmap", 1, 401}, {"/claim-gift", 2, 429}, {"/compensation-status", 3, 403},
		{"/claim-compensation", 4, 401}, {"/streak", 5, 403}, {"/redeem", 6, 429},
	} {
		t.Run(tc.path[1:], func(t *testing.T) {
			var paths []string
			client := &http.Client{Transport: renewalRoundTrip(func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.Path)
				status, body := 200, `{"code":0,"data":{"redemption_status":{"tiers":[{"tier":"7d"},{"tier":"14d"}]}}}`
				if strings.HasSuffix(r.URL.Path, "/compensation-status") {
					body = `{"code":0,"data":{"active":true,"credit_num":1}}`
				}
				if len(paths) >= tc.step {
					status, body = tc.status, "denied"
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			const base = "http://127.0.0.1"
			pl := pool.New("")
			defer pl.Close()
			s := &Scheduler{cfg: Config{Pool: pl, Upstream: &upstream.Client{HTTP: client, ChatBaseCN: base, WebBaseCN: base, BillingBaseCN: base}}}
			for _, uid := range []string{"first", "second"} {
				pl.Add(&auth.Auth{UID: uid, AccessToken: "fake"})
			}
			s.RunStreakBonusNow()
			if len(paths) != tc.step || !strings.HasSuffix(paths[tc.step-1], tc.path) {
				t.Fatalf("requests after rejection: %v", paths)
			}
		})
	}
}

func TestCheckinGlobalRefusalPropagates(t *testing.T) {
	a, err := auth.Parse([]byte(`{"uid":"synthetic","realm":"global","accessToken":"fake"}`))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: renewalRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("denied"))}, nil
	})}
	p := pool.New("")
	defer p.Close()
	p.Add(a)
	s := &Scheduler{cfg: Config{Pool: p, Upstream: &upstream.Client{HTTP: client, GlobalEnabled: true, BillingBaseGlobal: "http://127.0.0.1"}}}
	if err := s.checkinGlobal(a); !upstream.IsAuthRejected(err) || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}
