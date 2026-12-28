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

func TestCheckinRefusalPerAccount(t *testing.T) {
	withGlobalSwitch(t)
	for _, tc := range []struct {
		name   string
		global bool
		path   string
		status int
	}{
		{"cn-auth", false, "/daily-checkin", 401}, {"cn-forbidden", false, "/daily-checkin", 403}, {"cn-rate", false, "/daily-checkin", 429},
		{"cn-compensation", false, "/compensation-status", 403},
		{"cn-follow-balance", false, "/get-user-resource", 401},
		{"global-status", true, "/checkin-activity-status", 401}, {"global-write", true, "/daily-checkin", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pl := pool.New("")
			defer pl.Close()
			a := &auth.Auth{UID: "a", AccessToken: "refused", RefreshToken: "fake", ExpiresAt: 9999999999}
			if tc.global {
				a = globalAccount(t, "a")
			}
			pl.Add(a)
			pl.Add(&auth.Auth{UID: "b", AccessToken: "healthy", RefreshToken: "fake", ExpiresAt: 9999999999})
			var rejected bool
			var extra, healthy []string
			client := &http.Client{Transport: renewalRoundTrip(func(r *http.Request) (*http.Response, error) {
				path := r.URL.Path
				status, body := 200, `{"code":0,"data":{}}`
				if r.Header.Get("Authorization") == "Bearer healthy" {
					healthy = append(healthy, path)
					switch {
					case strings.HasSuffix(path, "/daily-checkin"):
						body = `{"code":14001,"msg":"已签到"}`
					case strings.HasSuffix(path, "/get-user-resource"):
						body = `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":100,"CycleCapacityRemain":50}]}}}}`
					case strings.HasSuffix(path, "/compensation-status"):
						body = `{"code":0,"data":{"active":true,"credit_num":1}}`
					}
				} else if rejected {
					extra = append(extra, path)
					status, body = tc.status, "denied"
				} else if strings.HasSuffix(path, tc.path) {
					rejected = true
					status, body = tc.status, "denied"
				} else {
					body = `{"code":0,"data":{"active":true}}`
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			const base = "http://127.0.0.1"
			s := New(Config{Pool: pl, Upstream: &upstream.Client{HTTP: client, GlobalEnabled: true, ChatBaseCN: base, WebBaseCN: base, BillingBaseCN: base, ChatBaseGlobal: base, BillingBaseGlobal: base}})
			s.RunCheckinNow()
			bad, _ := pl.Status("a")
			good, _ := pl.Status("b")
			if !rejected || len(extra) != 0 || bad.CheckinDone != (tc.path == "/compensation-status" || tc.path == "/get-user-resource") || !good.CheckinDone || strings.Count(strings.Join(healthy, " "), "claim-compensation") != 1 {
				t.Fatalf("rejected=%v extra=%v healthy=%v done=%v/%v", rejected, extra, healthy, bad.CheckinDone, good.CheckinDone)
			}
		})
	}
}
