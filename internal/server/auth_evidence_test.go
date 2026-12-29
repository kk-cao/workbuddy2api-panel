package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/scheduler"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// Model the observed order only. The gap is a test input, not the time of
// revocation. An account alias must correlate the three stages without PII.
func TestAuthEvidenceTimeline(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, tc := range []struct {
			result, body string
			revoked      bool
		}{
			{"revoked", `{"code":12153,"msg":"authentication failed","error":{"code":12153,"message":"refresh token revoked"},"requestId":"SECRET"}`, true},
			{"expired", `{"error":"invalid_grant","error_description":"refresh token expired","revoked":false,"requestId":"SECRET"}`, false},
			{"gateway401", `{"code":12153,"msg":"refresh token revoked"`, false},
			{"gateway401", `<html>Unauthorized SECRET</html>`, false},
		} {
			t.Run(realm+"/"+tc.result, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					calls := 0
					tx := roundTripFunc(func(r *http.Request) (*http.Response, error) {
						calls++
						if calls == 2 && strings.HasSuffix(r.URL.Path, "/chat/completions") {
							return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sseOK))}, nil
						}
						body := "<html>Unauthorized SECRET</html>"
						if strings.HasSuffix(r.URL.Path, "/token/refresh") {
							body = tc.body
						}
						return &http.Response{StatusCode: 401, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
					})
					p := testPoolWith()
					defer p.Close()
					domain := "www.codebuddy.cn"
					if realm == "global" {
						domain = "www.workbuddy.ai"
					}
					a := &auth.Auth{UID: "SECRET-uid", Nickname: "SECRET-label", Domain: domain, AccessToken: "SECRET-access", RefreshToken: "SECRET-refresh", ExpiresAt: time.Now().Add(20 * time.Minute).Unix()}
					a.BackfillRealm()
					p.Add(a)
					p.SetCredits(a.UID, 1000, 1000)
					up := &upstream.Client{HTTP: &http.Client{Transport: tx}, GlobalEnabled: true}
					h := NewHandler(Config{Pool: p, Upstream: up, GlobalEnabled: true, PromptMode: "passthrough"})
					up.Maintenance = h
					s := scheduler.New(scheduler.Config{Pool: p, Upstream: up})
					w := protectedChat(h, realm+":glm-5.2", "SECRET-request", true, "")
					if w.Code != 503 || calls != 1 || strings.Contains(w.Body.String(), "SECRET") {
						t.Fatal("chat refusal escaped")
					}
					s.RunBalanceRefreshNow()
					if calls != 1 {
						t.Error("login hold ignored")
					}
					time.Sleep(2 * time.Minute)
					s.RunBalanceRefreshNow()
					if calls != 1 {
						t.Fatal("unproven login reached background")
					}
					if w := protectedChat(h, realm+":glm-5.2", "fresh-user-call", false, ""); w.Code != 200 || calls != 2 {
						t.Fatal("failed to re-establish the login")
					}
					time.Sleep(16 * time.Minute)
					s.RunBalanceRefreshNow()
					time.Sleep(2 * time.Hour)
					s.RunBalanceRefreshNow()
					s.RunKeepaliveNow()
					events := up.AuthEvents()
					raw, _ := json.Marshal(events)
					if strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "Unauthorized") || strings.Contains(string(raw), "refresh token") {
						t.Fatal("unredacted diagnostic")
					}
					if calls != 4 || len(events) != 3 || events[0].Operation != "chat" || events[1].Operation != "balance" || events[2].Operation != "refresh" || events[2].Source != "balance" || events[2].Result != tc.result {
						t.Fatalf("unexpected timeline: calls=%d events=%s", calls, raw)
					}
					for i, event := range events {
						if event.Region != realm || event.HTTP != 401 || event.Sequence != uint64(i+1) || event.Attempt != []uint64{1, 3, 4}[i] || event.Account == "" || event.Account != events[0].Account || event.InFlight != 1 || event.Observed.Before(event.Started) {
							t.Fatalf("bad evidence: %s", raw)
						}
					}
					if events[1].Started.Sub(events[0].Observed) != 18*time.Minute {
						t.Fatal("incorrect ordering")
					}
					st, _ := p.Status(a.UID)
					if st.UpstreamRestricted || st.Disabled != tc.revoked || (st.RenewDeadKind == "revoked") != tc.revoked || (!tc.revoked && !st.Paused) {
						t.Fatal("incorrect rejection handling")
					}
					if tc.revoked && events[2].Code != 12153 {
						t.Error("missing business code")
					}
				})
			})
		}
	}
}
