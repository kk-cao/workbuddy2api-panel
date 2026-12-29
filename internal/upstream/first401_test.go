package upstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// Fire after the caller has populated Authorization, at its last policy check.
type changeAtDispatch struct{ step func() }

func (p changeAtDispatch) AllowMaintenance(*auth.Auth) bool             { p.step(); return true }
func (changeAtDispatch) OperationWait(*auth.Auth, string) time.Duration { return 0 }
func (changeAtDispatch) MaintenanceRefused(*auth.Auth, *Error, bool)    {}
func (p changeAtDispatch) BeforeSend(*auth.Auth, string) *Error         { p.step(); return nil }
func (changeAtDispatch) RevokeRefresh(*auth.Auth, string)               {}

func TestPreventFirst401AtDispatch(t *testing.T) {
	previous := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(previous)
	for _, realm := range []string{"cn", "global"} {
		for _, op := range []string{"chat", "search", "billing", "catalog", "profile"} {
			for _, test := range []string{"rotated", "refresh-started", "expired", "missing", "unknown-expiry", "retired", "valid", "remote-denied"} {
				t.Run(realm+"/"+op+"/"+test, func(t *testing.T) {
					domain := "www.workbuddy.cn"
					if realm == "global" {
						domain = "www.workbuddy.ai"
					}
					a := &auth.Auth{UID: "example", Domain: domain, AccessToken: "old", RefreshToken: "old-refresh", ExpiresAt: time.Now().Add(time.Hour).Unix()}
					a.BackfillRealm()
					if test == "missing" {
						a.AccessToken = ""
					}
					if test == "unknown-expiry" {
						a.ExpiresAt = 0
					}
					var up *Client
					changed := false
					hook := changeAtDispatch{step: func() {
						if changed {
							return
						}
						changed = true
						switch test {
						case "refresh-started":
							up.refreshInFlight = map[string]*refreshFlight{refreshKey(a): {origin: a, done: make(chan struct{}), originalAT: "old", originalRT: "old-refresh"}}
						case "rotated":
							if err := a.CommitRotation("old", "old-refresh", auth.Rotation{Access: "new", Refresh: "next", ExpiresAt: time.Now().Add(28 * 24 * time.Hour).Unix()}); err != nil {
								t.Fatal(err)
							}
						case "expired":
							a.Lock()
							a.ExpiresAt = time.Now().Unix()
							a.Unlock()
						case "retired":
							if err := a.QuarantineIdentity("old", "old-refresh"); err != nil {
								t.Fatal(err)
							}
						}
					}}
					calls := 0
					tx := rtFunc(func(r *http.Request) (*http.Response, error) {
						calls++
						code, body := 401, "unauthorized"
						if test == "valid" {
							code = 200
							body = `{"query":"example","results":[],"code":0,"data":{}}`
						}
						return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
					})
					cl := &http.Client{Transport: tx}
					up = &Client{HTTP: cl, ChatHTTP: cl, ChatBaseCN: "https://example.invalid", BillingBaseCN: "https://example.invalid", ChatBaseGlobal: "https://example.invalid", BillingBaseGlobal: "https://example.invalid", GlobalEnabled: true, Maintenance: hook}
					var problem error
					switch op {
					case "chat":
						r, _, _, e := up.ChatStreamContext(context.Background(), a, []byte(`{"model":"example","messages":[]}`), "", ChatMeta{})
						if r != nil {
							r.Close()
						}
						problem = e
					case "search":
						_, problem = up.Search(context.Background(), a, "example", 1, ChatMeta{})
					case "billing":
						_, problem = up.billingJSON(a, http.MethodPost, "/billing/meter/get-user-resource", map[string]any{})
					case "profile":
						_, problem = up.FetchAccountProfile(a)
					case "catalog":
						req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/v3/config", nil)
						req.Header.Set("Authorization", "Bearer "+a.AccessTokenValue())
						_, problem = up.readMaintenance(a, req, 1<<20, false)
					}
					if test == "valid" {
						if calls != 1 || problem != nil {
							t.Fatalf("valid call: count=%d failed=%v", calls, problem != nil)
						}
					} else if test == "remote-denied" {
						if calls != 1 || !IsAuthRejected(problem) || len(up.AuthEvents()) != 1 {
							t.Fatalf("real refusal hidden, calls=%d", calls)
						}
					} else {
						var e *Error
						if calls != 0 || !errors.As(problem, &e) || !e.LocalStop || !e.NoRetry || IsAuthRejected(problem) || len(up.AuthEvents()) != 0 {
							t.Fatalf("avoidable upstream calls=%d auth_events=%d", calls, len(up.AuthEvents()))
						}
					}
				})
			}
		}
	}
}
