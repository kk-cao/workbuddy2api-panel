package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

func TestLoginPollStop(t *testing.T) {
	old, output := loginHTTP, log.Writer()
	defer func() { loginHTTP = old; log.SetOutput(output) }()
	for _, stage := range []int{1, 2} {
		for _, tc := range []struct {
			name       string
			status     int
			body, wait string
			terminal   bool
		}{
			{"unauthorized", 401, "secret-body", "900", true},
			{"forbidden", 403, "secret-body", "", true},
			{"limited", 429, "secret-body", "", true},
			{"redirect", 307, "secret-body", "", true},
			{"business", 200, `{"code":"401","msg":"secret-body"}`, "", true},
			{"restricted", 200, `{"code":11140,"msg":"secret-body"}`, "", true},
			{"nested", 200, `{"data":{"error":{"code":403}}}`, "", true},
			{"policy", 200, `{"code":11217,"error":{"retry_policy":{"retry":false}}}`, "", true},
			{"explicit", 200, `{"code":11217,"data":{"retry_policy":{"retry":false}}}`, "120", true},
			{"header", 200, `{"code":12151}`, "stop", true},
			{"limitedWait", 429, "secret-body", "120", false},
			{"wait", 503, "secret-body", "120", false},
			{"pendingWait", 200, `{"code":11217,"msg":"secret-body","retry_after":120}`, "", false},
		} {
			t.Run(fmt.Sprintf("%d/%s", stage, tc.name), func(t *testing.T) {
				calls := 0

				var logs bytes.Buffer
				log.SetOutput(&logs)
				loginHTTP = &http.Client{Transport: pollStopTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					w := httptest.NewRecorder()
					if stage == 2 && strings.HasSuffix(r.URL.Path, "/token") {
						fmt.Fprint(w, `{"code":0,"data":{"accessToken":"secret-access","refreshToken":"secret-refresh","expiresIn":3600}}`)
					} else {
						if tc.wait == "stop" {
							w.Header().Set("X-Should-Retry", "false")
						} else if tc.wait != "" {
							w.Header().Set("Retry-After", tc.wait)
						}
						if tc.status == 307 {
							w.Header().Set("Location", "/secret-redirect")
						}
						w.WriteHeader(tc.status)
						fmt.Fprint(w, tc.body)
					}
					return w.Result(), nil
				})}
				s := loginsite.ForRealm("global")
				p := New(Config{})
				p.logins["secret-state"] = loginSession{created: time.Now(), realm: s.Realm, site: s.ID}
				for i := 0; i < 3; i++ {
					w := httptest.NewRecorder()
					p.loginPoll(w, httptest.NewRequest("GET", "/?state=secret-state", nil))
					if strings.Contains(w.Body.String()+logs.String(), "secret") {
						t.Error("leaked secret")
					}
					if tc.terminal {
						if i == 0 && !strings.Contains(w.Body.String(), `"fatal":true`) || i > 0 && w.Code != 410 {
							t.Errorf("poll %d not stopped", i)
						}
					} else if !strings.Contains(w.Body.String(), `"retry_at"`) {
						t.Error("missing deadline")
					}
				}
				if calls != stage {
					t.Errorf("calls=%d want %d", calls, stage)
				}
			})
		}
	}
}

type pollStopTransport func(*http.Request) (*http.Response, error)

func (f pollStopTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoginPollResumesAfterWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := loginHTTP
		defer func() { loginHTTP = old }()
		calls := 0
		until := time.Now().Add(2 * time.Minute)
		loginHTTP = &http.Client{Transport: pollStopTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			w := httptest.NewRecorder()
			switch calls {
			case 1:
				w.Header().Set("Retry-After", until.UTC().Format(http.TimeFormat))
				fmt.Fprint(w, `{"code":11217,"retry_after":1}`)
			case 2:
				fmt.Fprint(w, `{"code":0,"data":{"accessToken":"at","refreshToken":"rt","expiresIn":3600}}`)
			case 3:
				fmt.Fprint(w, `{"code":12151}`)
			default:
				t.Fatal("unexpected request")
			}
			return w.Result(), nil
		})}
		p := New(Config{})
		p.logins["state"] = loginSession{created: time.Now(), realm: "cn", site: "cn"}
		for i := 0; i <= 40; i++ {
			w := httptest.NewRecorder()
			p.loginPoll(w, httptest.NewRequest("GET", "/?state=state", nil))
			var result struct {
				RetryAt     time.Time `json:"retry_at"`
				Done, Fatal bool
				Code        int
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Done || result.Fatal {
				t.Fatalf("poll %d: %s", i, w.Body)
			}
			if i < 40 {
				if calls != 1 || !result.RetryAt.Equal(until) {
					t.Fatalf("poll %d premature: %d %v", i, calls, result.RetryAt)
				}
				time.Sleep(3 * time.Second)
			} else if calls != 3 || result.Code != 12151 {
				t.Fatal("did not resume into normal account pending")
			}
		}
	})
}

func TestLoginPollAuditWindow(t *testing.T) {
	for _, status := range []int{401, 403, 429} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := loginHTTP
				defer func() { loginHTTP = old }()
				calls := 0
				loginHTTP = &http.Client{Transport: pollStopTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					w := httptest.NewRecorder()
					w.Header().Set("Retry-After", "900")
					w.WriteHeader(status)
					return w.Result(), nil
				})}
				p := New(Config{})
				p.logins["audit"] = loginSession{created: time.Now(), realm: "cn", site: "cn"}
				for n := 1; n <= 302; n++ {
					time.Sleep(3 * time.Second)
					w := httptest.NewRecorder()
					p.loginPoll(w, httptest.NewRequest("GET", "/?state=audit", nil))
					if n == 1 && !strings.Contains(w.Body.String(), `"retry_at"`) {
						t.Fatal("missing wait")
					}
					if n >= 300 && w.Code != 410 {
						t.Fatal("session survived expiry")
					}
				}
				if calls != 1 {
					t.Fatalf("302 polls: %d calls", calls)
				}
			})
		})
	}
}
