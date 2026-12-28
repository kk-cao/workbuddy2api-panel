package loginsite

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type responseTransport func(*http.Request) (*http.Response, error)

func (f responseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConflictingLogin(t *testing.T) {
	const token = `{"accessToken":"secret","refreshToken":"hidden","expiresIn":3600}`
	for _, tc := range []struct{ name, path, raw, wait string }{
		{"issued-wait", "auth/token", `{"code":0,"data":` + token + `}`, "2"},
		{"account-wait", "login/account", `{"code":0,"data":{"uid":"abc","retry_after":10}}`, ""},
		{"issued-pending", "auth/token", `{"code":11217,"data":` + token + `}`, ""},
		{"pending-data", "auth/token", `{"code":0,"data":{"error":"authorization_pending","accessToken":"secret","refreshToken":"rt","expiresIn":5}}`, ""},
		{"snake-token", "auth/token", `{"code":0,"data":{"access_token":"secret","refresh_token":"rt","expires_in":5}}`, ""},
		{"mixed-account", "login/account", `{"code":0,"data":{"uid":"abc","accessToken":"secret"}}`, ""},
		{"duplicate-code", "auth/token", `{"code":401,"code":0,"data":` + token + `}`, ""},
		{"duplicate-data", "auth/token", `{"data":{"error":"denied"},"DATA":` + token + `}`, ""},
		{"duplicate-token", "auth/token", `{"code":0,"data":{"accessToken":"old","AccessToken":"secret","refreshToken":"hidden","expiresIn":5}}`, ""},
		{"duplicate-uid", "login/account", `{"code":0,"data":{"uid":"a","u\u0069d":"b"}}`, ""},
		{"failed-result", "auth/token", `{"code":0,"success":false,"data":` + token + `}`, ""},
		{"failed-data", "login/account", `{"code":0,"data":{"uid":"a","code":403}}`, ""},
		{"partial-wait", "auth/token", `{"code":0,"data":{"accessToken":"secret"`, "2"},
		{"mixed", "auth/token", `{"code":0,"data":{"accessToken":"secret","refreshToken":"hidden","expiresIn":5,"expires_in":8}}`, ""},
		{"invalid-access", "auth/token", `{"code":0,"data":{"accessToken":" secret","refreshToken":"hidden","expiresIn":5}}`, ""},
		{"invalid-lifetime", "auth/token", `{"code":0,"data":{"accessToken":"secret","refreshToken":"hidden","expiresIn":315360000}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &http.Client{Transport: responseTransport(func(*http.Request) (*http.Response, error) {
				h := http.Header{}
				if tc.wait != "" {
					h.Set("Retry-After", tc.wait)
				}
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(tc.raw))}, nil
			})}
			raw, _, err := DoJSON(c, "GET", "http://127.0.0.1/v2/plugin/"+tc.path, nil, nil)
			var e *ResponseError
			if raw != nil || err == nil || errors.As(err, &e) && !e.Fatal || strings.Contains(err.Error(), "secret") {
				t.Fatal("ambiguous result did not stop")
			}
		})
	}
}
