package upstream

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSessionDenialEnvelope(t *testing.T) {
	const exact = `{"error":"invalid_token","error_description":"Session expired or invalid"}`
	for _, tc := range []struct {
		name             string
		status           int
		raw              string
		incomplete, want bool
	}{
		{"exact", 401, exact, false, true},
		{"localized", 401, `{"error":"invalid_token","data":{"msg":"登录态已失效，请重新登录"},"error_description":"session expired or invalid"}`, false, true},
		{"english", 401, `{"error":"invalid_token","data":{"msg":"Session expired or invalid."},"error_description":"session expired or invalid"}`, false, true},
		{"data-success", 401, `{"error":"invalid_token","data":{"msg":"success"},"error_description":"session expired or invalid"}`, false, false},
		{"data-with-token", 401, `{"error":"invalid_token","data":{"msg":"登录态已失效，请重新登录","accessToken":"fixture"},"error_description":"session expired or invalid"}`, false, false},
		{"duplicate-data-msg", 401, `{"error":"invalid_token","data":{"msg":"登录态已失效，请重新登录","MSG":"登录态已失效，请重新登录"},"error_description":"session expired or invalid"}`, false, false},
		{"data-only", 401, `{"data":{"msg":"登录态已失效，请重新登录"}}`, false, false},
		{"conflict-choices", 401, `{"error":"invalid_token","error_description":"session expired or invalid","choices":[]}`, false, false},
		{"code", 401, `{"code":"401","error":"invalid_token","error_description":"Session expired or invalid"}`, false, true},
		{"long", 401, `{"requestId":"` + strings.Repeat("x", 1400) + `","error":"invalid_token","error_description":"Session expired or invalid"}`, false, true},
		{"duplicated", 401, `{"error":"invalid_token","ERROR":"invalid_token","error_description":"Session expired or invalid"}`, false, false},
		{"bad-body", 401, exact + "!", false, false},
		{"cut", 401, exact, true, false},
		{"incomplete", 401, exact[:len(exact)-1], false, false},
		{"simple-expiry", 401, `{"error":"invalid_token","error_description":"access token expired"}`, false, false},
		{"text-only", 401, `{"message":"invalid_token Session expired or invalid"}`, false, false},
		{"nested", 401, `{"error":"invalid_token","data":{"error_description":"Session expired or invalid"}}`, false, false},
		{"contradiction", 401, `{"error":"invalid_token","error_description":"Session expired or invalid","accessToken":"example"}`, false, false},
		{"business", 401, `{"code":11140,"error":"invalid_token","error_description":"Session expired or invalid"}`, false, false},
		{"success", 200, exact, false, false},
		{"throttle", 429, exact, false, false},
		{"server", 502, exact, false, false},
		{"forbidden", 403, exact, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := decodeMaintenanceEnvelope([]byte(tc.raw))
			var cut error
			if tc.incomplete {
				cut = io.ErrUnexpectedEOF
			}
			r := &http.Response{StatusCode: tc.status, Header: http.Header{"Retry-After": {"100"}}}
			problem := rpcFailure(r, []byte(tc.raw), cut, env)
			var ue *Error
			if !errors.As(problem, &ue) || ue.UnverifiedSession() != tc.want {
				t.Fatal("wrong classification")
			}
			if tc.want && (RefreshDeadKind(problem) != "unknown" || IsRevokedRefresh(problem) || !IsAuthRejected(problem) || ue.RetryAfter.Seconds() != 100) {
				t.Fatal("unverified session treated as conclusive or wait lost")
			}
		})
	}
}
