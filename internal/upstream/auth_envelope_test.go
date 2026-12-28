package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func envelopeFailure(status int, body string) error {
	raw := []byte(body)
	env, _, _ := decodeMaintenanceEnvelope(raw)
	return fmt.Errorf("wrapped: %w", rpcFailure(&http.Response{StatusCode: status}, raw, nil, env))
}

func TestCompleteRevocationEnvelope(t *testing.T) {
	const nested = `{"code":10001,"msg":"failed","data":{"error":{"message":"refresh token revoked"}}}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"data error", 200, nested, true},
		{"error after truncation", 401, `{"code":10001,"msg":"failed","id":"` + strings.Repeat("x", 300) + `","error":{"msg":"refresh token has been revoked"}}`, true},
		{"both", 400, `{"error":"invalid_grant","data":{"error":{"message":"刷新令牌已撤销"}}}`, true},
		{"nested session", 200, `{"code":10001,"msg":"failed","error":{"code":"12153","message":"token has been revoked"}}`, true},
		{"unrelated", 401, `{"data":{"message":"refresh token revoked","metadata":{"error":{"message":"refresh token revoked"}}}}`, false},
		{"false flag", 401, `{"error":{"revoked":false,"message":"refresh token revoked"}}`, false},
		{"expired", 401, `{"code":12153,"msg":"refresh token expired or revoked"}`, false},
		{"negative", 400, `{"msg":"refresh token was never revoked"}`, false},
		{"negative cn", 401, `{"msg":"刷新令牌并非已撤销"}`, false},
		{"split", 401, `{"msg":"refresh token expired","error":{"message":"access token revoked"}}`, false},
		{"gateway", 401, `<html>refresh token revoked</html>`, false},
		{"partial", 401, nested[:len(nested)-1], false},
		{"server", 502, nested, false},
		{"rate", 200, `{"code":429,"msg":"failed","error":{"message":"refresh token revoked"}}`, false},
		{"rate text", 401, `{"msg":"rate limit","error":{"message":"refresh token revoked"}}`, false},
		{"restriction", 401, `{"code":11140,"msg":"request illegal","error":{"message":"refresh token revoked"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := envelopeFailure(tc.status, tc.body)
			if IsRevokedRefresh(err) != tc.want || (RefreshDeadKind(err) == "revoked") != tc.want {
				t.Errorf("confirmed=%t kind=%s", IsRevokedRefresh(err), RefreshDeadKind(err))
			}
			if tc.name == "restriction" && (Refusal(err) == nil || !Refusal(err).AccountRestricted()) {
				t.Fatal("lost restriction")
			}
		})
	}
}

func TestIsAuthRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"network", errors.New("dial: 401"), false},
		{"gateway", envelopeFailure(401, "<html>Unauthorized</html>"), true},
		{"wrapped session", fmt.Errorf("renew: %w", &Error{Kind: ErrSessionDead}), true},
		{"session", envelopeFailure(200, `{"code":12153}`), true},
		{"nested", envelopeFailure(200, `{"error":{"code":"401"}}`), true},
		{"nested generic", envelopeFailure(200, `{"code":10001,"msg":"failed","data":{"error":{"code":401}}}`), true},
		{"nested conflict", envelopeFailure(200, `{"code":429,"error":{"code":401}}`), false},
		{"metadata", envelopeFailure(200, `{"data":{"code":401},"requestId":"12153"}`), false},
		{"partial", envelopeFailure(200, `{"error":{"code":401}`), false},
		{"local", &Error{Status: 401, LocalStop: true}, false},
		{"rate", &Error{Status: 401, Kind: ErrSoftRate}, false},
		{"throttle", envelopeFailure(429, `{"error":{"code":401}}`), false},
		{"forbidden", envelopeFailure(403, "forbidden"), false},
		{"restriction", envelopeFailure(401, `{"code":11140,"msg":"request illegal","error":{"code":12153}}`), false},
		{"server", envelopeFailure(502, `{"code":12153}`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAuthRejected(tc.err); got != tc.want {
				t.Errorf("auth rejected=%t", got)
			}
		})
	}
	if err := envelopeFailure(401, "unauthorized"); MaintenanceStopped(err) || Refusal(err) != nil {
		t.Fatal("ordinary balance 401 cannot be checked")
	}
	if !MaintenanceStopped(&Error{Status: 401, NoRetry: true}) {
		t.Fatal("explicit stop lost")
	}
}
func TestRefreshAmbiguousFailures(t *testing.T) {
	err := envelopeFailure(502, `{"code":12153,"msg":"refresh token revoked"}`)
	if isSessionDead(err) || RefreshDeadKind(err) != "unknown" {
		t.Errorf("5xx session=%t label=%s", isSessionDead(err), RefreshDeadKind(err))
	}
	err = envelopeFailure(400, `{"msg":"refresh token expired","error":{"message":"token revoked"}}`)
	if IsRevokedRefresh(err) {
		t.Error("joined unrelated fields")
	}
	err = envelopeFailure(400, `{"msg":"failed","error":{"message":"The refresh token has been revoked."}}`)
	if !IsRevokedRefresh(err) {
		t.Error("lost affirmative statement")
	}
}

func TestCommunityRevocationEnvelope(t *testing.T) {
	const phrase = "12153:refresh token failed:idsvc token: invalid_grant: refresh token revoked (http 401)"
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"plain", &Error{Status: 401, Msg: phrase}, true},
		{"business", envelopeFailure(200, `{"code":12153,"msg":"`+phrase+`"}`), true},
		{"formatted", &Error{Status: 200, Msg: "code=12153 msg=" + phrase}, true},
		{"nested", envelopeFailure(401, `{"msg":"failed","code":10001,"data":{"error":{"message":"`+phrase+`"}}}`), true},
		{"error", envelopeFailure(200, `{"msg":"failed","error":{"message":"`+phrase+`"}}`), true},
		{"negative", &Error{Status: 401, Msg: strings.Replace(phrase, "revoked", "not revoked", 1)}, false},
		{"partial", &Error{Status: 401, Msg: strings.TrimSuffix(phrase, ")")}, false},
		{"server", envelopeFailure(503, `{"msg":"`+phrase+`"}`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsRevokedRefresh(tc.err); got != tc.want || (RefreshDeadKind(tc.err) == "revoked") != tc.want {
				t.Errorf("confirmed=%t kind=%s", got, RefreshDeadKind(tc.err))
			}
		})
	}
}

func TestAuthRejectedSSE(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    *Error
		want bool
	}{
		{"code", &Error{Kind: ErrClient, Code: 401}, true},
		{"raw", &Error{Status: 200, Msg: `{"error":{"code":"401"}}`}, true},
		{"session", &Error{Status: 200, Msg: `{"error":{"code":12153}}`}, true},
		{"partial", &Error{Status: 200, Msg: `{"error":{"code":401}`}, false},
		{"text", &Error{Status: 200, Msg: "401 Unauthorized"}, false},
		{"metadata", &Error{Status: 200, Msg: `{"data":{"code":401}}`}, false},
		{"restricted", &Error{Status: 200, Msg: `{"code":11140,"msg":"request illegal","error":{"code":401}}`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAuthRejected(tc.e); got != tc.want {
				t.Errorf("auth rejected=%t", got)
			}
		})
	}
}
