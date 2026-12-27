package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

func TestRefreshDeadKind(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "nil",
			err:  nil,
			want: "unknown",
		},
		{
			name: "revoked english",
			err:  &Error{Kind: ErrSessionDead, Status: http.StatusUnauthorized, Msg: `{"code":12153,"msg":"refresh token revoked"}`},
			want: "revoked",
		},
		{
			name: "revoked chinese",
			err:  &Error{Kind: ErrClient, Status: http.StatusOK, Msg: "code=12153 msg=刷新令牌已吊销"},
			want: "revoked",
		},
		{
			name: "revoked overrides invalid_grant and 12153",
			err:  &Error{Kind: ErrSessionDead, Status: http.StatusUnauthorized, Msg: `{"code":12153,"error":"invalid_grant","msg":"token has been revoked"}`},
			want: "revoked",
		},
		{
			name: "expired english",
			err:  &Error{Kind: ErrSessionDead, Status: http.StatusUnauthorized, Msg: `{"code":12153,"msg":"refresh token expired"}`},
			want: "expired",
		},
		{
			name: "expired chinese",
			err:  &Error{Kind: ErrClient, Status: http.StatusOK, Msg: "code=12153 msg=refresh token 已过期"},
			want: "expired",
		},
		{
			name: "expired overrides invalid_grant",
			err:  &Error{Kind: ErrClient, Status: http.StatusBadRequest, Msg: `{"error":"invalid_grant","error_description":"refresh token is expired"}`},
			want: "expired",
		},
		{
			name: "invalid_grant bare",
			err:  &Error{Kind: ErrClient, Status: http.StatusBadRequest, Msg: `{"error":"invalid_grant","error_description":"invalid refresh token"}`},
			want: "invalid_grant",
		},
		{
			name: "invalid grant with space",
			err:  &Error{Kind: ErrClient, Status: http.StatusUnauthorized, Msg: `{"msg":"Invalid Grant"}`},
			want: "invalid_grant",
		},
		{
			name: "standard json 12153 on http 401",
			err:  &Error{Kind: ErrSessionDead, Status: http.StatusUnauthorized, Msg: `{"code":12153,"msg":"Offline user session not found"}`},
			want: "12153",
		},
		{
			name: "envelope 12153 on http 200",
			err:  &Error{Kind: ErrClient, Status: http.StatusOK, Msg: "code=12153 msg=会话已失效，请重新登录"},
			want: "12153",
		},
		{
			name: "wrapped upstream error 12153",
			err:  fmt.Errorf("refresh failed: %w", &Error{Kind: ErrSessionDead, Status: http.StatusUnauthorized, Msg: `{"code":"12153","msg":"session not found"}`}),
			want: "12153",
		},
		{
			name: "offline session text without numeric code",
			err:  &Error{Kind: ErrSessionDead, Status: http.StatusUnauthorized, Msg: `{"msg":"Offline user session not found"}`},
			want: "12153",
		},
		{
			name: "gateway 401 html page",
			err:  &Error{Kind: ErrClient, Status: http.StatusUnauthorized, Msg: `<html><head><title>401 Authorization Required</title></head><body>nginx</body></html>`},
			want: "gateway401",
		},
		{
			name: "gateway 403 waf empty body",
			err:  &Error{Kind: ErrWafBlock, Status: http.StatusForbidden, Msg: ""},
			want: "gateway401",
		},
		{
			name: "gateway 401 json without 12153 and requestId containing 12153",
			err:  &Error{Kind: ErrClient, Status: http.StatusUnauthorized, Msg: `{"requestId":"req-12153-abc","msg":"Unauthorized"}`},
			want: "gateway401",
		},
		{
			name: "html edge page on parse error",
			err:  errors.New(`parse failed: invalid character '<' (body: <!DOCTYPE html><html><body>Access Denied 12153</body></html>)`),
			want: "gateway401",
		},
		{
			name: "upstream 500",
			err:  &Error{Kind: ErrServer, Status: http.StatusInternalServerError, Msg: "internal server error"},
			want: "unknown",
		},
		{
			name: "network error",
			err:  errors.New("dial tcp: i/o timeout"),
			want: "unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RefreshDeadKind(tc.err); got != tc.want {
				t.Fatalf("RefreshDeadKind(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestConfirmedRefreshRevocation(t *testing.T) {
	for _, tc := range []struct {
		e    *Error
		want bool
	}{
		{&Error{Status: 400, Code: 12153, businessMsg: "refresh token revoked"}, true},
		{&Error{Status: 200, Code: 12153, businessMsg: "刷新令牌已撤销"}, true},
		{&Error{Status: 401, Msg: "unauthorized"}, false},
		{&Error{Status: 401, Kind: ErrSessionDead, Msg: "token has not been revoked"}, false},
		{&Error{Status: 401, Kind: ErrSessionDead, Msg: "offline user session not found"}, false},
		{&Error{Status: 401, Code: 12153, businessMsg: "刷新令牌未撤销"}, false},
		{&Error{Status: 403, Kind: ErrWafBlock, Msg: "<html>refresh token revoked</html>"}, false},
		{&Error{Status: 500, Msg: "refresh token revoked"}, false},
	} {
		if got := IsRevokedRefresh(tc.e); got != tc.want || (RefreshDeadKind(tc.e) == "revoked") != tc.want {
			t.Errorf("error=%v confirmed=%t label=%s", tc.e, got, RefreshDeadKind(tc.e))
		}
	}
}
