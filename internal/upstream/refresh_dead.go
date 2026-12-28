package upstream

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

var reRefresh12153 = regexp.MustCompile(`(?i)^\s*(?:code\s*=\s*12153(?:\s|$)|12153:\s*refresh token\b)`)

// RefreshDeadKind 将 RefreshToken 失败错误归类为稳定的死法标签，供日志与诊断统计使用。
//
// 返回值集合固定：
//   - "revoked"       ：refresh token 被吊销（revoked / 已吊销）
//   - "expired"       ：refresh token 已过期（expired / 已过期）
//   - "invalid_grant" ：invalid_grant 且未命中上述更细原因
//   - "gateway401"    ：HTML 边缘拦截页，或 HTTP 401/403/WAF 而非标准 JSON 12153
//   - "12153"         ：含业务码 12153 或等价离线会话文案但无更细原因
//   - "unknown"       ：nil 或其他未知错误
func RefreshDeadKind(err error) string {
	if err == nil {
		return "unknown"
	}
	var ue *Error
	hasUE := errors.As(err, &ue)
	raw, msg := "", ""
	if hasUE {
		if ue.Status >= 500 || ue.UnverifiedSession() {
			return "unknown"
		}
		raw, msg = ue.Msg, refreshErrorText(ue)
	} else {
		raw = err.Error()
		msg = raw
	}
	lower := strings.ToLower(msg)

	// HTML 边缘拦截页优先判定：避免 CDN/WAF 页面中的无关文本误撞业务关键词。
	if isRefreshHTMLPage(lower) || isRefreshHTMLPage(strings.ToLower(raw)) {
		return "gateway401"
	}
	if IsRevokedRefresh(err) {
		return "revoked"
	}
	if strings.Contains(lower, "expired") || strings.Contains(msg, "已过期") ||
		(strings.Contains(msg, "过期") && !strings.Contains(msg, "未过期")) {
		return "expired"
	}
	if strings.Contains(lower, "invalid_grant") || strings.Contains(lower, "invalid grant") {
		return "invalid_grant"
	}
	if hasUE && (ue.Code == 12153 || ue.Kind == ErrSessionDead) || hasRefresh12153(raw, strings.ToLower(raw)) {
		return "12153"
	}
	if hasUE && (ue.Status == http.StatusUnauthorized || ue.Status == http.StatusForbidden || ue.Kind == ErrWafBlock) {
		return "gateway401"
	}
	return "unknown"
}

func isRefreshHTMLPage(lower string) bool {
	return strings.Contains(lower, "<!doctype html") ||
		strings.Contains(lower, "<html") ||
		(strings.Contains(lower, "<body") && strings.Contains(lower, "</body>")) ||
		(strings.Contains(lower, "<title>") && strings.Contains(lower, "</title>"))
}

func hasRefresh12153(msg, lower string) bool {
	if isRefreshHTMLPage(lower) {
		return false
	}
	const offline = "offline user session not found"
	if strings.HasPrefix(strings.TrimSpace(msg), "{") {
		if !strings.Contains(lower, "12153") && !strings.Contains(lower, offline) {
			return false
		}
		// Never scan request IDs, arbitrary nested data or a truncated response
		// for a code that would permanently disable the current login.
		env, _, err := decodeMaintenanceEnvelope([]byte(msg))
		return err == nil && (env.Code == 12153 || strings.Contains(strings.ToLower(env.Msg), offline))
	}
	return strings.Contains(lower, offline) || reRefresh12153.MatchString(msg)
}

// Keep error messages separate so a token reference in one field cannot
// turn an unrelated revocation in another field into a credential decision.
func refreshEnvelopeText(raw []byte) string {
	type detail struct {
		Msg, Message string
		Description  string `json:"error_description"`
		Revoked      *bool
	}
	var wire struct {
		detail
		Error json.RawMessage
		Data  json.RawMessage
	}
	if json.Unmarshal(raw, &wire) != nil {
		return ""
	}
	var data struct{ Error json.RawMessage }
	if len(wire.Data) > 0 && wire.Data[0] == '{' {
		_ = json.Unmarshal(wire.Data, &data)
	}
	fields := []string{wire.Msg, wire.Message, wire.Description}
	denied := wire.Revoked != nil && !*wire.Revoked
	for _, value := range []json.RawMessage{wire.Error, data.Error} {
		if !hasErrorField(value) {
			continue
		}
		var name string
		var d detail
		if json.Unmarshal(value, &name) == nil {
			fields = append(fields, name)
		} else if json.Unmarshal(value, &d) == nil {
			fields = append(fields, d.Msg, d.Message, d.Description)
			denied = denied || d.Revoked != nil && !*d.Revoked
		}
	}
	text := strings.TrimSpace(strings.Join(fields, "\n"))
	if denied && reRevocation.MatchString(text) {
		// Conflicting evidence is never confirmation.
		return "revoked=false"
	}
	return text
}

func refreshErrorText(ue *Error) string {
	if ue.businessMsg != "" {
		return ue.businessMsg
	}
	msg := strings.TrimSpace(ue.Msg)
	if strings.HasPrefix(msg, "{") || strings.HasPrefix(msg, "[") {
		return refreshEnvelopeText([]byte(msg))
	}
	return msg
}

// Accept affirmative statements only. In particular, expired-or-revoked,
// negative statements and unrelated access-token errors are ambiguous.
var reRevocation = regexp.MustCompile(`(?im)^[ \t]*(?:code=\d+ msg=)?(?:12153:[ \t]*)?` +
	`(?:refresh token failed:[ \t]*idsvc token:[ \t]*)?(?:invalid_grant:[ \t]*)?(?:the[ \t]+)?` +
	`(?:(refresh[ _])?token[ \t]+(?:(?:has been|is|was)[ \t]+)?revoked|(刷新令牌)已(?:吊销|撤销))` +
	`(?:[ \t]*\(http 401\))?[ \t]*[.!。！]?[ \t]*$`)

// IsRevokedRefresh is shared by enforcement and the diagnostic label.
// Only a complete token exchange error can quarantine a credential.
func IsRevokedRefresh(err error) bool {
	var ue *Error
	if !errors.As(err, &ue) || ue.LocalStop || ue.UnverifiedSession() || ue.restricted || ue.Kind == ErrWafBlock ||
		ue.Kind == ErrSoftRate || ue.Kind == ErrAccountFault || ue.Kind == ErrChannelRefused ||
		ue.Code == 429 || ue.Code == 11140 || ue.Code == 11128 {
		return false
	}
	if ue.Status >= 500 || ue.Status == 429 || (ue.Status >= 300 && ue.Status < 400) {
		return false
	}
	msg := refreshErrorText(ue)
	s := strings.ToLower(msg)
	if isRefreshHTMLPage(strings.ToLower(ue.Msg)) || isRefreshHTMLPage(s) {
		return false
	}
	// A bare "token" needs independent session or OAuth evidence.
	session := ue.Kind == ErrSessionDead || ue.Code == 12153 || hasRefresh12153(ue.Msg, strings.ToLower(ue.Msg)) ||
		strings.Contains(s, "invalid_grant")
	for _, match := range reRevocation.FindAllStringSubmatch(msg, -1) {
		if match[1] != "" || match[2] != "" || session {
			return true
		}
	}
	return false
}
