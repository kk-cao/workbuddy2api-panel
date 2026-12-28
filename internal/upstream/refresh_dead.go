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

// Extract only error fields from complete JSON. Scanning raw JSON would
// interpret field names (e.g. "revoked":false), metadata and partial strings
// as evidence that a credential was revoked.
func refreshEnvelopeText(raw []byte) string {
	var wire struct {
		Msg         string
		Message     string
		Error       json.RawMessage
		Description string `json:"error_description"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return ""
	}
	var name string
	if len(wire.Error) > 0 && json.Unmarshal(wire.Error, &name) != nil {
		var detail struct{ Msg, Message string }
		if json.Unmarshal(wire.Error, &detail) == nil {
			name = detail.Msg + " " + detail.Message
		}
	}
	return strings.TrimSpace(strings.Join([]string{wire.Msg, wire.Message, name, wire.Description}, " "))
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

// IsRevokedRefresh is shared by enforcement and the diagnostic label.
// Only a complete token exchange error can quarantine a credential.
func IsRevokedRefresh(err error) bool {
	var ue *Error
	if !errors.As(err, &ue) || ue.LocalStop || ue.restricted || ue.Kind == ErrWafBlock {
		return false
	}
	if ue.Status >= 500 || ue.Status == 429 || (ue.Status >= 300 && ue.Status < 400) {
		return false
	}
	msg := refreshErrorText(ue)
	s := strings.ToLower(msg)
	if isRefreshHTMLPage(strings.ToLower(ue.Msg)) || isRefreshHTMLPage(s) || strings.Contains(s, "not revoked") || strings.Contains(s, "not been revoked") || strings.Contains(s, "未吊销") || strings.Contains(s, "未撤销") {
		return false
	}
	return (ue.Kind == ErrSessionDead || ue.Code == 12153 || hasRefresh12153(ue.Msg, strings.ToLower(ue.Msg)) || strings.Contains(s, "refresh token") || strings.Contains(s, "refresh_token") || strings.Contains(s, "invalid_grant") || strings.Contains(s, "刷新令牌")) &&
		(strings.Contains(s, "revoked") || strings.Contains(s, "已吊销") || strings.Contains(s, "已撤销"))
}
