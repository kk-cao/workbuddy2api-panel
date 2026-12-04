package upstream

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

const maxExtErrorFieldRunes = 300

// FormatExtErrorMessage 展开 WorkBuddy extError 中的真实报错信息到顶层 msg，
// 并剔除可能包含整段原始请求/响应体的 Request/Response 调试字段。
func FormatExtErrorMessage(rawBody string) (enriched string, changed bool) {
	obj, ok := decodeExtErrorObject(rawBody)
	if !ok {
		return rawBody, false
	}
	if _, hasErr := obj["error"]; hasErr {
		return rawBody, false
	}
	msg, ok := obj["msg"].(string)
	if !ok || strings.TrimSpace(msg) == "" {
		return rawBody, false
	}
	ext, ok := obj["extError"].(map[string]any)
	if !ok || ext == nil {
		return rawBody, false
	}

	more := ""
	if rawExtMsg, ok := ext["message"].(string); ok {
		collapsed := collapseExtSpaces(rawExtMsg)
		if collapsed != "" && !containsFolded(msg, collapsed) {
			candidate := truncateExtRunes(collapsed, maxExtErrorFieldRunes)
			if !containsFolded(msg, candidate) {
				more = candidate
			}
		}
	}

	var named []string
	paramVal := ""
	if rawParam, ok := ext["param"].(string); ok {
		paramVal = truncateExtRunes(collapseExtSpaces(rawParam), maxExtErrorFieldRunes)
		if paramVal != "" {
			named = append(named, "param "+paramVal)
		}
	}

	// 仅在已提取出具体 message 或 param 时才附带 provider code，避免仅因泛化 code（如 400001）做无意义改写。
	if more != "" || paramVal != "" {
		topCode := jsonScalarCodeString(obj["code"])
		extCode := jsonScalarCodeString(ext["code"])
		if extCode != "" && extCode != topCode {
			named = append(named, "model provider's code "+extCode)
		}
	}

	if more == "" && len(named) == 0 {
		return rawBody, false
	}

	newMsg := msg
	if more != "" {
		newMsg += ": " + more
	}
	if len(named) > 0 {
		newMsg += " (" + strings.Join(named, ", ") + ")"
	}

	obj["msg"] = newMsg
	for k := range ext {
		if strings.EqualFold(k, "request") || strings.EqualFold(k, "response") {
			delete(ext, k)
		}
	}

	out, err := marshalNoEscapeHTML(obj)
	if err != nil {
		return rawBody, false
	}
	return string(out), true
}

// ExtractUpstreamRequestID 从错误或响应 JSON 的顶层或 data 子对象提取 requestId/request_id。
func ExtractUpstreamRequestID(rawBody string) string {
	obj, ok := decodeExtErrorObject(rawBody)
	if !ok {
		return ""
	}
	if id := firstTrimmedString(obj, "requestId", "request_id"); id != "" {
		return id
	}
	if data, ok := obj["data"].(map[string]any); ok && data != nil {
		return firstTrimmedString(data, "requestId", "request_id")
	}
	return ""
}

func decodeExtErrorObject(rawBody string) (map[string]any, bool) {
	if strings.TrimSpace(rawBody) == "" {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(rawBody))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return obj, true
}

func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func collapseExtSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateExtRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

func containsFolded(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	ln := strings.ToLower(needle)
	return strings.Contains(strings.ToLower(haystack), ln) ||
		strings.Contains(strings.ToLower(collapseExtSpaces(haystack)), ln)
}

func jsonScalarCodeString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return strings.TrimSpace(x.String())
	default:
		return ""
	}
}

func firstTrimmedString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := obj[k].(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}
