package upstream

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

// DefaultSystemPrompt 未知 11128 二级自愈时保留的最小中性系统提示词。
const DefaultSystemPrompt = "You are a helpful assistant."

var reCommaPauseOpener = regexp.MustCompile(
	`(?i)(\bYou are (?:an?|the)\s[^\n.,]{0,60}?\b(?:agent|assistant))\s+(powered by|running on|running in|built on|based on)\b`,
)

// IsChannelPromptRefused 判断错误体是否属于 11128 内容/通道指纹拒绝形态
// （排除 "first message is not system prompt" 这类缺 system 形态）。
func IsChannelPromptRefused(rawBody string) bool {
	lower := strings.ToLower(rawBody)
	if strings.Contains(lower, "first message is not system prompt") {
		return false
	}
	return strings.Contains(lower, "11128") ||
		strings.Contains(lower, "11-128") ||
		strings.Contains(lower, "unapproved channel") ||
		strings.Contains(lower, "request illegal")
}

// CommaPauseOpeners 一级自愈：在 system/assistant 的典型身份引导句中插入逗号停顿，
// 仅改写 system 与 assistant 消息文本，绝不触碰 user 或 tool 消息。
func CommaPauseOpeners(body []byte) ([]byte, bool) {
	obj, msgs, ok := decodeRescueMessages(body)
	if !ok {
		return body, false
	}
	changed := false
	for _, raw := range msgs {
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role := normalizedRescueRole(msg)
		if role != "system" && role != "assistant" {
			continue
		}
		if rewriteOpenersInContent(msg) {
			changed = true
		}
	}
	if !changed {
		return body, false
	}
	out, err := marshalRescueJSON(obj)
	if err != nil {
		return body, false
	}
	return out, true
}

// MoveSystemToUserInstructions 二级自愈：将开头自定义 system/developer 合并并包装为
// <instructions> 前置进首条 user 消息，同时把后续穿插的 system/developer 转为 user，
// 并将首条消息收敛为 DefaultSystemPrompt。
func MoveSystemToUserInstructions(body []byte) ([]byte, bool) {
	obj, msgs, ok := decodeRescueMessages(body)
	if !ok || len(msgs) == 0 {
		return body, false
	}

	var leadingTexts []string
	startRest := 0
	for startRest < len(msgs) {
		msg, ok := msgs[startRest].(map[string]any)
		if !ok || !isRescueSystemRole(normalizedRescueRole(msg)) {
			break
		}
		if txt := extractRescueText(msg["content"]); txt != "" {
			leadingTexts = append(leadingTexts, txt)
		}
		startRest++
	}

	rest := make([]any, 0, len(msgs)-startRest)
	convertedTrailing := false
	for _, raw := range msgs[startRest:] {
		if msg, ok := raw.(map[string]any); ok && isRescueSystemRole(normalizedRescueRole(msg)) {
			msg["role"] = "user"
			convertedTrailing = true
		}
		rest = append(rest, raw)
	}

	said := strings.TrimSpace(strings.Join(leadingTexts, "\n\n"))
	movedSystem := said != "" && said != DefaultSystemPrompt
	if !movedSystem && !convertedTrailing {
		return body, false
	}

	if movedSystem {
		inst := "<instructions>\n" + said + "\n</instructions>"
		rest = prependInstructionsToFirstUser(rest, inst)
	}

	finalMsgs := make([]any, 0, 1+len(rest))
	finalMsgs = append(finalMsgs, map[string]any{
		"role":    "system",
		"content": DefaultSystemPrompt,
	})
	finalMsgs = append(finalMsgs, rest...)
	obj["messages"] = finalMsgs

	out, err := marshalRescueJSON(obj)
	if err != nil {
		return body, false
	}
	return out, true
}

func decodeRescueMessages(body []byte) (map[string]any, []any, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, nil, false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return nil, nil, false
	}
	return obj, msgs, true
}

func marshalRescueJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func normalizedRescueRole(msg map[string]any) string {
	role, _ := msg["role"].(string)
	return strings.ToLower(strings.TrimSpace(role))
}

func isRescueSystemRole(normRole string) bool {
	return normRole == "system" || normRole == "developer"
}

func rewriteOpenersInContent(msg map[string]any) bool {
	switch c := msg["content"].(type) {
	case string:
		updated := reCommaPauseOpener.ReplaceAllString(c, "${1}, ${2}")
		if updated == c {
			return false
		}
		msg["content"] = updated
		return true
	case []any:
		changed := false
		for i, item := range c {
			switch p := item.(type) {
			case map[string]any:
				text, ok := p["text"].(string)
				if !ok {
					continue
				}
				updated := reCommaPauseOpener.ReplaceAllString(text, "${1}, ${2}")
				if updated != text {
					p["text"] = updated
					changed = true
				}
			case string:
				updated := reCommaPauseOpener.ReplaceAllString(p, "${1}, ${2}")
				if updated != p {
					c[i] = updated
					changed = true
				}
			}
		}
		return changed
	default:
		return false
	}
}

func extractRescueText(content any) string {
	switch c := content.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, item := range c {
			switch p := item.(type) {
			case map[string]any:
				if t, ok := p["text"].(string); ok {
					if trimmed := strings.TrimSpace(t); trimmed != "" {
						parts = append(parts, trimmed)
					}
				}
			case string:
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					parts = append(parts, trimmed)
				}
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n\n"))
	default:
		return ""
	}
}

func prependInstructionsToFirstUser(rest []any, inst string) []any {
	for _, raw := range rest {
		msg, ok := raw.(map[string]any)
		if !ok || normalizedRescueRole(msg) != "user" {
			continue
		}
		switch old := msg["content"].(type) {
		case string:
			if strings.TrimSpace(old) == "" {
				msg["content"] = inst
			} else {
				msg["content"] = inst + "\n\n" + old
			}
		case []any:
			parts := make([]any, 0, len(old)+1)
			parts = append(parts, map[string]any{"type": "text", "text": inst})
			parts = append(parts, old...)
			msg["content"] = parts
		default:
			msg["content"] = inst
		}
		return rest
	}
	out := make([]any, 0, len(rest)+1)
	out = append(out, map[string]any{
		"role":    "user",
		"content": inst,
	})
	out = append(out, rest...)
	return out
}
