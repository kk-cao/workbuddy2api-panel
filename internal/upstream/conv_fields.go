// conv_fields.go 把会话轮级字段写入出站请求体最后一条 user 消息，
// 与请求头 X-Conversation-Request-ID 保持头体一致（历史消息不编造）。
package upstream

import (
	"encoding/json"
	"strings"
)

const agentCLI = "cli"

// injectConversationFields 在已改写的出站 body 上补会话轮级字段（字节入口）。
func injectConversationFields(body []byte, convReqID string) []byte {
	if len(body) == 0 || convReqID == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	if !injectConversationFieldsObj(obj, convReqID) {
		return body
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// injectConversationFieldsObj 在已解析的 obj 上为最后一条 user 消息补 conversationRequestId /
// startsNewUserRequest / agent，返回是否产生修改；客户端已带非空 conversationRequestId 时不覆盖。
func injectConversationFieldsObj(obj map[string]any, convReqID string) bool {
	if obj == nil || convReqID == "" {
		return false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return false
	}
	idx := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		m, ok := msgs[i].(map[string]any)
		if !ok {
			continue
		}
		if role, _ := m["role"].(string); strings.EqualFold(strings.TrimSpace(role), "user") {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false
	}
	cur, ok := msgs[idx].(map[string]any)
	if !ok {
		return false
	}
	if v, _ := cur["conversationRequestId"].(string); v != "" {
		return false
	}
	cur["conversationRequestId"] = convReqID
	cur["startsNewUserRequest"] = true
	if v, _ := cur["agent"].(string); v == "" {
		cur["agent"] = agentCLI
	}
	msgs[idx] = cur
	obj["messages"] = msgs
	return true
}

// stampHistoryTrace 为请求体中历史 assistant / tool 消息补全 traceId，并为 tool 消息补全 agent="cli"。
// 已有非空字段不覆盖，不伪造 messageId/stepSeq/model 等动态事实；若无任何变更则原样返回原切片。
func stampHistoryTrace(body []byte, traceID string) []byte {
	traceID = strings.TrimSpace(traceID)
	if len(body) == 0 || traceID == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return body
	}
	changed := false
	for i, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "assistant":
			if !hasNonEmptyString(m, "traceId") {
				m["traceId"] = traceID
				msgs[i] = m
				changed = true
			}
		case "tool":
			msgChanged := false
			if !hasNonEmptyString(m, "traceId") {
				m["traceId"] = traceID
				msgChanged = true
			}
			if !hasNonEmptyString(m, "agent") {
				m["agent"] = agentCLI
				msgChanged = true
			}
			if msgChanged {
				msgs[i] = m
				changed = true
			}
		}
	}
	if !changed {
		return body
	}
	obj["messages"] = msgs
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

func hasNonEmptyString(m map[string]any, key string) bool {
	v, ok := m[key].(string)
	return ok && strings.TrimSpace(v) != ""
}
