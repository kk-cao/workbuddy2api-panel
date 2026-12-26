package session

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Analysis never retains the full request body or message history. The only
// optional text excerpt is a bounded, request-local Hermes continuation tail.
type Analysis struct {
	Model, Conversation, Key, Turn string
	Stream, HasImage, IncludeUsage bool
	Tools                          map[string]bool
	Completed                      ToolReceipts // acknowledged calls from this turn, only digests of arguments
	InterruptedTail                string       // bounded, request-local, never logged or persisted
}

type namedFunction struct {
	Arguments json.RawMessage `json:"arguments"`
	Name      string          `json:"name"`
}
type declaredTool struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Function *namedFunction `json:"function"`
}

func (a *Analysis) addTool(name string) {
	if name == "" {
		return
	}
	if a.Tools == nil {
		a.Tools = map[string]bool{}
	}
	a.Tools[name] = true
}

// AnalyzeRequest scans the incoming envelope once. Decode content only where
// needed for the two keys, or to inspect multimodal part types.
func AnalyzeRequest(body []byte) (Analysis, error) {
	var envelope struct {
		Model         string `json:"model"`
		Stream        bool   `json:"stream"`
		StreamOptions struct {
			Include *bool `json:"include_usage"`
		} `json:"stream_options"`
		Meta              map[string]any  `json:"metadata"`
		Conversation      string          `json:"conversation_id"`
		ConversationCamel string          `json:"conversationId"`
		CacheKey          string          `json:"prompt_cache_key"`
		User              string          `json:"user"`
		UserID            string          `json:"user_id"`
		Tools             []declaredTool  `json:"tools"`
		Functions         []namedFunction `json:"functions"`
		Messages          []struct {
			Executed     *bool           `json:"executed"`
			IsError      bool            `json:"is_error"`
			ToolID       string          `json:"tool_call_id"`
			Role         string          `json:"role"`
			Content      json.RawMessage `json:"content"`
			Calls        []declaredTool  `json:"tool_calls"`
			FunctionCall *namedFunction  `json:"function_call"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return Analysis{}, err
	}
	a := Analysis{Model: envelope.Model, Stream: envelope.Stream, IncludeUsage: envelope.StreamOptions.Include == nil || *envelope.StreamOptions.Include}
	for _, v := range []string{strOrEmpty(envelope.Meta["conversation_id"]), strOrEmpty(envelope.Meta["conversationId"]), envelope.Conversation, envelope.ConversationCamel} {
		if v != "" {
			a.Conversation = v
			break
		}
	}
	if n := len(envelope.Messages); n >= 2 {
		prev, last := envelope.Messages[n-2], envelope.Messages[n-1]
		if last.Role == "user" && prev.Role == "assistant" && len(prev.Calls) == 0 && prev.FunctionCall == nil {
			a.InterruptedTail = hermesInterruptedTail(prev.Content, last.Content)
		}
	}
	a.Key = a.Conversation
	if a.Key == "" {
		a.Key = envelope.CacheKey
	}
	derive := a.Key == "" && strOrEmpty(envelope.Meta["user_id"]) == "" && envelope.UserID == ""
	for _, tool := range envelope.Tools {
		if tool.Function != nil && tool.Function.Name != "" {
			a.addTool(tool.Function.Name)
		} else {
			a.addTool(tool.Name)
		}
	}
	for _, f := range envelope.Functions {
		a.addTool(f.Name)
	}
	// Search only the current turn. A normal new user message is a hard
	// boundary, while a confirmed network continuation belongs to the old turn.
	var results map[string]resultState
	for i := len(envelope.Messages) - 1; i >= 0; i-- {
		m := envelope.Messages[i]
		if m.Role == "user" {
			if i > 0 && envelope.Messages[i-1].Role == "assistant" && isHermesNetworkNudge(m.Content) {
				continue
			}
			break
		}
		if m.Role == "tool" && m.ToolID != "" && len(m.ToolID) <= 256 && len(results) < 64 {
			if results == nil {
				results = map[string]resultState{}
			}
			if _, exists := results[m.ToolID]; !exists {
				results[m.ToolID] = resultOf(m.Content, m.Executed, m.IsError)
			}
		}
		if m.Role == "assistant" && len(results) > 0 {
			for _, c := range m.Calls {
				state, hasResult := results[c.ID]
				if !hasResult || c.Function == nil || len(a.Completed) >= 64 {
					continue
				}
				delete(results, c.ID)
				if state == unexecutedResult {
					continue
				}
				if _, newer := a.Completed[c.ID]; newer {
					continue
				}
				var args string
				if len(c.Function.Arguments) > 256<<10 || json.Unmarshal(c.Function.Arguments, &args) != nil {
					continue
				}
				if fp, reorderable, ok := toolFingerprint(c.Function.Name, []byte(args)); ok {
					if a.Completed == nil {
						a.Completed = ToolReceipts{}
					}
					a.Completed[c.ID] = makeReceipt(c.Function.Name, args, fp, state, reorderable)
				}
			}
		}
	}
	lastUser := -1
	system, first := "", ""
	for i, m := range envelope.Messages {
		if m.Role == "user" {
			lastUser = i
		}
		if derive && ((m.Role == "user" && first == "") || ((m.Role == "system" || m.Role == "developer") && system == "")) {
			var content any
			if json.Unmarshal(m.Content, &content) == nil {
				if m.Role == "user" {
					first = userContentSignature(content)
				} else {
					system = messageText(content)
				}
			}
		}
		if !a.HasImage && len(m.Content) > 0 && m.Content[0] == '[' {
			var parts []struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(m.Content, &parts) == nil {
				for _, part := range parts {
					if part.Type == "image_url" {
						a.HasImage = true
						break
					}
				}
			}
		}
		if m.FunctionCall != nil {
			a.addTool(m.FunctionCall.Name)
		}
		for _, call := range m.Calls {
			if call.Function != nil {
				a.addTool(call.Function.Name)
			}
		}
	}
	if lastUser >= 0 {
		if sig := contentSignature(envelope.Messages[lastUser].Content); sig != "" {
			a.Turn = fmt.Sprintf("u%d:%s", lastUser, sig)
		}
	}
	if derive && first != "" {
		a.Key = deriveTextKey(system, first, envelope.User)
	}
	return a, nil
}

// Identify the exact network-continuation turn sent by Hermes. Normal follow-ups,
// output-length nudges, dropped-tool retries and user-supplied "continue" never match.
// Never send this marker or store response text across requests.
const hermesNetworkNudge = "[System: The previous response was cut off by a network error mid-stream — a transport " +
	"interruption, NOT a change in your capabilities. Your tools are still fully available; call " +
	"them as normal and ignore any earlier claim that you lack tool access. Continue the task " +
	"from where you left off. Do not restart or repeat prior text.]"

func isHermesNetworkNudge(raw json.RawMessage) bool {
	if len(raw) < len(hermesNetworkNudge)+2 || len(raw) > 512 {
		return false
	}
	var marker string
	return json.Unmarshal(raw, &marker) == nil && marker == hermesNetworkNudge
}

func hermesInterruptedTail(prior, nudge json.RawMessage) string {
	var body string
	if !isHermesNetworkNudge(nudge) || len(prior) > 64<<10 || json.Unmarshal(prior, &body) != nil {
		return ""
	}
	if strings.Contains(body, "```") || strings.Contains(body, "~~~") {
		return ""
	}
	// Only inspect a bounded final line. Never cut in the middle of a rune or word.
	if i := strings.LastIndexByte(body, '\n'); i >= 0 {
		body = body[i+1:]
	}
	if len(body) > 1024 {
		body = body[len(body)-1024:]
		i := strings.IndexAny(body, "。！？.!?")
		if i < 0 {
			return ""
		}
		body = strings.TrimLeft(body[i:], "。！？.!? ")
	}
	return strings.Clone(body)
}
