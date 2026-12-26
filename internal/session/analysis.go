package session

import (
	"encoding/json"
	"fmt"
)

// Analysis contains derived fields only. It never retains the request body or a
// decoded copy of the message history after analysis.
type Analysis struct {
	Model, Conversation, Key, Turn string
	Stream, HasImage, IncludeUsage bool
	Tools                          map[string]bool
}

type namedFunction struct {
	Name string `json:"name"`
}
type declaredTool struct {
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
