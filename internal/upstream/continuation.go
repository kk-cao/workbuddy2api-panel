package upstream

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Only the first plain-text choice of an explicit network continuation can
// overlap. No fuzzy matching, prompt cache or cross-request state.
type continuationGuard struct {
	candidates []string
	pending    []pendingText
	prefix     string
	size       int
}

type pendingText struct {
	obj, delta map[string]any
	raw        string
}

func WithContinuationTail(previous string) StreamOption {
	return func(o *streamOptions) { o.continuation = newContinuationGuard(previous) }
}

func newContinuationGuard(previous string) *continuationGuard {
	if previous == "" || len(previous) > 1024 {
		return nil
	}
	// Start at a sentence boundary. Avoid code, tables, command lines and tiny phrases.
	var candidates []string
	start := true
	for i, r := range previous {
		if start && !unicode.IsSpace(r) {
			tail := previous[i:]
			if plainSentence(tail) {
				candidates = append(candidates, tail)
			}
		}
		start = strings.ContainsRune("。！？.!?", r) || (start && unicode.IsSpace(r))
	}
	if len(candidates) == 0 {
		return nil
	}
	return &continuationGuard{candidates: candidates}
}

func plainSentence(s string) bool {
	if len(s) > 768 || strings.ContainsAny(s, "`{}[]<>#|=\\/_*;$():\t\r\n") {
		return false
	}
	letters, han := 0, 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			letters++
		}
		if unicode.Is(unicode.Han, r) {
			han++
		}
	}
	last, _ := utf8.DecodeLastRuneInString(s)
	if strings.ContainsRune("。！？.!?", last) {
		return letters >= 28 || (letters >= 12 && han >= 8)
	}
	// A cut can occur inside a sentence. Require a longer exact text match
	// and a plain letter at the cut, never a partial number or an operator.
	return unicode.IsLetter(last) && (han >= 16 || letters >= 40)
}

// The longest eligible suffix wins. A complete replay without any new content
// is passed through, since an empty reply can trigger another client retry.
func (g *continuationGuard) match(start string) (trim int, wait bool) {
	for _, candidate := range g.candidates {
		if strings.HasPrefix(candidate, start) {
			return 0, true
		}
		if strings.HasPrefix(start, candidate) {
			if strings.TrimSpace(start[len(candidate):]) == "" {
				return 0, true
			}
			return len(candidate), false
		}
	}
	return 0, false
}

// TrimContinuation applies the same rule to a non-streaming fallback, if any.
func TrimContinuation(resp map[string]any, previous string) {
	g := newContinuationGuard(previous)
	if g == nil {
		return
	}
	choices, _ := resp["choices"].([]any)
	if len(choices) != 1 {
		return
	}
	ch, _ := choices[0].(map[string]any)
	msg, _ := ch["message"].(map[string]any)
	if ch["finish_reason"] != "stop" || msg["tool_calls"] != nil || msg["function_call"] != nil {
		return
	}
	text, _ := msg["content"].(string)
	if n, _ := g.match(text); n > 0 {
		msg["content"] = text[n:]
	}
}

type forwardChunk func(map[string]any, string) error

func (g *continuationGuard) flush(trim int, send forwardChunk) error {
	pending := g.pending
	*g = continuationGuard{}
	for _, frame := range pending {
		if trim > 0 {
			s := frame.delta["content"].(string)
			n := min(len(s), trim)
			frame.delta["content"] = s[n:]
			trim -= n
		}
		if err := send(frame.obj, frame.raw); err != nil {
			return err
		}
	}
	return nil
}

// Buffer only a still-plausible match at the start of this reply. On any
// ambiguity release every original frame in order, including on error or EOF.
func (g *continuationGuard) forward(obj map[string]any, raw string, send forwardChunk) error {
	if len(g.candidates) == 0 {
		return send(obj, raw)
	}
	pass := func() error {
		if err := g.flush(0, send); err != nil {
			return err
		}
		return send(obj, raw)
	}
	choices, _ := obj["choices"].([]any)
	if len(choices) != 1 || len(g.pending) >= 96 || g.size+len(raw) > 48<<10 {
		return pass()
	}
	ch, _ := choices[0].(map[string]any)
	delta, _ := ch["delta"].(map[string]any)
	if i, ok := ch["index"].(float64); ok && i != 0 {
		return pass()
	}
	finished := hasAnyFinishReason(obj)
	if delta == nil || delta["tool_calls"] != nil || delta["function_call"] != nil || (finished && ch["finish_reason"] != "stop") {
		return pass()
	}
	content, _ := delta["content"].(string)
	if content == "" {
		if len(g.pending) == 0 && !finished {
			return send(obj, raw)
		}
		return pass()
	}
	if delta["reasoning_content"] != nil || delta["reasoning"] != nil || delta["refusal"] != nil {
		return pass()
	}
	g.pending = append(g.pending, pendingText{obj, delta, raw})
	g.size += len(raw)
	g.prefix += content
	trim, wait := g.match(g.prefix)
	if wait && !finished && len(g.prefix) <= 1024 {
		return nil
	}
	return g.flush(trim, send)
}
