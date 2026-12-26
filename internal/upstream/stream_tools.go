package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
)

// StreamReport 仅记录收尾状态。工具名和参数不进入日志或归档。
type StreamReport struct {
	ToolOutput      bool // the downstream may have received part of a tool call
	ExplicitErrors  bool // 仅在需要新断流语义的调用方开启
	IncompleteTools bool
	MissingTerminal bool
}

func WithStreamReport(report *StreamReport) StreamOption {
	return func(o *streamOptions) { o.report = report }
}

type callParts struct {
	checking bool
	cursor   session.ReceiptCursor
	name, id string
	named    bool
	args     bytes.Buffer
}

type choiceCalls struct {
	byIndex map[int]*callParts
	byID    map[string]*callParts
	last    *callParts
}

type toolStream struct {
	history   session.ToolReceipts
	pending   int
	review    bool
	choices   map[int]*choiceCalls
	remaining int
	overflow  bool
}

const maxObservedToolBytes = 4 << 20

// 同一调用可先给 id 和 index，后续只给其中之一。无标识的续片归入该 choice 的最近调用。
func (s *toolStream) observe(choice int, tc map[string]any) {
	if s.choices == nil {
		s.choices = make(map[int]*choiceCalls)
		s.remaining = maxObservedToolBytes
	}
	c := s.choices[choice]
	if c == nil {
		c = &choiceCalls{byIndex: make(map[int]*callParts), byID: make(map[string]*callParts)}
		s.choices[choice] = c
	}
	index, indexed := tc["index"].(float64)
	id, _ := tc["id"].(string)
	var part *callParts
	if indexed {
		part = c.byIndex[int(index)]
	}
	if part == nil && id != "" {
		part = c.byID[id]
	}
	if !indexed && (id == "" || (part == nil && c.last != nil && c.last.id == "")) {
		part = c.last
	}
	if part == nil {
		part = new(callParts)
		if !indexed && id == "" {
			c.byIndex[0] = part
		}
	}
	if indexed {
		c.byIndex[int(index)] = part
	}
	if id != "" {
		c.byID[id] = part
		part.id = id
	}
	c.last = part
	fn, _ := tc["function"].(map[string]any)
	if part.named {
		delete(fn, "name")
	} else if name, _ := fn["name"].(string); strings.TrimSpace(name) != "" {
		part.named = true
		part.name = name
	}
	// 每个请求至多额外保留 4 MiB 参数。超过观察上限仍原样转发，不据此误报截断。
	if args, _ := fn["arguments"].(string); args != "" && !s.overflow {
		if len(args) > s.remaining {
			s.overflow = true
			return
		}
		s.remaining -= len(args)
		part.args.WriteString(args)

	}
	if len(s.history) > 0 {
		pending := s.history.Pending(part.id, part.name, part.args.Bytes(), &part.cursor)
		if pending != part.checking {
			if pending {
				s.pending++
			} else {
				s.pending--
			}
			part.checking = pending
		}
		s.review = s.pending > 0
	}
}

func (s *toolStream) incomplete() bool {
	checked := make(map[*callParts]bool)
	invalid := func(p *callParts) bool {
		if checked[p] {
			return false
		}
		checked[p] = true
		args := bytes.TrimSpace(p.args.Bytes())
		return !p.named || (!s.overflow && len(args) > 0 && !json.Valid(args))
	}
	for _, c := range s.choices {
		for _, p := range c.byIndex {
			if invalid(p) {
				return true
			}
		}
		for _, p := range c.byID {
			if invalid(p) {
				return true
			}
		}
	}
	return false
}

// HasToolOutput reports structured operations, never similarity to text.
func HasToolOutput(obj map[string]any) bool {
	choices, _ := obj["choices"].([]any)
	for _, v := range choices {
		choice, _ := v.(map[string]any)
		for _, key := range []string{"message", "delta"} {
			m, _ := choice[key].(map[string]any)
			if hasNonEmptyToolCalls(m["tool_calls"]) {
				return true
			}
			if f, _ := m["function_call"].(map[string]any); len(f) > 0 {
				return true
			}
		}
	}
	return false
}

// A client should check the existing tool result before retrying this turn.
var ErrToolReplay = errors.New("tool call already has a result in this turn")
var ErrToolUnknown = errors.New("previous tool result is uncertain; check its effects before retrying")
var ErrToolReviewLimit = errors.New("ambiguous tool call exceeded replay verification buffer")

func WithToolReceipts(receipts session.ToolReceipts) StreamOption {
	return func(o *streamOptions) { o.receipts = receipts }
}

func receiptError(receipts session.ToolReceipts, id, name string, args []byte) error {
	if !receipts.Matches(id, name, args) {
		return nil
	}
	if receipts[id].Unknown {
		return ErrToolUnknown
	}
	return ErrToolReplay
}
func CheckToolReceipts(resp map[string]any, receipts session.ToolReceipts) error {
	if len(receipts) == 0 {
		return nil
	}
	choices, _ := resp["choices"].([]any)
	for _, v := range choices {
		choice, _ := v.(map[string]any)
		msg, _ := choice["message"].(map[string]any)
		check := func(call map[string]any) error {
			id, _ := call["id"].(string)
			if _, ok := receipts[id]; !ok {
				return nil
			}
			fn, _ := call["function"].(map[string]any)
			name, _ := fn["name"].(string)
			args, _ := fn["arguments"].(string)
			return receiptError(receipts, id, name, []byte(args))
		}
		switch calls := msg["tool_calls"].(type) {
		case []map[string]any:
			for _, call := range calls {
				if err := check(call); err != nil {
					return err
				}
			}
		case []any:
			for _, v := range calls {
				call, _ := v.(map[string]any)
				if err := check(call); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *toolStream) receiptError() error {
	for _, choice := range s.choices {
		for id, part := range choice.byID {
			if err := receiptError(s.history, id, part.name, part.args.Bytes()); err != nil {
				return err
			}
		}
	}
	return nil
}
