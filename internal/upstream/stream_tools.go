package upstream

import (
	"bytes"
	"encoding/json"
	"strings"
)

// StreamReport 仅记录收尾状态。工具名和参数不进入日志或归档。
type StreamReport struct {
	ExplicitErrors  bool // 仅在需要新断流语义的调用方开启
	IncompleteTools bool
	MissingTerminal bool
}

func WithStreamReport(report *StreamReport) StreamOption {
	return func(o *streamOptions) { o.report = report }
}

type callParts struct {
	named bool
	args  bytes.Buffer
}

type choiceCalls struct {
	byIndex map[int]*callParts
	byID    map[string]*callParts
	last    *callParts
}

type toolStream struct {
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
	if !indexed && id == "" {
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
	}
	c.last = part
	fn, _ := tc["function"].(map[string]any)
	if part.named {
		delete(fn, "name")
	} else if name, _ := fn["name"].(string); strings.TrimSpace(name) != "" {
		part.named = true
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
