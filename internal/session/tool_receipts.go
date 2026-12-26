package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
)

// ToolReceipts is local to one validated request. An ID alone is insufficient:
// providers sometimes reuse short IDs for different operations.
type ToolReceipts map[string]ToolReceipt

type ToolReceipt struct {
	name         string
	fingerprint  [32]byte
	size         int
	blocks       [][32]byte
	counts       *[256]uint32
	stringBlocks map[[32]byte]struct{}
	Unknown      bool
}

type resultState uint8

const (
	completedResult resultState = iota
	unexecutedResult
	unknownResult
)

// A failure is not by itself proof that a side effect never happened.
// Only explicit non-execution is safe to retry without checking first.
func resultOf(content json.RawMessage, executed *bool, isError bool) resultState {
	if executed != nil {
		if !*executed {
			return unexecutedResult
		}
		if isError {
			return unknownResult
		}
		return completedResult
	}
	raw := bytes.TrimSpace(content)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || bytes.Equal(raw, []byte("[]")) || bytes.Equal(raw, []byte("{}")) {
		return unknownResult
	}
	if len(raw) <= 8192 {
		if raw[0] == '"' {
			var body string
			if json.Unmarshal(raw, &body) != nil {
				return unknownResult
			}
			text := strings.ToLower(strings.TrimSpace(body))
			switch text {
			case "":
				return unknownResult
			case "tool execution denied. no changes made.", "tool execution denied before execution.", "tool was not executed.", "工具未执行", "已拒绝执行，未做任何更改。":
				return unexecutedResult
			}
			if strings.HasPrefix(text, "error:") || strings.HasPrefix(text, "failed:") || strings.HasPrefix(text, "timeout") || strings.HasPrefix(text, "tool execution failed") {
				return unknownResult
			}
			raw = []byte(strings.TrimSpace(body))
		}
		var info struct {
			Executed *bool  `json:"executed"`
			Status   string `json:"status"`
			Success  *bool  `json:"success"`
			Error    any    `json:"error"`
		}
		if len(raw) > 0 && raw[0] == '{' && json.Unmarshal(raw, &info) == nil {
			if info.Executed != nil {
				if !*info.Executed {
					return unexecutedResult
				}
				return completedResult
			}
			switch strings.ToLower(info.Status) {
			case "not_executed", "denied_before_execution", "cancelled_before_execution":
				return unexecutedResult
			case "failed", "timeout", "unknown", "error", "cancelled":
				return unknownResult
			}
			if info.Success != nil && !*info.Success || info.Error != nil {
				return unknownResult
			}
		}
	}
	if isError {
		return unknownResult
	}
	return completedResult
}

// A block mismatch can disprove equality early. It can never prove that
// an action was performed. The final comparison uses full compact JSON,
// preserving spaces inside strings. No previous argument text is retained.
const receiptBlock = 256

func makeReceipt(name, args string, fp [32]byte, state resultState, reorderable bool) ToolReceipt {
	r := ToolReceipt{name: strings.TrimSpace(name), fingerprint: fp, Unknown: state == unknownResult}
	// Prefix blocks depend on key order. For reorderable objects a byte
	// count can only rule OUT a match, never confirm one.
	if reorderable && len(args) >= receiptBlock {
		r.counts = new([256]uint32)
		// Key order can change the position of a long string, but not the
		// blocks aligned relative to its opening quote.
		raw := []byte(args)
		var scan quotedBlocks
		for i, v := range raw {
			if scan.step(i, v) {
				if r.stringBlocks == nil {
					r.stringBlocks = make(map[[32]byte]struct{})
				}
				r.stringBlocks[sha256.Sum256(raw[i+1-receiptBlock:i+1])] = struct{}{}
			}
		}
	}
	var buf [receiptBlock]byte
	for i := 0; i < len(args); i++ {
		if args[i] <= ' ' {
			continue
		}
		if r.counts != nil {
			r.counts[args[i]]++
			r.size++
			continue
		}
		buf[r.size%receiptBlock] = args[i]
		r.size++
		if r.size%receiptBlock == 0 {
			r.blocks = append(r.blocks, sha256.Sum256(buf[:]))
		}
	}
	return r
}

// ReceiptCursor belongs to a single stream choice and tool-call index.
type ReceiptCursor struct {
	scanned, blockStart, count int
	different                  bool
	counts                     *[256]uint32
	quoted                     quotedBlocks
}

// step recognizes complete in-string blocks across arbitrary stream splits,
// including immediately after a backslash. Zero marks the outside of a string.
type quotedBlocks struct {
	start   int
	escaped bool
}

func (s *quotedBlocks) step(i int, v byte) bool {
	if s.start == 0 {
		if v == '"' {
			s.start = i + 1
		}
		return false
	}
	if s.escaped {
		s.escaped = false
	} else if v == '\\' {
		s.escaped = true
	} else if v == '"' {
		s.start = 0
		return false
	}
	return (i+1-s.start)%receiptBlock == 0
}

func (r ToolReceipts) Pending(id, name string, args []byte, c *ReceiptCursor) bool {
	if id == "" {
		return len(r) > 0
	}
	old, ok := r[id]
	if !ok || c.different || name != "" && strings.TrimSpace(name) != old.name {
		return false
	}
	for c.scanned < len(args) {
		v := args[c.scanned]
		c.scanned++
		if old.counts != nil && c.quoted.step(c.scanned-1, v) {
			block := sha256.Sum256(args[c.scanned-receiptBlock : c.scanned])
			if _, found := old.stringBlocks[block]; !found {
				c.different = true
				return false
			}
		}
		if v <= ' ' {
			continue
		}
		c.count++
		if c.count > old.size {
			c.different = true
			return false
		}
		if old.counts != nil {
			if c.counts == nil {
				c.counts = new([256]uint32)
			}
			c.counts[v]++
			if c.counts[v] > old.counts[v] {
				c.different = true
				return false
			}
			continue
		}
		if c.count%receiptBlock == 0 {
			var part [receiptBlock]byte
			n := 0
			for _, ch := range args[c.blockStart:c.scanned] {
				if ch > ' ' {
					part[n] = ch
					n++
				}
			}
			c.blockStart = c.scanned
			if sha256.Sum256(part[:]) != old.blocks[c.count/receiptBlock-1] {
				c.different = true
				return false
			}
		}
	}
	return true
}

func ToolFingerprint(name string, args []byte) ([32]byte, bool) {
	fp, _, ok := toolFingerprint(name, args)
	return fp, ok
}

func toolFingerprint(name string, args []byte) ([32]byte, bool, bool) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 256 || len(args) > 256<<10 {
		return [32]byte{}, false, false
	}
	var b bytes.Buffer
	b.WriteString(name)
	b.WriteByte(0)
	if err := json.Compact(&b, args); err != nil {
		return [32]byte{}, false, false
	}
	ordered, multi := orderToolObjects(b.Bytes()[len(name)+1:])
	copy(b.Bytes()[len(name)+1:], ordered)
	return sha256.Sum256(b.Bytes()), multi, true
}
func (r ToolReceipts) Matches(id, name string, args []byte) bool {
	want, ok := r[id]
	if !ok {
		return false
	}
	got, valid := ToolFingerprint(name, args)
	return valid && got == want.fingerprint
}
