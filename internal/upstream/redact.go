// redact.go 出站 Prompt 双向脱敏：按请求隔离 RedactScope，确定性占位符 {{KIND_xxxxxxxx}}
// 保护前缀缓存（撞 hash 自动加 _2 后缀），流式按 (choice, field, tool) 分桶缓冲并在终止帧前排空。
package upstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

type redactConfig struct {
	enabled bool
	words   []string // 去空白、去重、按长度降序
	allow   map[string]bool
}

var (
	activeRedact atomic.Pointer[redactConfig]

	reRedactBuiltin = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"KEY", regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)},
		{"EMAIL", regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
		{"PHONE", regexp.MustCompile(`(?:\+?86[-\s]?)?1[3-9]\d{9}`)},
	}

	redactKinds         = [...]string{"WORD", "KEY", "EMAIL", "PHONE"}
	reRedactPlaceholder = regexp.MustCompile(`\{\{(?:WORD|KEY|EMAIL|PHONE)_[0-9a-f]{8}(?:_[0-9]+)?\}\}`)
)

// RedactScope 单次请求的独立脱敏映射作用域：只允许还原本次请求生成的占位符，
// 请求结束后随 GC 回收，杜绝跨请求明文泄露与全局清表断流。
type RedactScope struct {
	mu     sync.RWMutex
	toOrig map[string]string // placeholder -> raw
	toPH   map[string]string // kind+"\x00"+raw -> placeholder
}

func newRedactScope() *RedactScope {
	return &RedactScope{
		toOrig: map[string]string{},
		toPH:   map[string]string{},
	}
}

// HasEntries 报告当前请求作用域是否实际记录了脱敏替换项。
func (s *RedactScope) HasEntries() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	n := len(s.toOrig)
	s.mu.RUnlock()
	return n > 0
}

func (s *RedactScope) store(kind, raw string) string {
	key := kind + "\x00" + raw
	s.mu.RLock()
	if ph, ok := s.toPH[key]; ok {
		s.mu.RUnlock()
		return ph
	}
	s.mu.RUnlock()

	baseHex := redactHashPrefix(kind, raw)
	base := "{{" + kind + "_" + baseHex + "}}"
	s.mu.Lock()
	defer s.mu.Unlock()
	if ph, ok := s.toPH[key]; ok {
		return ph
	}
	ph := base
	for n := 2; ; n++ {
		existing, taken := s.toOrig[ph]
		if !taken || existing == raw {
			break
		}
		ph = "{{" + kind + "_" + baseHex + "_" + strconv.Itoa(n) + "}}"
	}
	s.toOrig[ph] = raw
	s.toPH[key] = ph
	return ph
}

func (s *RedactScope) lookup(ph string) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.RLock()
	raw, ok := s.toOrig[ph]
	s.mu.RUnlock()
	return raw, ok
}

// SetRedact 更新出站脱敏配置（并发安全）。
func SetRedact(enabled bool, words, allow []string) {
	if !enabled {
		activeRedact.Store(&redactConfig{enabled: false})
		return
	}
	allowSet := make(map[string]bool, len(allow))
	for _, a := range allow {
		if v := strings.ToLower(strings.TrimSpace(a)); v != "" {
			allowSet[v] = true
		}
	}
	seen := make(map[string]bool, len(words))
	clean := make([]string, 0, len(words))
	for _, w := range words {
		v := strings.TrimSpace(w)
		if v == "" || seen[v] || allowSet[strings.ToLower(v)] {
			continue
		}
		seen[v] = true
		clean = append(clean, v)
	}
	sort.Slice(clean, func(i, j int) bool { return len(clean[i]) > len(clean[j]) })
	activeRedact.Store(&redactConfig{
		enabled: true,
		words:   clean,
		allow:   allowSet,
	})
}

func redactHashPrefix(kind, raw string) string {
	sum := sha256.Sum256([]byte(kind + ":" + raw))
	return hex.EncodeToString(sum[:4])
}

func redactPlaceholder(kind, raw string) string {
	return "{{" + kind + "_" + redactHashPrefix(kind, raw) + "}}"
}

func redactText(s string, cfg *redactConfig, scope *RedactScope) string {
	return redactTextMode(s, cfg, scope, false)
}

func redactTextMode(s string, cfg *redactConfig, scope *RedactScope, jsonString bool) string {
	if s == "" || cfg == nil || !cfg.enabled || scope == nil {
		return s
	}
	for _, w := range cfg.words {
		if jsonString {
			if esc := escapeJSONStringInner(w); esc != w && strings.Contains(s, esc) {
				ph := scope.store("WORD", w)
				s = strings.ReplaceAll(s, esc, ph)
			}
		}
		if !strings.Contains(s, w) {
			continue
		}
		ph := scope.store("WORD", w)
		s = strings.ReplaceAll(s, w, ph)
	}
	for _, p := range reRedactBuiltin {
		if p.kind == "PHONE" {
			s = redactPhone(s, p.re, cfg.allow, scope)
			continue
		}
		s = p.re.ReplaceAllStringFunc(s, func(m string) string {
			if cfg.allow[strings.ToLower(m)] {
				return m
			}
			return scope.store(p.kind, m)
		})
	}
	return s
}

// redactPhone 使用左右数字边界检查而非消费分隔符正则，确保相邻手机号均被脱敏。
func redactPhone(s string, re *regexp.Regexp, allow map[string]bool, scope *RedactScope) string {
	locs := re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, loc := range locs {
		st, ed := loc[0], loc[1]
		if st < last {
			continue
		}
		if (st > 0 && isASCIIDigit(s[st-1])) || (ed < len(s) && isASCIIDigit(s[ed])) {
			continue
		}
		phone := s[st:ed]
		if allow[strings.ToLower(phone)] {
			continue
		}
		b.WriteString(s[last:st])
		b.WriteString(scope.store("PHONE", phone))
		last = ed
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func redactJSONArguments(args string, cfg *redactConfig, scope *RedactScope) string {
	if args == "" || cfg == nil || !cfg.enabled || scope == nil {
		return args
	}
	var v any
	if err := json.Unmarshal([]byte(args), &v); err != nil {
		return redactTextMode(args, cfg, scope, true)
	}
	if !redactJSONValue(&v, cfg, scope) {
		return args
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return redactTextMode(args, cfg, scope, true)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func redactJSONValue(vp *any, cfg *redactConfig, scope *RedactScope) bool {
	switch cur := (*vp).(type) {
	case string:
		ns := redactText(cur, cfg, scope)
		if ns != cur {
			*vp = ns
			return true
		}
		return false
	case []any:
		changed := false
		for i := range cur {
			elem := cur[i]
			if redactJSONValue(&elem, cfg, scope) {
				cur[i] = elem
				changed = true
			}
		}
		return changed
	case map[string]any:
		changed := false
		for k, val := range cur {
			elem := val
			if redactJSONValue(&elem, cfg, scope) {
				cur[k] = elem
				changed = true
			}
		}
		return changed
	default:
		return false
	}
}

// maskOutboundMessages 对出站 chat 请求的 messages（text 与 tool_calls arguments）就地脱敏，
// 并返回本次请求独立的 RedactScope（关闭脱敏或未产生替换项时返回 nil）。
func maskOutboundMessages(obj map[string]any) *RedactScope {
	cfg := activeRedact.Load()
	if cfg == nil || !cfg.enabled || obj == nil {
		return nil
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return nil
	}
	scope := newRedactScope()
	for _, rawMsg := range msgs {
		m, ok := rawMsg.(map[string]any)
		if !ok {
			continue
		}
		switch c := m["content"].(type) {
		case string:
			if ns := redactText(c, cfg, scope); ns != c {
				m["content"] = ns
			}
		case []any:
			for _, rawPart := range c {
				p, ok := rawPart.(map[string]any)
				if !ok {
					continue
				}
				if txt, ok := p["text"].(string); ok {
					if ns := redactText(txt, cfg, scope); ns != txt {
						p["text"] = ns
					}
				}
			}
		}
		if tcs, ok := m["tool_calls"].([]any); ok {
			for _, rawTC := range tcs {
				tc, ok := rawTC.(map[string]any)
				if !ok {
					continue
				}
				fn, ok := tc["function"].(map[string]any)
				if !ok {
					continue
				}
				if args, ok := fn["arguments"].(string); ok {
					if ns := redactJSONArguments(args, cfg, scope); ns != args {
						fn["arguments"] = ns
					}
				}
			}
		}
	}
	if !scope.HasEntries() {
		return nil
	}
	return scope
}

func escapeJSONStringInner(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}

func restoreRedactText(s string, scope *RedactScope, jsonEscape bool) string {
	if s == "" || scope == nil || !strings.Contains(s, "{{") || !scope.HasEntries() {
		return s
	}
	return reRedactPlaceholder.ReplaceAllStringFunc(s, func(ph string) string {
		orig, ok := scope.lookup(ph)
		if !ok {
			return ph
		}
		if jsonEscape {
			return escapeJSONStringInner(orig)
		}
		return orig
	})
}

func restoreRedactFrame(resp map[string]any, scope *RedactScope) {
	if resp == nil || !scope.HasEntries() {
		return
	}
	choices, ok := resp["choices"].([]any)
	if !ok {
		return
	}
	for _, ci := range choices {
		c, ok := ci.(map[string]any)
		if !ok {
			continue
		}
		msg, ok := c["message"].(map[string]any)
		if !ok {
			continue
		}
		if txt, ok := msg["content"].(string); ok {
			msg["content"] = restoreRedactText(txt, scope, false)
		}
		if rc, ok := msg["reasoning_content"].(string); ok {
			msg["reasoning_content"] = restoreRedactText(rc, scope, false)
		}
		if tcs, ok := msg["tool_calls"].([]map[string]any); ok {
			for _, tc := range tcs {
				if fn, ok := tc["function"].(map[string]any); ok {
					if args, ok := fn["arguments"].(string); ok {
						fn["arguments"] = restoreRedactText(args, scope, true)
					}
				}
			}
		} else if tcs, ok := msg["tool_calls"].([]any); ok {
			for _, tci := range tcs {
				tc, _ := tci.(map[string]any)
				if fn, ok := tc["function"].(map[string]any); ok {
					if args, ok := fn["arguments"].(string); ok {
						fn["arguments"] = restoreRedactText(args, scope, true)
					}
				}
			}
		}
	}
}

// matchRedactPlaceholderAt 判定 s 开头是否为完整占位符（含可选 _N 碰撞后缀）或截断前缀。
func matchRedactPlaceholderAt(s string) (matchLen int, isPrefix bool) {
	if len(s) == 0 {
		return 0, true
	}
	if s[0] != '{' {
		return 0, false
	}
	if len(s) == 1 {
		return 0, true
	}
	if s[1] != '{' {
		return 0, false
	}
	rest := s[2:]
	if len(rest) == 0 {
		return 0, true
	}
	anyPrefix := false
	for _, kind := range redactKinds {
		tag := kind + "_"
		if len(rest) < len(tag) {
			if strings.HasPrefix(tag, rest) {
				anyPrefix = true
			}
			continue
		}
		if !strings.HasPrefix(rest, tag) {
			continue
		}
		tail := rest[len(tag):]
		for i := 0; i < 8; i++ {
			if i >= len(tail) {
				return 0, true
			}
			ch := tail[i]
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
				return 0, false
			}
		}
		after := tail[8:]
		pos := 2 + len(tag) + 8
		if len(after) == 0 {
			return 0, true
		}
		if after[0] == '_' {
			k := 1
			for k < len(after) && isASCIIDigit(after[k]) {
				k++
			}
			if k == 1 {
				if len(after) == 1 {
					return 0, true
				}
				return 0, false
			}
			after = after[k:]
			pos += k
			if len(after) == 0 {
				return 0, true
			}
		}
		if len(after) == 1 {
			if after[0] == '}' {
				return 0, true
			}
			return 0, false
		}
		if after[0] == '}' && after[1] == '}' {
			return pos + 2, false
		}
		return 0, false
	}
	return 0, anyPrefix
}

type redactStreamUnmasker struct {
	scope      *RedactScope
	hold       string
	jsonEscape bool
}

func (u *redactStreamUnmasker) feed(chunk string) string {
	if u.hold == "" && !strings.Contains(chunk, "{{") && !strings.HasSuffix(chunk, "{") {
		return chunk
	}
	s := u.hold + chunk
	u.hold = ""
	var out strings.Builder
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '{')
		if j < 0 {
			out.WriteString(s[i:])
			break
		}
		pos := i + j
		out.WriteString(s[i:pos])
		ml, pfx := matchRedactPlaceholderAt(s[pos:])
		if ml > 0 {
			ph := s[pos : pos+ml]
			if orig, ok := u.scope.lookup(ph); ok {
				if u.jsonEscape {
					out.WriteString(escapeJSONStringInner(orig))
				} else {
					out.WriteString(orig)
				}
			} else {
				out.WriteString(ph)
			}
			i = pos + ml
			continue
		}
		if pfx {
			u.hold = s[pos:]
			break
		}
		out.WriteByte('{')
		i = pos + 1
	}
	return out.String()
}

func (u *redactStreamUnmasker) drain() string {
	out := u.hold
	u.hold = ""
	return out
}

type redactBucketKey struct {
	choice int
	field  string // "content" | "reasoning_content" | "arguments"
	tool   int    // 非 arguments 时为 -1
}

type redactStreamState struct {
	scope     *RedactScope
	enabled   bool
	buckets   map[redactBucketKey]*redactStreamUnmasker
	lastID    string
	lastModel string
}

func newRedactStreamState(scope *RedactScope) *redactStreamState {
	return &redactStreamState{
		scope:   scope,
		enabled: scope.HasEntries(),
	}
}

func (st *redactStreamState) bucket(key redactBucketKey) *redactStreamUnmasker {
	if st.buckets == nil {
		st.buckets = map[redactBucketKey]*redactStreamUnmasker{}
	}
	u := st.buckets[key]
	if u == nil {
		u = &redactStreamUnmasker{scope: st.scope, jsonEscape: key.field == "arguments"}
		st.buckets[key] = u
	}
	return u
}

func choiceIndexOf(c map[string]any, fallback int) int {
	switch v := c["index"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return fallback
}

// restoreChunk 按 (choice, field, tool) 分桶还原流式增量；
// 当某 choice 携带非空 finish_reason 时，在当前终止帧之前先排空该 choice 的全部剩余缓冲。
func (st *redactStreamState) restoreChunk(obj map[string]any) []map[string]any {
	if st == nil || !st.enabled || obj == nil {
		return nil
	}
	if v, ok := obj["id"].(string); ok && v != "" && st.lastID == "" {
		st.lastID = v
	}
	if v, ok := obj["model"].(string); ok && v != "" && st.lastModel == "" {
		st.lastModel = v
	}
	chs, ok := obj["choices"].([]any)
	if !ok {
		return nil
	}
	var preFrames []map[string]any
	for i, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		choiceIdx := choiceIndexOf(c, i)
		d, _ := c["delta"].(map[string]any)
		if d != nil {
			if txt, ok := d["content"].(string); ok {
				res := st.bucket(redactBucketKey{choice: choiceIdx, field: "content", tool: -1}).feed(txt)
				if res == "" {
					delete(d, "content")
				} else {
					d["content"] = res
				}
			}
			if rc, ok := d["reasoning_content"].(string); ok {
				res := st.bucket(redactBucketKey{choice: choiceIdx, field: "reasoning_content", tool: -1}).feed(rc)
				if res == "" {
					delete(d, "reasoning_content")
				} else {
					d["reasoning_content"] = res
				}
			}
			tcs, _ := d["tool_calls"].([]any)
			for _, tci := range tcs {
				tc, _ := tci.(map[string]any)
				if tc == nil {
					continue
				}
				fn, _ := tc["function"].(map[string]any)
				if fn == nil {
					continue
				}
				args, ok := fn["arguments"].(string)
				if !ok {
					continue
				}
				toolIdx := 0
				if v, ok := tc["index"].(float64); ok {
					toolIdx = int(v)
				} else if v, ok := tc["index"].(int); ok {
					toolIdx = v
				}
				res := st.bucket(redactBucketKey{choice: choiceIdx, field: "arguments", tool: toolIdx}).feed(args)
				if res == "" {
					delete(fn, "arguments")
				} else {
					fn["arguments"] = res
				}
			}
		}
		if fr, ok := c["finish_reason"].(string); ok && fr != "" {
			if d == nil {
				d = map[string]any{}
				c["delta"] = d
			}
			preFrames = append(preFrames, st.drainChoiceInto(choiceIdx, d, obj)...)
		}
	}
	return preFrames
}

func (st *redactStreamState) drainChoiceInto(choiceIdx int, delta map[string]any, src map[string]any) []map[string]any {
	if len(st.buckets) == 0 {
		return nil
	}
	var keys []redactBucketKey
	for k, u := range st.buckets {
		if k.choice == choiceIdx && u.hold != "" {
			keys = append(keys, k)
		}
	}
	sortBucketKeys(keys)
	var pre []map[string]any
	for _, k := range keys {
		tail := st.buckets[k].drain()
		if tail == "" {
			continue
		}
		if k.field == "content" || k.field == "reasoning_content" {
			prev, _ := delta[k.field].(string)
			delta[k.field] = prev + tail
			continue
		}
		pre = append(pre, st.buildDeltaFrame(src, k.choice, map[string]any{
			"tool_calls": []any{map[string]any{
				"index":    float64(k.tool),
				"function": map[string]any{"arguments": tail},
			}},
		}))
	}
	return pre
}

func sortBucketKeys(keys []redactBucketKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].choice != keys[j].choice {
			return keys[i].choice < keys[j].choice
		}
		if keys[i].field != keys[j].field {
			return keys[i].field < keys[j].field
		}
		return keys[i].tool < keys[j].tool
	})
}

func (st *redactStreamState) buildDeltaFrame(src map[string]any, choiceIdx int, delta map[string]any) map[string]any {
	frame := map[string]any{
		"object": "chat.completion.chunk",
		"choices": []any{map[string]any{
			"index": float64(choiceIdx),
			"delta": delta,
		}},
	}
	if id, ok := src["id"].(string); ok && id != "" {
		frame["id"] = id
	} else if st.lastID != "" {
		frame["id"] = st.lastID
	}
	if model, ok := src["model"].(string); ok && model != "" {
		frame["model"] = model
	} else if st.lastModel != "" {
		frame["model"] = st.lastModel
	}
	return frame
}

func (st *redactStreamState) drainFrames() []string {
	if st == nil || !st.enabled || len(st.buckets) == 0 {
		return nil
	}
	var keys []redactBucketKey
	for k, u := range st.buckets {
		if u.hold != "" {
			keys = append(keys, k)
		}
	}
	sortBucketKeys(keys)
	var out []string
	for _, k := range keys {
		tail := st.buckets[k].drain()
		if tail == "" {
			continue
		}
		var delta map[string]any
		switch k.field {
		case "content":
			delta = map[string]any{"content": tail}
		case "reasoning_content":
			delta = map[string]any{"reasoning_content": tail}
		default:
			delta = map[string]any{
				"tool_calls": []any{map[string]any{
					"index":    float64(k.tool),
					"function": map[string]any{"arguments": tail},
				}},
			}
		}
		if raw, err := json.Marshal(normalizeFrame(st.buildDeltaFrame(nil, k.choice, delta))); err == nil {
			out = append(out, string(raw))
		}
	}
	return out
}
