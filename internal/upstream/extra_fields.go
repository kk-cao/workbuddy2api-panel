// extra_fields.go 实现多轮思考签名 extra_fields 的会话级缓存、回填、剥离与 11159 坏签名错误识别。
package upstream

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"sync"
)

const (
	defaultExtraFieldsMaxTurns = 2048
	defaultExtraFieldsMaxBytes = 64 << 20
)

// MergeExtraFields 浅拷贝合并两层 extra_fields 记录，不修改任何入参；结果为空时返回 nil。
func MergeExtraFields(prev, incoming map[string]any) map[string]any {
	if len(prev) == 0 && len(incoming) == 0 {
		return nil
	}
	out := make(map[string]any, len(prev)+len(incoming))
	for k, v := range prev {
		if inner, ok := v.(map[string]any); ok && inner != nil {
			out[k] = maps.Clone(inner)
		} else {
			out[k] = v
		}
	}
	for k, v := range incoming {
		incInner, incOK := v.(map[string]any)
		prevInner, prevOK := out[k].(map[string]any)
		if incOK && incInner != nil {
			if prevOK && prevInner != nil {
				merged := make(map[string]any, len(prevInner)+len(incInner))
				maps.Copy(merged, prevInner)
				maps.Copy(merged, incInner)
				out[k] = merged
			} else {
				out[k] = maps.Clone(incInner)
			}
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ExtraFieldsScope 生成按 realm、uid、model、convID 严格隔离的缓存作用域键；
// model 或 convID 为空时返回空串表示不启用缓存。
func ExtraFieldsScope(realm, uid, model, convID string) string {
	if convID == "" || model == "" {
		return ""
	}
	return sha256Hex(realm + "|" + uid + "|" + model + "|" + convID)
}

type extraFieldsEntry struct {
	key       string
	scope     string
	extra     map[string]any
	reasoning string
	size      int
}

// ExtraFieldsStore 提供并发安全、带条数与字节双上限的精确 LRU extra_fields 缓存。
type ExtraFieldsStore struct {
	mu       sync.Mutex
	maxTurns int
	maxBytes int
	bytes    int
	ll       *list.List
	byKey    map[string]*list.Element
	byScope  map[string]map[*list.Element]struct{}
}

// NewExtraFieldsStore 创建一个默认容量（2048 条、64 MiB）的 ExtraFieldsStore。
func NewExtraFieldsStore() *ExtraFieldsStore {
	return &ExtraFieldsStore{
		maxTurns: defaultExtraFieldsMaxTurns,
		maxBytes: defaultExtraFieldsMaxBytes,
		ll:       list.New(),
		byKey:    make(map[string]*list.Element),
		byScope:  make(map[string]map[*list.Element]struct{}),
	}
}

func (s *ExtraFieldsStore) initLocked() {
	if s.ll != nil {
		return
	}
	if s.maxTurns <= 0 {
		s.maxTurns = defaultExtraFieldsMaxTurns
	}
	if s.maxBytes <= 0 {
		s.maxBytes = defaultExtraFieldsMaxBytes
	}
	s.ll = list.New()
	s.byKey = make(map[string]*list.Element)
	s.byScope = make(map[string]map[*list.Element]struct{})
}

// Keep 将一轮响应的 extra_fields（与可选 reasoning）按锚点优先级写入缓存。
func (s *ExtraFieldsStore) Keep(scope string, extra map[string]any, toolCallIDs []string, contentText, reasoningText string) {
	if s == nil || scope == "" || len(extra) == 0 {
		return
	}
	anchors := buildExtraFieldsAnchors(toolCallIDs, contentText, reasoningText)
	if len(anchors) == 0 {
		return
	}
	rawExtra, err := json.Marshal(extra)
	if err != nil {
		return
	}
	entrySize := len(reasoningText) + len(rawExtra)
	clonedExtra := deepCopyMap(extra)
	storedReasoning := ""
	if strings.TrimSpace(reasoningText) != "" {
		storedReasoning = reasoningText
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()

	if s.maxTurns <= 0 || s.maxBytes <= 0 || entrySize > s.maxBytes {
		return
	}

	for i, anchor := range anchors {
		key := scope + "\n" + anchor
		if oldEl, exists := s.byKey[key]; exists {
			s.removeElementLocked(oldEl)
		}
		payload := clonedExtra
		if i > 0 {
			// 多锚点各自持有独立副本，防止外部或后续操作意外共享。
			payload = deepCopyMap(clonedExtra)
		}
		entry := &extraFieldsEntry{
			key:       key,
			scope:     scope,
			extra:     payload,
			reasoning: storedReasoning,
			size:      entrySize,
		}
		el := s.ll.PushBack(entry)
		s.byKey[key] = el
		scopeSet := s.byScope[scope]
		if scopeSet == nil {
			scopeSet = make(map[*list.Element]struct{})
			s.byScope[scope] = scopeSet
		}
		scopeSet[el] = struct{}{}
		s.bytes += entrySize
	}

	for (s.ll.Len() > s.maxTurns || s.bytes > s.maxBytes) && s.ll.Len() > 0 {
		s.removeElementLocked(s.ll.Front())
	}
}

// Inject 从缓存向请求体 messages 中缺失 extra_fields 的 assistant 消息回填签名与思考内容，
// 返回修改后的 JSON 字节与实际注入条数；未注入时返回原始 body 与 0。
func (s *ExtraFieldsStore) Inject(body []byte, scope string) ([]byte, int) {
	if s == nil || scope == "" || len(body) == 0 {
		return body, 0
	}

	s.mu.Lock()
	hasScope := s.ll != nil && s.ll.Len() > 0 && len(s.byScope[scope]) > 0
	s.mu.Unlock()
	if !hasScope {
		return body, 0
	}

	obj, ok := unmarshalJSONObject(body)
	if !ok {
		return body, 0
	}
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return body, 0
	}

	candidates := make([]int, 0, len(msgs))
	for i, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok || !isAssistantRole(m) || hasNonEmptyExtraFields(m) {
			continue
		}
		candidates = append(candidates, i)
	}
	if len(candidates) == 0 {
		return body, 0
	}

	injected := 0
	s.mu.Lock()
	if s.ll != nil && len(s.byScope[scope]) > 0 {
		for _, idx := range candidates {
			m := msgs[idx].(map[string]any)
			el := s.lookupMessageLocked(scope, m)
			if el == nil {
				continue
			}
			entry := el.Value.(*extraFieldsEntry)
			m["extra_fields"] = deepCopyMap(entry.extra)
			if entry.reasoning != "" && messageReasoningBlank(m) {
				m["reasoning"] = entry.reasoning
				delete(m, "reasoning_content")
			}
			s.ll.MoveToBack(el)
			injected++
		}
	}
	s.mu.Unlock()

	if injected == 0 {
		return body, 0
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body, 0
	}
	return out, injected
}

func (s *ExtraFieldsStore) lookupMessageLocked(scope string, m map[string]any) *list.Element {
	if tcs, ok := m["tool_calls"].([]any); ok {
		for _, rawTC := range tcs {
			tc, ok := rawTC.(map[string]any)
			if !ok {
				continue
			}
			if id, _ := tc["id"].(string); strings.TrimSpace(id) != "" {
				if el := s.byKey[scope+"\nc:"+id]; el != nil {
					return el
				}
			}
		}
	}

	if text := strings.TrimSpace(extractContentText(m["content"])); text != "" {
		if el := s.byKey[scope+"\nt:"+sha256Hex(text)]; el != nil {
			return el
		}
	}

	rc, _ := m["reasoning_content"].(string)
	if trimmed := strings.TrimSpace(rc); trimmed != "" {
		if el := s.byKey[scope+"\nr:"+sha256Hex(trimmed)]; el != nil {
			return el
		}
	}
	if r, _ := m["reasoning"].(string); strings.TrimSpace(r) != "" {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			if el := s.byKey[scope+"\nr:"+sha256Hex(trimmed)]; el != nil {
				return el
			}
		}
	}
	return nil
}

// ForgetScope 清除指定作用域下的全部缓存条目，用于 11159 坏签名回退。
func (s *ExtraFieldsStore) ForgetScope(scope string) {
	if s == nil || scope == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	elems := s.byScope[scope]
	if len(elems) == 0 {
		return
	}
	for el := range elems {
		s.removeElementLocked(el)
	}
}

func (s *ExtraFieldsStore) removeElementLocked(el *list.Element) {
	if el == nil {
		return
	}
	entry, ok := el.Value.(*extraFieldsEntry)
	if !ok {
		s.ll.Remove(el)
		return
	}
	s.ll.Remove(el)
	delete(s.byKey, entry.key)
	if scopeSet := s.byScope[entry.scope]; scopeSet != nil {
		delete(scopeSet, el)
		if len(scopeSet) == 0 {
			delete(s.byScope, entry.scope)
		}
	}
	s.bytes -= entry.size
	if s.bytes < 0 {
		s.bytes = 0
	}
}

// StripExtraFields 剥离请求体 messages 中所有 assistant 消息的 extra_fields 键；
// 仅当至少删除了一个键时返回新 JSON 与 true。
func StripExtraFields(body []byte) ([]byte, bool) {
	if len(body) == 0 {
		return body, false
	}
	obj, ok := unmarshalJSONObject(body)
	if !ok {
		return body, false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return body, false
	}
	removed := false
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok || !isAssistantRole(m) {
			continue
		}
		if _, exists := m["extra_fields"]; exists {
			delete(m, "extra_fields")
			removed = true
		}
	}
	if !removed {
		return body, false
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body, false
	}
	return out, true
}

// IsBadSignatureError 判断上游错误响应是否属于思考签名无效/跨会话绑定错误（11159 及包裹形态）。
func IsBadSignatureError(rawBody string) bool {
	if strings.TrimSpace(rawBody) == "" {
		return false
	}
	if containsCodeToken(rawBody, "11159") {
		return true
	}
	lower := strings.ToLower(rawBody)
	if !strings.Contains(lower, "signature") {
		return false
	}
	return strings.Contains(lower, "thinking") ||
		strings.Contains(lower, "extra_fields") ||
		strings.Contains(lower, "bound to a different conversation")
}

// ExtraFieldsTap 在流式或非流式响应读取过程中旁路收集 index==0 选区的签名、文本与工具调用 ID，
// 并在 Finish 时幂等落库。
type ExtraFieldsTap struct {
	mu              sync.Mutex
	store           *ExtraFieldsStore
	scope           string
	extra           map[string]any
	content         strings.Builder
	reasoning       strings.Builder
	toolCallIDs     []string
	seenToolCallIDs map[string]struct{}
	finished        bool
}

// NewExtraFieldsTap 创建一个绑定到 store 与 scope 的响应采集器。
func NewExtraFieldsTap(store *ExtraFieldsStore, scope string) *ExtraFieldsTap {
	return &ExtraFieldsTap{
		store: store,
		scope: scope,
	}
}

// FeedChunk 喂入单个解析后的 JSON chunk，只读取 choices[index==0 或无 index] 的 delta 与 message。
func (t *ExtraFieldsTap) FeedChunk(obj map[string]any) {
	if t == nil || obj == nil {
		return
	}
	choices, ok := obj["choices"].([]any)
	if !ok || len(choices) == 0 {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	for _, rawChoice := range choices {
		choice, ok := rawChoice.(map[string]any)
		if !ok || !choiceIndexIsZero(choice) {
			continue
		}
		if delta, ok := choice["delta"].(map[string]any); ok && len(delta) > 0 {
			t.consumeContainerLocked(delta)
		}
		if msg, ok := choice["message"].(map[string]any); ok && len(msg) > 0 {
			t.consumeContainerLocked(msg)
		}
	}
}

func (t *ExtraFieldsTap) consumeContainerLocked(c map[string]any) {
	if ef, ok := c["extra_fields"].(map[string]any); ok && len(ef) > 0 {
		t.extra = MergeExtraFields(t.extra, ef)
	}
	if text := extractContentText(c["content"]); text != "" {
		t.content.WriteString(text)
	}
	if rc, ok := c["reasoning_content"].(string); ok && rc != "" {
		t.reasoning.WriteString(rc)
	} else if r, ok := c["reasoning"].(string); ok && r != "" {
		t.reasoning.WriteString(r)
	}
	if tcs, ok := c["tool_calls"].([]any); ok {
		for _, rawTC := range tcs {
			tc, ok := rawTC.(map[string]any)
			if !ok {
				continue
			}
			id, _ := tc["id"].(string)
			if strings.TrimSpace(id) == "" {
				continue
			}
			if t.seenToolCallIDs == nil {
				t.seenToolCallIDs = make(map[string]struct{})
			}
			if _, dup := t.seenToolCallIDs[id]; !dup {
				t.seenToolCallIDs[id] = struct{}{}
				t.toolCallIDs = append(t.toolCallIDs, id)
			}
		}
	}
}

// Finish 幂等完成采集；仅当收集到非空 extra_fields 时写入缓存。
func (t *ExtraFieldsTap) Finish() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	t.finished = true
	store := t.store
	scope := t.scope
	extra := t.extra
	toolCallIDs := t.toolCallIDs
	contentText := t.content.String()
	reasoningText := t.reasoning.String()
	t.mu.Unlock()

	if store == nil || scope == "" || len(extra) == 0 {
		return
	}
	store.Keep(scope, extra, toolCallIDs, contentText, reasoningText)
}

func buildExtraFieldsAnchors(toolCallIDs []string, contentText, reasoningText string) []string {
	var anchors []string
	var seen map[string]struct{}
	for _, id := range toolCallIDs {
		if strings.TrimSpace(id) == "" {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, len(toolCallIDs))
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		anchors = append(anchors, "c:"+id)
	}
	if len(anchors) > 0 {
		return anchors
	}
	if trimmed := strings.TrimSpace(contentText); trimmed != "" {
		return []string{"t:" + sha256Hex(trimmed)}
	}
	if trimmed := strings.TrimSpace(reasoningText); trimmed != "" {
		return []string{"r:" + sha256Hex(trimmed)}
	}
	return nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func unmarshalJSONObject(body []byte) (map[string]any, bool) {
	if !json.Valid(body) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func isAssistantRole(m map[string]any) bool {
	role, _ := m["role"].(string)
	return strings.EqualFold(strings.TrimSpace(role), "assistant")
}

func hasNonEmptyExtraFields(m map[string]any) bool {
	ef, ok := m["extra_fields"].(map[string]any)
	return ok && len(ef) > 0
}

func messageReasoningBlank(m map[string]any) bool {
	r, _ := m["reasoning"].(string)
	rc, _ := m["reasoning_content"].(string)
	return strings.TrimSpace(r) == "" && strings.TrimSpace(rc) == ""
}

func extractContentText(raw any) string {
	switch v := raw.(type) {
	case string:
		return v
	case []any:
		var b strings.Builder
		for _, item := range v {
			part, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := part["text"].(string); ok && txt != "" {
				b.WriteString(txt)
			}
		}
		return b.String()
	default:
		return ""
	}
}

func choiceIndexIsZero(choice map[string]any) bool {
	raw, exists := choice["index"]
	if !exists || raw == nil {
		return true
	}
	switch v := raw.(type) {
	case float64:
		return v == 0
	case float32:
		return v == 0
	case int:
		return v == 0
	case int64:
		return v == 0
	case int32:
		return v == 0
	case uint:
		return v == 0
	case uint64:
		return v == 0
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n == 0
		}
		if f, err := v.Float64(); err == nil {
			return f == 0
		}
		return false
	default:
		return false
	}
}

func containsCodeToken(s, code string) bool {
	if code == "" || len(s) < len(code) {
		return false
	}
	start := 0
	for {
		idx := strings.Index(s[start:], code)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || !isASCIIDigit(s[abs-1])
		rightPos := abs + len(code)
		rightOK := rightPos == len(s) || !isASCIIDigit(s[rightPos])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func deepCopyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = deepCopyValue(v)
	}
	return dst
}

func deepCopyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCopyMap(x)
	case []any:
		dst := make([]any, len(x))
		for i, item := range x {
			dst[i] = deepCopyValue(item)
		}
		return dst
	case map[string]string:
		return maps.Clone(x)
	case []string:
		if x == nil {
			return nil
		}
		dst := make([]string, len(x))
		copy(dst, x)
		return dst
	default:
		return v
	}
}
