// tool_compat.go 国产上游工具调用兼容层：
//  1. FixKimiCallOnlyTurns：为 Kimi-K3.1-Pro 系列空 content 的纯工具调用消息补单空格 " "
//  2. ToolNameMap / NormalizeToolNames：含点号等非法字符的工具名双向安全映射与响应还原
//  3. FitSchemaCompatNode / FitEnumSchema：国产模型 JSON Schema 节点就地规整
package upstream

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// FixKimiCallOnlyTurns 为 Kimi-K3.1-Pro 系列修正纯工具调用轮次的空 content。
//
// 仅当剥去 cn:/global: 前缀并转小写后的模型名以 "kimi-k3.1-pro" 开头时生效；
// 对 role=="assistant"、含非空 tool_calls 数组且 content 缺失/nil/"" 的消息补为 " "，
// 有非空文本或数组 content 一律不动。返回是否发生修改。
func FixKimiCallOnlyTurns(obj map[string]any) bool {
	if obj == nil {
		return false
	}
	model, _ := obj["model"].(string)
	_, bare := SplitRealmPrefix(strings.ToLower(strings.TrimSpace(model)))
	if !strings.HasPrefix(bare, "kimi-k3.1-pro") {
		return false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return false
	}
	changed := false
	for _, rawMsg := range msgs {
		msg, ok := rawMsg.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)
		if role != "assistant" {
			continue
		}
		if !hasNonEmptyToolCalls(msg["tool_calls"]) {
			continue
		}
		content, exists := msg["content"]
		if !exists || content == nil {
			msg["content"] = " "
			changed = true
			continue
		}
		if s, isStr := content.(string); isStr && s == "" {
			msg["content"] = " "
			changed = true
		}
	}
	return changed
}

func hasNonEmptyToolCalls(v any) bool {
	switch tcs := v.(type) {
	case []any:
		return len(tcs) > 0
	case []map[string]any:
		return len(tcs) > 0
	}
	return false
}

// NormalizeToolNamesBody 在字节级请求体上运行 NormalizeToolNames；
// 全部工具名合法或无 tools 时原样返回 src 与 nil（零重序列化开销）。
func NormalizeToolNamesBody(src []byte) ([]byte, *ToolNameMap) {
	if len(src) == 0 {
		return src, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(src, &obj); err != nil {
		return src, nil
	}
	m := NormalizeToolNames(obj)
	if m == nil {
		return src, nil
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return src, nil
	}
	return out, m
}

// ToolNameMap 保存工具名称规范化后的双向映射（原始名 <-> 上游安全名）。
type ToolNameMap struct {
	Forward map[string]string
	Reverse map[string]string
}

// NormalizeToolNames 扫描并改写不符合 ^[A-Za-z0-9_-]+$ 的工具名（如 MCP 工具名），
// 同步更新 tools、tool_choice 与历史 messages 中的引用。全部工具名合法时直接返回 nil。
func NormalizeToolNames(obj map[string]any) *ToolNameMap {
	if obj == nil {
		return nil
	}
	rawTools, ok := obj["tools"].([]any)
	if !ok || len(rawTools) == 0 {
		return nil
	}

	// 快速路径：先扫描 tools，全部合法则零分配返回 nil。
	hasInvalid := false
	visitToolNames(rawTools, func(_ map[string]any, name string) {
		if !isValidToolName(name) {
			hasInvalid = true
		}
	})
	if !hasInvalid {
		return nil
	}

	// 收集已存在的合法名占位，避免映射后的名字与之碰撞。
	taken := make(map[string]bool, len(rawTools))
	visitToolNames(rawTools, func(_ map[string]any, name string) {
		if isValidToolName(name) {
			taken[name] = true
		}
	})

	m := &ToolNameMap{
		Forward: make(map[string]string),
		Reverse: make(map[string]string),
	}

	// 映射并原地更新 tools[].function.name / tools[].name。
	visitToolNames(rawTools, func(holder map[string]any, name string) {
		if isValidToolName(name) {
			return
		}
		safe, mapped := m.Forward[name]
		if !mapped {
			safe = allocateSafeToolName(name, taken)
			m.Forward[name] = safe
			m.Reverse[safe] = name
		}
		holder["name"] = safe
	})

	if len(m.Forward) == 0 {
		return nil
	}

	rewriteToolChoice(obj, m.Forward)
	rewriteMessageToolNames(obj, m.Forward)
	return m
}

// RestoreName 将上游返回的安全工具名还原为客户端原始工具名；未命中或 receiver 为 nil 时原样返回。
func (m *ToolNameMap) RestoreName(safe string) string {
	if m == nil || len(m.Reverse) == 0 {
		return safe
	}
	if orig, ok := m.Reverse[safe]; ok {
		return orig
	}
	return safe
}

// RestoreFrame 还原单帧响应（choices[].delta / choices[].message）中的工具调用名称。
func (m *ToolNameMap) RestoreFrame(obj map[string]any) {
	if m == nil || len(m.Reverse) == 0 || obj == nil {
		return
	}
	choices, ok := obj["choices"].([]any)
	if !ok {
		return
	}
	for _, rawChoice := range choices {
		choice, ok := rawChoice.(map[string]any)
		if !ok {
			continue
		}
		if delta, ok := choice["delta"].(map[string]any); ok {
			restoreCallNames(delta, m.Reverse)
		}
		if msg, ok := choice["message"].(map[string]any); ok {
			restoreCallNames(msg, m.Reverse)
		}
	}
}

func visitToolNames(rawTools []any, fn func(holder map[string]any, name string)) {
	for _, raw := range rawTools {
		tool, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if f, ok := tool["function"].(map[string]any); ok {
			if name, ok := f["name"].(string); ok {
				fn(f, name)
			}
		}
		if name, ok := tool["name"].(string); ok {
			fn(tool, name)
		}
	}
}

func isValidToolName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func sanitizeToolName(name string) string {
	if name == "" {
		return "tool"
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "tool"
	}
	return b.String()
}

func allocateSafeToolName(orig string, taken map[string]bool) string {
	base := sanitizeToolName(orig)
	if !taken[base] {
		taken[base] = true
		return base
	}
	for i := 2; ; i++ {
		cand := base + "_" + strconv.Itoa(i)
		if !taken[cand] {
			taken[cand] = true
			return cand
		}
	}
}

func rewriteToolChoice(obj map[string]any, forward map[string]string) {
	tc, exists := obj["tool_choice"]
	if !exists {
		return
	}
	switch v := tc.(type) {
	case string:
		if safe, ok := forward[v]; ok {
			obj["tool_choice"] = safe
		}
	case map[string]any:
		if fn, ok := v["function"].(map[string]any); ok {
			replaceNameField(fn, forward)
		}
		replaceNameField(v, forward)
	}
}

func rewriteMessageToolNames(obj map[string]any, forward map[string]string) {
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return
	}
	for _, rawMsg := range msgs {
		msg, ok := rawMsg.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)
		switch role {
		case "assistant":
			replaceCallNames(msg, forward)
		case "tool", "function":
			replaceNameField(msg, forward)
		}
	}
}

func replaceNameField(holder map[string]any, mapping map[string]string) {
	if holder == nil {
		return
	}
	if name, ok := holder["name"].(string); ok {
		if mapped, hit := mapping[name]; hit {
			holder["name"] = mapped
		}
	}
}

func replaceCallNames(msg map[string]any, mapping map[string]string) {
	switch tcs := msg["tool_calls"].(type) {
	case []any:
		for _, rawTC := range tcs {
			tc, ok := rawTC.(map[string]any)
			if !ok {
				continue
			}
			if fn, ok := tc["function"].(map[string]any); ok {
				replaceNameField(fn, mapping)
			}
		}
	case []map[string]any:
		for _, tc := range tcs {
			if fn, ok := tc["function"].(map[string]any); ok {
				replaceNameField(fn, mapping)
			}
		}
	}
	if fc, ok := msg["function_call"].(map[string]any); ok {
		replaceNameField(fc, mapping)
	}
}

func restoreCallNames(msg map[string]any, reverse map[string]string) {
	replaceCallNames(msg, reverse)
}

var (
	subSchemaOneKeys = []string{
		"items", "additionalItems", "unevaluatedItems", "contains",
		"not", "if", "then", "else", "propertyNames",
	}
	subSchemaListKeys = []string{"anyOf", "oneOf", "allOf", "prefixItems"}
	subSchemaMapKeys  = []string{
		"properties", "patternProperties", "$defs", "definitions", "dependentSchemas",
	}

	validJSONTypes = map[string]bool{
		"string":  true,
		"number":  true,
		"integer": true,
		"boolean": true,
		"object":  true,
		"array":   true,
		"null":    true,
	}

	pythonTypeAliases = map[string]string{
		"str":   "string",
		"int":   "integer",
		"float": "number",
		"bool":  "boolean",
		"dict":  "object",
		"list":  "array",
	}
)

// FitSchemaCompatNode 对单个 JSON Schema 节点执行原地兼容补齐（不做深层递归）：
//   - 清理代理项范围正则（^[^\uD800-\uDFFF]*$ / ^[^\x{D800}-\x{DFFF}]*$）
//   - 修正 pattern 中非转义的 \0 为 \u0000
//   - 将 SUB_ONE / SUB_LIST / SUB_MAP 中的布尔子 Schema 转为 {} / {"not": {}}（排除 additionalProperties 与 unevaluatedProperties）
//   - 清洗与标准化 type（别名映射、大小写兼容、数组去重过滤与单元素压扁）
//   - 规范化 enum（FitEnumSchema）
func FitSchemaCompatNode(n map[string]any) {
	if n == nil {
		return
	}
	fitPatternCompat(n)
	fitBoolSubSchemas(n)
	normalizeSchemaType(n)
	FitEnumSchema(n)
}

func fitPatternCompat(n map[string]any) {
	p, ok := n["pattern"].(string)
	if !ok {
		return
	}
	switch p {
	case `^[^\uD800-\uDFFF]*$`, `^[^\x{D800}-\x{DFFF}]*$`:
		delete(n, "pattern")
		return
	}
	if strings.Contains(p, `\0`) {
		n["pattern"] = fixNullEscapeInPattern(p)
	}
}

func fixNullEscapeInPattern(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); {
		if p[i] != '\\' {
			b.WriteByte(p[i])
			i++
			continue
		}
		j := i
		for j < len(p) && p[j] == '\\' {
			j++
		}
		bsCount := j - i
		// 奇数个反斜杠说明最后一个 '\' 处于未转义态，若后接 '0' 且不跟数字则构成 \0 转义。
		if bsCount%2 == 1 && j < len(p) && p[j] == '0' && (j+1 >= len(p) || p[j+1] < '0' || p[j+1] > '9') {
			b.WriteString(p[i : j-1])
			b.WriteString(`\u0000`)
			i = j + 1
			continue
		}
		b.WriteString(p[i:j])
		i = j
	}
	return b.String()
}

func boolToSubSchema(b bool) map[string]any {
	if b {
		return map[string]any{}
	}
	return map[string]any{"not": map[string]any{}}
}

func fitBoolSubSchemas(n map[string]any) {
	for _, k := range subSchemaOneKeys {
		if b, ok := n[k].(bool); ok {
			n[k] = boolToSubSchema(b)
		}
	}
	for _, k := range subSchemaListKeys {
		arr, ok := n[k].([]any)
		if !ok {
			continue
		}
		for i, elem := range arr {
			if b, ok := elem.(bool); ok {
				arr[i] = boolToSubSchema(b)
			}
		}
	}
	for _, k := range subSchemaMapKeys {
		m, ok := n[k].(map[string]any)
		if !ok {
			continue
		}
		for mk, mv := range m {
			if b, ok := mv.(bool); ok {
				m[mk] = boolToSubSchema(b)
			}
		}
	}
}

func canonicalSchemaType(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if mapped, ok := pythonTypeAliases[s]; ok {
		s = mapped
	}
	if validJSONTypes[s] {
		return s, true
	}
	return "", false
}

func normalizeSchemaType(n map[string]any) {
	raw, exists := n["type"]
	if !exists {
		return
	}
	switch v := raw.(type) {
	case string:
		if norm, ok := canonicalSchemaType(v); ok {
			n["type"] = norm
		} else {
			delete(n, "type")
		}
	case []any:
		dedup := deduplicateSchemaTypes(v)
		applyCleanedTypeList(n, dedup)
	case []string:
		items := make([]any, len(v))
		for i, s := range v {
			items[i] = s
		}
		dedup := deduplicateSchemaTypes(items)
		applyCleanedTypeList(n, dedup)
	default:
		delete(n, "type")
	}
}

func deduplicateSchemaTypes(items []any) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			continue
		}
		norm, valid := canonicalSchemaType(s)
		if !valid || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}

func applyCleanedTypeList(n map[string]any, list []string) {
	switch len(list) {
	case 0:
		delete(n, "type")
	case 1:
		n["type"] = list[0]
	default:
		out := make([]any, len(list))
		for i, s := range list {
			out[i] = s
		}
		n["type"] = out
	}
}

// FitEnumSchema 规范化单节点上的 enum 与 type 搭配：
//   - enum 非数组或空数组时直接删除 enum
//   - type 已是合法单非空类型 T 或 [T, "null"] 时保持不动
//   - 否则按元素实际 JSON 类型分组，<=1 种非空类型时补齐/设置 type，>=2 种时拆分为 anyOf 分支
func FitEnumSchema(n map[string]any) {
	if n == nil {
		return
	}
	rawEnum, hasEnum := n["enum"]
	if !hasEnum {
		return
	}
	vals, ok := enumAsSlice(rawEnum)
	if !ok || len(vals) == 0 {
		delete(n, "enum")
		return
	}
	if isValidSingleOrNullableType(n["type"]) {
		return
	}

	kinds := make([]string, len(vals))
	hasInt, hasNum, hasNull := false, false, false
	for i, val := range vals {
		k := jsonValueType(val)
		if k == "" {
			return
		}
		kinds[i] = k
		switch k {
		case "integer":
			hasInt = true
		case "number":
			hasNum = true
		case "null":
			hasNull = true
		}
	}
	mergeNumeric := hasInt && hasNum

	type enumGroup struct {
		typ    string
		values []any
	}
	var groups []enumGroup
	groupIdx := make(map[string]int, 4)

	for i, val := range vals {
		k := kinds[i]
		if k == "null" {
			continue
		}
		if mergeNumeric && k == "integer" {
			k = "number"
		}
		if idx, exists := groupIdx[k]; exists {
			groups[idx].values = append(groups[idx].values, val)
		} else {
			groupIdx[k] = len(groups)
			groups = append(groups, enumGroup{typ: k, values: []any{val}})
		}
	}

	switch len(groups) {
	case 0:
		if hasNull {
			n["type"] = "null"
		}
	case 1:
		t := groups[0].typ
		if hasNull {
			n["type"] = []any{t, "null"}
		} else {
			n["type"] = t
		}
	default:
		delete(n, "enum")
		delete(n, "type")
		split := make([]any, 0, len(groups)+1)
		for _, g := range groups {
			split = append(split, map[string]any{
				"type": g.typ,
				"enum": g.values,
			})
		}
		if hasNull {
			split = append(split, map[string]any{"type": "null"})
		}
		if _, hasAnyOf := n["anyOf"].([]any); hasAnyOf {
			allOf, _ := n["allOf"].([]any)
			n["allOf"] = append(allOf, map[string]any{"anyOf": split})
		} else {
			n["anyOf"] = split
		}
	}
}

func enumAsSlice(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out, true
	}
	return nil, false
}

func isValidSingleOrNullableType(raw any) bool {
	isNonNull := func(s string) bool {
		return validJSONTypes[s] && s != "null"
	}
	switch v := raw.(type) {
	case string:
		return isNonNull(v)
	case []any:
		if len(v) != 2 {
			return false
		}
		a, okA := v[0].(string)
		b, okB := v[1].(string)
		if !okA || !okB {
			return false
		}
		return (isNonNull(a) && b == "null") || (a == "null" && isNonNull(b))
	case []string:
		if len(v) != 2 {
			return false
		}
		return (isNonNull(v[0]) && v[1] == "null") || (v[0] == "null" && isNonNull(v[1]))
	}
	return false
}

func jsonValueType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case []any, []string:
		return "array"
	case map[string]any:
		return "object"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return "integer"
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return ""
		}
		if x == math.Trunc(x) {
			return "integer"
		}
		return "number"
	case float32:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return ""
		}
		if f == math.Trunc(f) {
			return "integer"
		}
		return "number"
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return "integer"
		}
		if f, err := x.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return "number"
		}
		return ""
	}
	return ""
}
