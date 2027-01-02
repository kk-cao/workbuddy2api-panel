// sse.go 处理上游 SSE 流：聚合成单个 OpenAI 响应，或透传给客户端。
package upstream

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
)

// errEmptyStream 上游返回 200 但没有有效 SSE 数据帧（空流/只有注释/[DONE]）。
// 用哨兵错误替代裸 fmt.Errorf：StreamHint 的调用方（handler 流式路径）需要区分
// 「上游空流」与「客户端断连写失败」——空流是上游缺陷，应记 502 观测；写失败是
// 客户端已走，日志口径不同。Aggregate 与 StreamHint 共用同一哨兵（errors.Is 判定）。
var ErrStreamRead = errors.New("upstream stream read failed")
var errEmptyStream = errors.New("upstream stream contained no valid data events")

// errOrphanMarkupStream 上游流仅产出孤立 DSML 闭标签（无可见正文、无工具调用）。
var errOrphanMarkupStream = errors.New("upstream stream emitted only orphan tool markup")

// IsEmptyStreamError 报告错误是否为「上游空流」（无有效 SSE 帧）——供 handler
// 在流式路径把空流记为失败观测（HTTP 头已发出只能 200，但日志/状态应收敛到
// upstream_parse 同语义），与客户端断连类错误区分。
func IsEmptyStreamError(err error) bool { return errors.Is(err, errEmptyStream) }

// IsOrphanMarkupError 报告错误是否为「上游流仅产出孤立 DSML 闭标签」。
func IsOrphanMarkupError(err error) bool { return errors.Is(err, errOrphanMarkupStream) }

// readReplyLine keeps SSE incremental. Only a bare JSON body (HTTP 200
// instead of an event stream) needs a decoder spanning multiple lines.
// Process payload before err: the final read can also carry a complete denial.
func readReplyLine(br *bufio.Reader) (payload, other string, err error) {
	line, err := br.ReadString('\n')
	text := strings.TrimRight(line, "\r\n")
	if data, ok := strings.CutPrefix(text, "data:"); ok {
		return strings.TrimPrefix(data, " "), "", err
	}
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		var raw json.RawMessage
		var body io.Reader = strings.NewReader(line)
		if err == nil {
			body = io.MultiReader(body, br)
		}
		if decodeErr := json.NewDecoder(body).Decode(&raw); decodeErr != nil {
			if err != nil && err != io.EOF {
				return "", "", err
			}
			return "", "", ErrStreamRead
		}
		return string(raw), "", io.EOF
	}
	if text != "" {
		other = line
	}
	return "", other, err
}

// Inspect only the envelope. Text, tool arguments and usage can contain
// arbitrary codes or even quoted upstream errors.
func replyFrameError(obj map[string]any, payload string) *Error {
	if obj["error"] == nil && obj["code"] == nil && obj["data"] == nil {
		return nil
	}
	env, failed, err := decodeMaintenanceEnvelope([]byte(payload))
	if err != nil {
		// Legacy errors sometimes carry a symbolic code instead of a number.
		if obj["error"] != nil && obj["error"] != false {
			return FrameError(payload)
		}
		return nil
	}
	if !failed {
		return nil
	}
	if env.nestedFailure || protectedReplyCode(env.Code) {
		return FrameError(payload)
	}
	return nil
}

// Malformed error envelopes are read failures, never revocation evidence.
// Keep the existing fallback for unrelated non-JSON SSE messages.
func partialReplyError(payload string) bool {
	return looksLikeJSON(payload) && (strings.Contains(payload, `"error"`) || strings.Contains(payload, `"code"`))
}

func protectedReplyCode(code int) bool {
	switch code {
	case 401, 403, 429, 6023, 12153, 11140:
		return true
	}
	return false
}

// Aggregate 读取完整 SSE 流，聚合 delta.content 为单个 OpenAI chat.completion 响应。
// 分片/半行由 bufio.Reader.ReadString 处理；遇到 "data: [DONE]" 结束。
// tool_calls 以流式 delta 到达（按 index 合并：首片带 id/type/name，后续只带 arguments 片段）。
func Aggregate(r io.Reader) (map[string]any, error) {
	return AggregateWithOptions(r, nil, nil)
}

// AggregateWithOptions 同 Aggregate，但支持旁路采集思考签名 extra_fields 与还原工具名。
func AggregateWithOptions(r io.Reader, tap *ExtraFieldsTap, toolNames *ToolNameMap) (map[string]any, error) {
	return AggregateWithRedact(r, tap, toolNames, nil)
}

// AggregateWithRedact 同 AggregateWithOptions，并使用请求级 RedactScope 还原脱敏占位符。
func AggregateWithRedact(r io.Reader, tap *ExtraFieldsTap, toolNames *ToolNameMap, redact *RedactScope) (map[string]any, error) {
	return aggregateReply(r, tap, toolNames, redact, false)
}

// AggregateChecked rejects an early EOF before either a finish reason or [DONE].
func AggregateChecked(r io.Reader, tap *ExtraFieldsTap, toolNames *ToolNameMap, redact *RedactScope) (map[string]any, error) {
	return aggregateReply(r, tap, toolNames, redact, true)
}

func aggregateReply(r io.Reader, tap *ExtraFieldsTap, toolNames *ToolNameMap, redact *RedactScope, requireTerminal bool) (map[string]any, error) {
	progress := startProgress(r)
	br := bufio.NewReaderSize(r, 64*1024)
	var (
		id, model     string
		created       float64
		content       strings.Builder
		reasoning     strings.Builder
		role          = "assistant"
		finishReason  string
		usage         map[string]any
		gotAnyContent bool
		validEvents   int
		sawDone       bool // 上游显式发过 data: [DONE]（正常收尾）
		toolCalls     = map[int]map[string]any{}
		toolOrder     []int
		// toolSeq 缺 index 的 tool_call 的分配序号源：跨帧延续「最近分配」槽位，
		// 同帧内递增（见 mergeToolCallsChunk 注释）。
		toolSeq int
		// idIndex id → 已分配的 index：跨帧持续（延续碎片的 id 常出现在后续帧），
		// 供缺 index 时按 id 归位既有调用（见 mergeToolCallsChunk 注释）。
		idIndex = map[string]int{}
	)
	// appendContent 是「已取到正文」（gotAnyContent latch）的唯一写入点：delta 与
	// message 两路 content 都必须经此并入，规约只有一份（issue #142）——
	//   S1 空串不算「已取到正文」、不占 latch 名额：OpenAI 风格 role-only 首帧
	//      （delta.content=""）和整条空 message 帧是常态帧，若空串置位 latch，
	//      后续真正文会被 message 回退分支的 !gotAnyContent 守卫静默拒绝；
	//   S2 空串本身也无可追加字节，跳过 WriteString 与追加语义自洽。
	appendContent := func(txt string) {
		if txt == "" {
			return
		}
		content.WriteString(txt)
		gotAnyContent = true
	}
	// mergeToolCallsChunk 把一段 tool_calls 数组按 index 合并进累计表。
	// delta（流式分片，按 index 累积）与 message（非 delta 整条）共用同一合并逻辑，
	// 保证「上游给的身份/函数名不丢、arguments 拼接语义一致」。
	//
	// index 缺失兼容：OpenAI 规范要求 delta 帧的 tool_call 带 index（标记分片归属），
	// 但部分上游省略它。此前缺 index 一律归 0——多调用场景下不同 call 被合并进同一
	// index 槽，arguments 串联、name 互相覆盖（数据污染）。修法按「id 优先、lastIdx 兜底」：
	//   - 带 index → 按 index 累积（合规形态，零改动）；
	//   - 缺 index 带 id 且 id 已见过 → 延续该 id 所在 index；
	//   - 缺 index 带 id 且 id 是新的 → 开新序号（多调用不合并）；
	//   - 缺 index 无 id → 追加到最近收到碎片的 index（单个调用的延续分片无 id
	//     是标准形态），无既往则开新号。
	// 带 index 的碎片照常按 index 累积，不受影响。
	// nextToolIndex 分配下一个不冲突的缺 index 序号：从 toolSeq 起递增跳过既有
	// index（合规流的 index 是 0..N-1，缺 index 的补位不能覆盖它们）。
	nextToolIndex := func() int {
		for {
			idx := toolSeq
			toolSeq++
			if _, used := toolCalls[idx]; !used {
				return idx
			}
		}
	}
	mergeToolCallsChunk := func(tcs []any) {
		for _, tc := range tcs {
			call, ok := tc.(map[string]any)
			if !ok {
				continue
			}
			idx := -1
			if v, ok := call["index"].(float64); ok {
				idx = int(v)
			} else if cid, _ := call["id"].(string); cid != "" {
				if mid, seen := idIndex[cid]; seen {
					idx = mid // 该 id 已归位过：延续既有调用（跨帧有效）
				} else {
					idx = nextToolIndex()
				}
			} else if len(toolOrder) > 0 {
				idx = toolOrder[len(toolOrder)-1] // 无 id 碎片：延续最近调用
			} else {
				idx = nextToolIndex()
			}
			merged, seen := toolCalls[idx]
			if !seen {
				merged = map[string]any{"index": idx}
				toolCalls[idx] = merged
				toolOrder = append(toolOrder, idx)
			}
			if cid, _ := call["id"].(string); cid != "" {
				idIndex[cid] = idx
			}
			if cid, _ := merged["id"].(string); cid != "" {
				idIndex[cid] = idx
			}
			mergeToolCallDelta(merged, call)
		}
	}
	// mergeMessageFields 把非 delta 的完整 message 内容并入聚合（message 是整条下发，
	// 非流式拼接，content 只取一次）。role/reasoning_content/tool_calls 与 delta 分支
	// 同构透出；content 同样置 gotAnyContent，与 delta 路径的 latch 语义一致
	// （一帧整条 message 之后，后续 delta 帧不重复追加）。
	mergeMessageFields := func(msg map[string]any) {
		if r2, ok := msg["role"].(string); ok && r2 != "" {
			role = r2
		}
		if txt, ok := msg["content"].(string); ok {
			appendContent(txt)
		}
		if rc, ok := msg["reasoning_content"].(string); ok {
			reasoning.WriteString(rc)
		}
		if tcs, ok := msg["tool_calls"].([]any); ok {
			mergeToolCallsChunk(tcs)
		}
	}
	for {
		payload, _, err := readReplyLine(br)
		if payload != "" {
			if payload == "[DONE]" {
				sawDone = true
				break
			} else {
				var whole map[string]any
				parts := []string{payload}
				if json.Unmarshal([]byte(payload), &whole) != nil {
					whole = nil
					parts = SplitConcatenatedJSON(payload)
				}
				for _, part := range parts {
					chunk := whole
					if chunk == nil && json.Unmarshal([]byte(part), &chunk) != nil {
						if requireTerminal && partialReplyError(part) {
							return nil, ErrStreamRead
						}
						continue
					}
					progress.observe(chunk)
					if requireTerminal {
						if failure := replyFrameError(chunk, part); failure != nil {
							return nil, failure
						}
					}
					// 有效事件计数：仅 JSON 解析成功的数据帧计入（解析失败沿用静默 continue）。
					validEvents++
					if tap != nil {
						tap.FeedChunk(chunk)
					}
					if v, ok := chunk["id"].(string); ok && id == "" {
						id = v
					}
					if v, ok := chunk["model"].(string); ok && model == "" {
						model = v
					}
					if v, ok := chunk["created"].(float64); ok && created == 0 {
						created = v
					}
					if u, ok := chunk["usage"].(map[string]any); ok {
						usage = u
					}
					if ch, ok := chunk["choices"].([]any); ok {
						for _, ci := range ch {
							c, _ := ci.(map[string]any)
							if c == nil {
								continue
							}
							if fr, ok := c["finish_reason"].(string); ok && fr != "" {
								finishReason = fr
							}
							if delta, ok := c["delta"].(map[string]any); ok {
								if r2, ok := delta["role"].(string); ok && r2 != "" {
									role = r2
								}
								if txt, ok := delta["content"].(string); ok {
									appendContent(txt)
								}
								if rc, ok := delta["reasoning_content"].(string); ok {
									reasoning.WriteString(rc)
								}
								if tcs, ok := delta["tool_calls"].([]any); ok {
									mergeToolCallsChunk(tcs)
								}
							}
							// 有的上游把完整消息放在 message 里（非 delta）：
							// 整条并入（role/content/reasoning_content/tool_calls），
							// 与 delta 分支同构。delta 已取过正文（gotAnyContent）则跳过
							// （避免与 delta 路径重复拼接——PR #134 的 latch 语义）。
							if msg, ok := c["message"].(map[string]any); ok && !gotAnyContent {
								mergeMessageFields(msg)
							}
						}
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
	}
	if validEvents == 0 {
		// 上游返回 200 但没有任何有效数据事件（空流/只有 [DONE]/只有注释行）：
		// 不再合成空 content 的假成功响应，直接报错，由 handler 映射为 502 upstream_parse。
		return nil, errEmptyStream
	}
	if strings.TrimSpace(finishReason) == "" {
		if requireTerminal && !sawDone {
			return nil, ErrStreamRead
		}
		finishReason = "stop"
	}
	if id == "" {
		id = fmt.Sprintf("chatcmpl-%d", time.Now().UnixNano())
	}
	if created == 0 {
		created = float64(time.Now().Unix())
	}
	message := map[string]any{
		"role":    role,
		"content": content.String(),
	}
	if reasoning.Len() > 0 {
		message["reasoning_content"] = reasoning.String()
	}
	if len(toolOrder) > 0 {
		sort.Ints(toolOrder)
		calls := make([]map[string]any, 0, len(toolOrder))
		for _, idx := range toolOrder {
			calls = append(calls, toolCalls[idx])
		}
		// P1b：流被截断时 tool_call 的 arguments 是残缺 JSON（解析失败），不把脏参数
		// 交给客户端——残留分片会被客户端解析成非法 JSON 卡死会话。截断的两个来源：
		//   - finish_reason=="length"（模型因 max_tokens 提前中止）；
		//   - 上游连接中断（EOF 收尾但未发 data: [DONE]，sawDone=false）。
		// 完整参数原样保留（正例零改动）；空参数（无参工具）不是截断，同样保留。
		// 此前只认 finish_reason=="length"，EOF 截断的 tool_calls 残缺参数被原样下发。
		if finishReason == "length" || !sawDone {
			calls = dropTruncatedToolCalls(calls)
		}
		if len(calls) > 0 {
			message["tool_calls"] = calls
		}
	}
	resp := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": int64(created),
		"model":   model,
		"choices": []any{
			map[string]any{
				"index":         0,
				"message":       message,
				"finish_reason": finishReason,
			},
		},
	}
	if usage != nil {
		// OpenAI 非流式 usage 必含 total_tokens。上游若只发 prompt_tokens +
		// completion_tokens（部分上游末帧缺 total），网关合成补齐——否则严格按
		// schema 校验的客户端收不到 total_tokens。已有 total 或二者缺一不补
		// （不臆造：单边有值无法合成可信的 total）。
		resp["usage"] = normalizeUsageCacheAliases(ensureUsageTotal(usage))
	}
	if toolNames != nil {
		toolNames.RestoreFrame(resp)
	}
	restoreRedactFrame(resp, redact)
	return resp, nil
}

// ensureUsageTotal 在 usage 缺 total_tokens 但 prompt_tokens/completion_tokens 都在时
// 补齐 total = prompt + completion（通过新 map 合并，不修改原上游 map）。
// 任一缺失或已有 total 时原样返回。
func ensureUsageTotal(u map[string]any) map[string]any {
	if _, ok := u["total_tokens"]; ok {
		return u
	}
	pt, pok := num64(u["prompt_tokens"])
	ct, cok := num64(u["completion_tokens"])
	if !pok || !cok {
		return u
	}
	out := make(map[string]any, len(u)+1)
	for k, v := range u {
		out[k] = v
	}
	out["total_tokens"] = pt + ct
	return out
}

// num64 把 JSON number（float64/int64 均可）归一为 float64；非数字返回 ok=false。
//
// 注意与 payload.go 的类型 switch 语义不同：那边是翻译请求别名字段（非数字拒绝
// 整个请求），这边是聚合响应求和（非数字只跳过合成）。防后人合并两处。
func num64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	default:
		return 0, false
	}
}

// mergeToolCallDelta 把流式 tool_call 片段合并到累计对象：
// id/type/function.name 直覆盖（后续分片通常缺省），function.arguments 拼接。
func mergeToolCallDelta(merged, delta map[string]any) {
	if v, ok := delta["id"].(string); ok && v != "" {
		merged["id"] = v
	}
	if v, ok := delta["type"].(string); ok && v != "" {
		merged["type"] = v
	}
	df, _ := delta["function"].(map[string]any)
	if df == nil {
		return
	}
	mf, _ := merged["function"].(map[string]any)
	if mf == nil {
		mf = map[string]any{}
		merged["function"] = mf
	}
	if v, ok := df["name"].(string); ok && v != "" {
		mf["name"] = v
	}
	if v, ok := df["arguments"].(string); ok && v != "" {
		if prev, _ := mf["arguments"].(string); prev != "" {
			mf["arguments"] = prev + v
		} else {
			mf["arguments"] = v
		}
	}
}

// stripToolCallNames 收敛流式 tool_calls 的 name 语义为「每个 index 只出现一次」：
// 首次非空时保留 function.name，同一 index 后续分片里的 name 键一律删除（无论上游是
// 空串还是重复非空串）。这是 OpenAI 官方流的真实形态——首帧带 name，后续帧只带
// arguments 片段、不再出现 name 键——因此是累加型与覆盖型客户端的共同祖先行为。
//
// 两类消费模型在该形态下同时正确：
//   - 累加型（官方 WorkBuddy/CodeBuddy `name += tc_function?.name || ""`）：
//     后续分片 name 键缺失 → 追加空串，累积 name 保持唯一，不再拼成 Bash×帧数（issue #82）。
//   - 覆盖型（hawklithm#2 / Grok Build `name ?? state.name` 或 `if (name) state.name = name`）：
//     后续分片 name 键缺失 → 保留已建好的首帧 name，不被空串意外清空。
//     键缺失是比空串更安全的形态：`??` 与 truthy 守卫对缺失键必然保留旧值，
//     而对空串，`??` 会误判为重设并清空工具名。
//
// seen 记录每个 index 是否已发过非空工具名，允许名字迟于首片到达。
// 只动 function.name 键，id/type/arguments 原样透传。
func stripToolCallNames(obj map[string]any, seen *toolStream) {
	choices, _ := obj["choices"].([]any)
	for pos, ci := range choices {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		delta, _ := c["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		if v, ok := c["index"].(float64); ok {
			pos = int(v)
		}
		tcs, _ := delta["tool_calls"].([]any)
		for _, tci := range tcs {
			tc, _ := tci.(map[string]any)
			if tc == nil {
				continue
			}
			seen.observe(pos, tc)
		}
	}
}

// normalizeFrame 以 OpenAI 流式规范白名单重建帧：仅保留标准字段，
// 剔除上游噪声（finish_reason:"" → null、空 content/refusal、空 tool_calls 列表、
// 空占位 function_call、顶层未知字段），空 delta 键一律省略，
// usage 缺失 → null，保证任意标准客户端按规范解析。
func normalizeFrame(obj map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"id", "object", "created", "model", "system_fingerprint", "service_tier"} {
		if v, ok := obj[k]; ok && v != nil {
			out[k] = v
		}
	}
	if _, ok := out["object"]; !ok {
		out["object"] = "chat.completion.chunk"
	}
	if _, ok := out["id"]; !ok {
		out["id"] = "chatcmpl-wb2api"
	}
	if chs, ok := obj["choices"].([]any); ok {
		nchs := make([]any, 0, len(chs))
		for _, ci := range chs {
			c, ok := ci.(map[string]any)
			if !ok {
				continue
			}
			nc := map[string]any{}
			if idx, ok := c["index"]; ok {
				nc["index"] = idx
			}
			delta := map[string]any{}
			if d, ok := c["delta"].(map[string]any); ok {
				if v, ok := d["role"].(string); ok && v != "" {
					delta["role"] = v
				}
				if v, ok := d["content"].(string); ok && v != "" {
					delta["content"] = v
				}
				if v, ok := d["reasoning_content"].(string); ok && v != "" {
					delta["reasoning_content"] = v
				}
				if v, ok := d["refusal"].(string); ok && v != "" {
					delta["refusal"] = v
				}
				if tcs, ok := d["tool_calls"].([]any); ok && len(tcs) > 0 {
					delta["tool_calls"] = tcs
				}
				if fc, ok := d["function_call"]; ok && fc != nil {
					// 空占位 function_call（name/arguments 全空）视为噪声剔除
					keep := false
					if fcm, ok2 := fc.(map[string]any); ok2 {
						n, _ := fcm["name"].(string)
						a, _ := fcm["arguments"].(string)
						keep = n != "" || a != ""
					} else {
						keep = true
					}
					if keep {
						delta["function_call"] = fc
					}
				}
			}
			nc["delta"] = delta
			if fr, ok := c["finish_reason"].(string); ok && fr != "" {
				nc["finish_reason"] = fr
			} else {
				nc["finish_reason"] = nil
			}
			nchs = append(nchs, nc)
		}
		out["choices"] = nchs
	}
	if rawUsage, ok := obj["usage"]; ok {
		if u, ok := rawUsage.(map[string]any); ok {
			out["usage"] = normalizeUsageCacheAliases(u)
		} else {
			out["usage"] = rawUsage
		}
	} else {
		out["usage"] = nil
	}
	return out
}

// Stream 透传上游 SSE 到 w（逐帧规范化后 flush），保证至少写一个 [DONE]。
// 调用方必须先设置过 status 200；本函数自设 SSE headers。
// 流式策略：逐帧透传（规范化已剥空 content 噪声），恢复与上游一致的平滑流式。
//
// 鉴权与拒绝帧只向观察者提供原文，向客户端写出固定错误。
func Stream(w http.ResponseWriter, r io.Reader) error {
	return StreamHint(w, r, nil)
}

// StreamOption StreamHint 的可选行为开关。
// WithErrorFrameObserver 只做旁路观测、不改透传字节；WithMarkupRepair 会改写出站
// 帧（把正文里的原生工具调用标记还原成 delta.tool_calls，见 dsml.go）。
type StreamOption func(*streamOptions)

type streamOptions struct {
	receipts     session.ToolReceipts
	onChunk      func(map[string]any)
	continuation *continuationGuard
	onErrorFrame func(payload string)
	report       *StreamReport
	markup       *MarkupRepair
	extraTap     *ExtraFieldsTap
	toolNames    *ToolNameMap
	redact       *RedactScope
}

// WithRedactScope 注册本次请求独立的脱敏还原作用域。
func WithRedactScope(scope *RedactScope) StreamOption {
	return func(o *streamOptions) { o.redact = scope }
}

// WithExtraFieldsTap 注册流式思考签名（delta.extra_fields）旁路提取器。
func WithExtraFieldsTap(tap *ExtraFieldsTap) StreamOption {
	return func(o *streamOptions) { o.extraTap = tap }
}

// WithToolNameMap 注册工具名还原映射，将规范化后的安全工具名无损还原为客户端原名。
func WithToolNameMap(m *ToolNameMap) StreamOption {
	return func(o *streamOptions) { o.toolNames = m }
}

// WithMarkupRepair 注册「模型原生工具调用标记」修复器（见 dsml.go）。
//
// 上游在没有 tools 的请求里会把工具调用吐成标记文本，Codex 这类只执行结构化
// function_call 的客户端于是把它当普通正文落进会话历史，回合直接结束、工具一次
// 都没跑。挂上修复器后，这类标记在透传前被还原成 delta.tool_calls。
//
// 传 nil、或传入未启用的修复器（客户端没声明过 tools）→ 与 Stream 行为逐字节一致。
func WithMarkupRepair(r *MarkupRepair) StreamOption {
	return func(o *streamOptions) { o.markup = r }
}

// WithChunkObserver reads a decoded upstream frame before any transformations.
// Observers run synchronously and must not retain or mutate the frame.
func WithChunkObserver(f func(map[string]any)) StreamOption {
	return func(o *streamOptions) { o.onChunk = f }
}

// WithErrorFrameObserver 注册"上游以 error 帧报错"的观察者：透传该帧之前先用
// payload（原始 data 内容）回调一次。给调用方一个**账号处置**的挂载点——
// 上游「200 + error 帧」是真实形态（6004 限流、内容拦截、审核），此前网关在读
// 第一帧之前就把账号记成功，限流号被当成健康号；有观察者后可在流尾按帧分类处置。
func WithErrorFrameObserver(fn func(payload string)) StreamOption {
	return func(o *streamOptions) { o.onErrorFrame = fn }
}

// StreamHint 在写出前按需给错误帧追加 gateway_hint。鉴权与拒绝帧先脱敏。
// 受保护的拒绝总是返回错误。使用 WithStreamReport 时，其他错误帧也返回错误；
// 旧调用方仍可从流中直接消费普通业务错误。
func StreamHint(w http.ResponseWriter, r io.Reader, hintFn func(string) string, opts ...StreamOption) error {
	var o streamOptions
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	return streamHintImpl(w, r, hintFn, o)
}

// StreamHintWithRedact 显式携带请求级 RedactScope 与各扩展开关的流式转发入口。
func StreamHintWithRedact(w io.Writer, r io.Reader, model string, repair *MarkupRepair, hintFn func(errFrame string) string, tap *ExtraFieldsTap, toolNames *ToolNameMap, redact *RedactScope) error {
	return streamHintImpl(w, r, hintFn, streamOptions{markup: repair, extraTap: tap, toolNames: toolNames, redact: redact})
}

func streamHintImpl(w io.Writer, r io.Reader, hintFn func(string) string, o streamOptions) error {
	repair, extraTap, toolNames, redact, onErrorFrame := o.markup, o.extraTap, o.toolNames, o.redact, o.onErrorFrame
	if rw, ok := w.(http.ResponseWriter); ok {
		h := rw.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		h.Set("Connection", "keep-alive")
		h.Set("X-Accel-Buffering", "no")
	}
	fl, _ := w.(http.Flusher)

	progress := startProgress(r)
	tools := toolStream{history: o.receipts}
	var sawDone, sawFinish bool

	// firstID 透传流的消息级 id 基准：缓存首个非空上游 id，后续帧缺失/空串时复用
	// （issue #35：同一条 SSE 消息所有帧共用一个真实 id，后台按 id 归并；此前中间帧
	// 一律补 chatcmpl-wb2api 哨兵，造成同流 id 分裂）。全流无真实 id → 才出现哨兵。
	firstID := ""

	// 标记修复（见 dsml.go）：把上游正文里的原生工具调用标记还原成 delta.tool_calls。
	synthIdx := 0
	maxToolIdx := -1
	toolFinishSent := false
	sawNativeToolCall := false
	sawErrorFrame := false
	var frameFailure error
	var heldStopFrame map[string]any
	unmask := newRedactStreamState(redact)

	// writeSSE 原样写出一帧并 flush。
	sendSSE := func(payload string) error {
		if _, werr := io.WriteString(w, "data: "+payload+"\n\n"); werr != nil {
			return werr
		}
		if fl != nil {
			fl.Flush()
		}
		return nil
	}

	// Hold only the ambiguous tool portion, not ordinary text or new IDs.
	// Never deliver an unverified partial operation on a read/stream error.
	var heldTools []string
	heldBytes := 0
	flushTools := func() error {
		if len(heldTools) > 0 && o.report != nil {
			o.report.ToolOutput = true
		}
		for _, payload := range heldTools {
			if err := sendSSE(payload); err != nil {
				return err
			}
		}
		heldTools = nil
		heldBytes = 0
		return nil
	}
	writeSSE := func(payload string) error {
		if !tools.review {
			if len(heldTools) > 0 {
				if err := flushTools(); err != nil {
					return err
				}
			}
			return sendSSE(payload)
		}
		heldBytes += len(payload)
		if heldBytes > 512<<10 || len(heldTools) >= 2048 {
			return ErrToolReviewLimit
		}
		heldTools = append(heldTools, payload)
		return nil
	}

	// writeRaw 原样写出一帧（绕过 normalizeFrame）。上游 error 帧（error-passthrough）
	// 与空流错误帧需保留 error 字段，不能被白名单剥掉，故经此写出。
	// gateway_hint：上游 error 帧透出前按 hintFn 附加 error.gateway_hint 字段
	// （error 对象上加一个键，message/code/requestId 等原文不动；hintFn 为
	// nil / 空串 / 非 JSON 帧 → 原样写出，零改写）。
	writeRaw := func(payload string) error {
		if hint := frameGatewayHint(hintFn, payload); hint != "" {
			payload = attachHintToErrorFrame(payload, hint)
		}
		return sendSSE(payload)
	}

	// writeChunk 把一个 chunk 对象按规范白名单重建后写出并 flush，同时维护三件跨帧
	// 状态：tool_calls name 收敛（每 index 仅首片带 name）、消息 id 续传、以及上游
	// 已用过的最大 tool_call index（供标记修复接续编号）。
	// fallback 是规范化失败时的兜底原文（与修复前「marshal 失败即原样透传」一致）。
	writeChunk := func(obj map[string]any, fallback string) error {
		// 先采集原始帧上的 extra_fields（normalizeFrame 白名单会剥离未知字段）。
		if extraTap != nil {
			extraTap.FeedChunk(obj)
		}

		if toolNames != nil {
			toolNames.RestoreFrame(obj)
		}
		stripToolCallNames(obj, &tools)
		if !tools.review && o.report != nil && !o.report.ToolOutput && HasToolOutput(obj) {
			o.report.ToolOutput = true
		}
		sawFinish = sawFinish || hasAnyFinishReason(obj)
		// id 续传：首帧非空真实 id 缓存；后续帧缺 id / 空 id 一律用缓存值，
		// 有自己 id 的帧保持原样（不同流分裂的帧允许各自 id）。
		if firstID == "" {
			if v, ok := obj["id"].(string); ok && v != "" {
				firstID = v
			}
		} else if v, ok := obj["id"].(string); !ok || v == "" {
			obj["id"] = firstID
		}
		if chs, ok := obj["choices"].([]any); ok {
			for _, ci := range chs {
				c, _ := ci.(map[string]any)
				if c == nil {
					continue
				}
				d, _ := c["delta"].(map[string]any)
				if d == nil {
					continue
				}
				tcs, _ := d["tool_calls"].([]any)
				if len(tcs) > 0 {
					sawNativeToolCall = true
				}
				for _, tci := range tcs {
					tc, _ := tci.(map[string]any)
					if tc == nil {
						continue
					}
					if v, ok := tc["index"].(float64); ok && int(v) > maxToolIdx {
						maxToolIdx = int(v)
					}
				}
			}
		}
		for _, pf := range unmask.restoreChunk(obj) {
			if raw, err := json.Marshal(normalizeFrame(pf)); err == nil {
				if werr := writeSSE(string(raw)); werr != nil {
					return werr
				}
			}
		}
		raw, err := json.Marshal(normalizeFrame(obj))
		if err != nil {
			return writeSSE(fallback)
		}
		return writeSSE(string(raw))
	}

	// repairFrame 在透传前跑标记修复，并把一帧展开成「可能多帧」：正文帧（标记被摘掉
	// 后的可见文本）+ N 个 delta.tool_calls 帧 + 收尾 finish_reason 帧。没有命中标记
	// 时原样返回入参帧（单元素），与修复前逐字节一致。
	repairFrame := func(obj map[string]any) []map[string]any {
		if !repair.Enabled() {
			return []map[string]any{obj}
		}
		chs, ok := obj["choices"].([]any)
		if !ok {
			return []map[string]any{obj}
		}
		var calls []MarkupCall
		frameHasNativeTC := false
		for _, ci := range chs {
			c, ok := ci.(map[string]any)
			if !ok {
				continue
			}
			d, ok := c["delta"].(map[string]any)
			if !ok {
				continue
			}
			if hasNonEmptyToolCalls(d["tool_calls"]) {
				frameHasNativeTC = true
			}
			txt, ok := d["content"].(string)
			if !ok || txt == "" {
				continue
			}
			emit, got := repair.Feed(txt)
			calls = append(calls, got...)
			if emit == "" {
				delete(d, "content")
			} else {
				d["content"] = emit
			}
		}
		if frameHasNativeTC {
			sawNativeToolCall = true
		}
		if len(calls) == 0 {
			// 本帧没命中标记；但本流此前还原过调用 → 把上游的 stop 收尾改写成
			// tool_calls，客户端据此知道「回合以工具调用结束」而不是「模型只说了话」。
			if synthIdx > 0 && rewriteFinishReason(obj, "tool_calls") {
				toolFinishSent = true
			} else if repair.OrphanOnly() && !sawNativeToolCall && synthIdx == 0 {
				if hasFinishReason(obj, "stop") {
					takeFinishReason(obj)
					heldStopFrame = finishOnlyFrame(obj, "stop")
					if obj["usage"] != nil {
						heldStopFrame["usage"] = obj["usage"]
						delete(obj, "usage")
					}
					if isEmptyDeltaFrame(obj) {
						return nil
					}
				} else if hasAnyFinishReason(obj) {
					// length / content_filter 等非 stop 终止帧直接放行，不丢帧。
					heldStopFrame = nil
				} else if isEmptyDeltaFrame(obj) && obj["usage"] == nil {
					return nil
				}
			} else if heldStopFrame != nil && (!repair.OrphanOnly() || sawNativeToolCall) {
				if hasAnyFinishReason(obj) {
					heldStopFrame = nil
					return []map[string]any{obj}
				}
				out := []map[string]any{obj, heldStopFrame}
				heldStopFrame = nil
				return out
			}
			return []map[string]any{obj}
		}
		heldStopFrame = nil
		// 命中：finish_reason 必须挪到工具调用帧之后，否则客户端在读到调用之前就
		// 认为回合已经结束。注意「本帧本来没有 finish_reason」时**不得**补一帧收尾
		// ——上游的收尾帧随后就到，补了会变成两个 finish_reason（后续那个由
		// rewriteFinishReason 改写）。
		fr := takeFinishReason(obj)
		out := []map[string]any{obj}
		for _, call := range calls {
			idx := maxToolIdx + 1 + synthIdx
			synthIdx++
			out = append(out, markupCallFrame(obj, idx, call))
		}
		if fr != "" {
			if fr == "stop" {
				fr = "tool_calls"
			}
			out = append(out, finishOnlyFrame(obj, fr))
			toolFinishSent = fr == "tool_calls"
		}
		return out
	}

	// The normal path passes frames straight through. A Hermes recovery may
	// briefly hold only the opening text while checking for an exact replay.
	flushContinuation := func() error {
		if o.continuation != nil {
			return o.continuation.flush(0, writeChunk)
		}
		return nil
	}
	// writeFrame 把 payload 按规范白名单重建后以 data: 帧写出并 flush。
	// 仅 JSON 解析成功时计数记为一次有效转发（JSON 解析失败照常降级原样写出，但不计数）。
	var writeFrame func(string) (int, error)
	writeFrame = func(payload string) (int, error) {
		if sawErrorFrame {
			return 0, nil
		}
		var obj map[string]any
		if json.Unmarshal([]byte(payload), &obj) != nil {
			if parts := SplitConcatenatedJSON(payload); len(parts) > 1 {
				log.Printf("WARN: [upstream] splitting %d concatenated frames", len(parts))
				n := 0
				for _, part := range parts {
					c, werr := writeFrame(part)
					if werr != nil {
						return n, werr
					}
					n += c
				}
				return n, nil
			}
			// Never forward or log a partial error document as free-form text.
			if partialReplyError(payload) {
				return 0, ErrStreamRead
			}
			if err := flushContinuation(); err != nil {
				return 0, err
			}
			// 非 JSON 帧：原样降级写出，不计数（与修复前一致）。
			if werr := writeSSE(payload); werr != nil {
				return 0, werr
			}
			return 0, nil
		}
		progress.observe(obj)
		if o.onChunk != nil {
			o.onChunk(obj)
		}
		// Classify before writes. Even a disconnected peer cannot cancel
		// observation of a denial already received. Auth envelopes can echo
		// credential material and must never be copied to the caller.
		if failure := replyFrameError(obj, payload); failure != nil {
			sawErrorFrame = true
			if onErrorFrame != nil {
				onErrorFrame(payload)
			}
			if err := flushContinuation(); err != nil {
				return 0, err
			}
			authFailure := IsAuthRejected(failure) || failure.Code == 401 || failure.Code == 12153
			protected := protectedReplyCode(failure.Code) || authFailure
			// Legacy passthrough callers consume ordinary error frames in-band.
			// Checked streams must not record a partial reply as a success.
			if protected || o.report != nil {
				frameFailure = errors.New("upstream rejected the request")
			}
			switch {
			case authFailure:
				payload = `{"error":{"type":"upstream_error","code":"upstream_auth_failed","message":"Upstream authentication failed."}}`
			case protected:
				payload = `{"error":{"type":"upstream_error","code":"upstream_rejected","message":"Upstream rejected the request."}}`
			case strings.ContainsAny(payload, "\r\n"):
				// Bare pretty-printed JSON must become one SSE data line.
				raw, _ := json.Marshal(obj)
				payload = string(raw)
			}
			if werr := writeRaw(payload); werr != nil {
				return 0, werr
			}
			return 1, nil
		}
		for _, ch := range repairFrame(obj) {
			if o.continuation != nil && len(o.continuation.candidates) > 0 {
				if err := o.continuation.forward(ch, payload, writeChunk); err != nil {
					return 0, err
				}
				continue
			}
			if werr := writeChunk(ch, payload); werr != nil {
				return 0, werr
			}
		}
		return 1, nil
	}

	br := bufio.NewReaderSize(r, 64*1024)
	validFrames := 0
readLoop:
	for {
		payload, other, err := readReplyLine(br)
		switch {
		case payload == "[DONE]":
			sawDone = true
			break readLoop
		case payload != "":
			n, werr := writeFrame(payload)
			validFrames += n
			if werr != nil {
				return werr
			}
			if sawErrorFrame {
				// Do not manufacture a successful tool finish or drain held output
				// after the upstream has explicitly ended the turn with an error.
				if err := sendSSE("[DONE]"); err != nil {
					return err
				}
				return frameFailure
			}
		case other != "":
			// 注释/其他行：原样透传
			if _, werr := io.WriteString(w, other); werr != nil {
				return werr
			}
			if fl != nil {
				fl.Flush()
			}
		}
		// 空行（帧分隔）吞掉：本函数自产 "\n\n"
		if err != nil {
			if err == io.EOF {
				break
			}
			if e := flushContinuation(); e != nil {
				return e
			}
			if o.report != nil && o.report.ExplicitErrors {
				return fmt.Errorf("%w: %w", ErrStreamRead, err)
			}
			return err
		}
	}
	if err := flushContinuation(); err != nil {
		return err
	}
	// 标记修复的尾部收尾：流结束时仍未判定的字节一律原文回吐（绝不吞字节，未闭合
	// 的块连起始标记一起交还）；若本流还原过调用、但上游从未给出收尾帧，补一帧
	// finish_reason: tool_calls，保证客户端不会把「工具调用回合」读成「模型只说了话」。
	if repair.Enabled() {
		if tail := repair.Flush(); tail != "" {
			tailObj := map[string]any{
				"object": "chat.completion.chunk",
				"choices": []any{map[string]any{
					"index": 0,
					"delta": map[string]any{"content": tail},
				}},
			}
			if werr := writeChunk(tailObj, ""); werr != nil {
				return werr
			}
			validFrames++
		}
	}
	for _, drainFrame := range unmask.drainFrames() {
		if werr := writeSSE(drainFrame); werr != nil {
			return werr
		}
		validFrames++
	}
	orphanFail := repair.Enabled() && repair.OrphanOnly() && !sawNativeToolCall && synthIdx == 0
	if !orphanFail && heldStopFrame != nil {
		if synthIdx > 0 {
			rewriteFinishReason(heldStopFrame, "tool_calls")
			toolFinishSent = true
		}
		if werr := writeChunk(heldStopFrame, ""); werr != nil {
			return werr
		}
		heldStopFrame = nil
	}
	if repair.Enabled() && synthIdx > 0 && !toolFinishSent {
		if werr := writeChunk(finishOnlyFrame(map[string]any{}, "tool_calls"), ""); werr != nil {
			return werr
		}
	}
	if len(heldTools) > 0 && !orphanFail && (sawDone || sawFinish) && !tools.incomplete() {
		if err := tools.receiptError(); err != nil {
			return err
		}
		if err := flushTools(); err != nil {
			return err
		}
	}
	if orphanFail {
		_ = writeRaw(`{"error":{"message":"upstream returned only orphan tool markup","type":"upstream_error","code":"upstream_parse"}}`)
		if _, err := io.WriteString(w, "data: [DONE]\n\n"); err != nil {
			return err
		}
		if fl != nil {
			fl.Flush()
		}
		return errOrphanMarkupStream
	}
	// 空流（0 有效帧）：先写一帧 error（绕过 normalizeFrame 原样保留 error 字段），
	// 再补 [DONE] 保证客户端能正常收尾，并返回非 nil error 供调用方记录。
	// 网关本地空流兜底帧走 hintFn=nil 的直写路径：该形态未覆盖（不编造 hint），
	// 且 writeRaw 的 hintFn 闭包在空流路径下可能携带上一帧的上下文造成误配。
	if validFrames == 0 {
		_ = writeRaw(`{"error":{"message":"empty upstream stream","type":"upstream_error","code":"upstream_parse"}}`)
	}
	if validFrames > 0 && o.report != nil {
		o.report.IncompleteTools = tools.incomplete()
		o.report.MissingTerminal = !sawDone && !sawFinish
		if o.report.ExplicitErrors && (o.report.MissingTerminal || o.report.IncompleteTools) {
			if err := writeRaw(`{"error":{"type":"upstream_error","code":"upstream_stream_interrupted","message":"The upstream reply was incomplete. Check tool results before retrying."}}`); err != nil {
				return err
			}
		}
	}
	// 保证恰好写一个 [DONE]（上游漏发时兜底补上）。
	if _, err := io.WriteString(w, "data: [DONE]\n\n"); err != nil {
		return err
	}
	if fl != nil {
		fl.Flush()
	}
	if validFrames == 0 {
		return errEmptyStream
	}
	return nil
}

// frameGatewayHint 取 error 帧的 gateway_hint（hintFn 缺失/异常返回空串 → 不附加）。
func frameGatewayHint(hintFn func(string) string, payload string) string {
	if hintFn == nil {
		return ""
	}
	// panic 隔离：hint 判定是补充功能，任何实现缺陷不得击穿流透传主路径。
	defer func() { _ = recover() }()
	return strings.TrimSpace(hintFn(payload))
}

// attachHintToErrorFrame 在 error 帧的 error 对象上附加 gateway_hint 字段。
// message/code/requestId 等既有键原样保留（只加不改）；非 JSON / 无 error 对象 →
// payload 原样返回（宁可不加 hint 也不破坏原文透传）。
func attachHintToErrorFrame(payload, hint string) string {
	var obj map[string]any
	if json.Unmarshal([]byte(payload), &obj) != nil {
		return payload
	}
	e, ok := obj["error"].(map[string]any)
	if !ok {
		return payload
	}
	e["gateway_hint"] = hint
	out, err := json.Marshal(obj)
	if err != nil {
		return payload
	}
	return string(out)
}

// takeFinishReason 取出并删除所有 choice 的 finish_reason，返回第一个非空值。
// 标记修复把一帧拆成多帧时需要它：finish_reason 必须落在工具调用帧之后，否则
// 客户端在读到调用之前就认为回合结束了。
func takeFinishReason(obj map[string]any) string {
	fr := ""
	chs, _ := obj["choices"].([]any)
	for _, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		if v, ok := c["finish_reason"].(string); ok && v != "" && fr == "" {
			fr = v
		}
		delete(c, "finish_reason")
	}
	return fr
}

// hasFinishReason 报告帧中任一 choice 的 finish_reason 是否等于 want。
func hasFinishReason(obj map[string]any, want string) bool {
	chs, _ := obj["choices"].([]any)
	for _, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		if v, ok := c["finish_reason"].(string); ok && v == want {
			return true
		}
	}
	return false
}

// hasAnyFinishReason 报告帧中任一 choice 是否携带非空 finish_reason。
func hasAnyFinishReason(obj map[string]any) bool {
	chs, _ := obj["choices"].([]any)
	for _, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		if v, ok := c["finish_reason"].(string); ok && v != "" {
			return true
		}
	}
	return false
}

// isEmptyDeltaFrame 报告帧中所有 choice 的 delta 是否均无有效字段。
func isEmptyDeltaFrame(obj map[string]any) bool {
	chs, _ := obj["choices"].([]any)
	for _, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		d, _ := c["delta"].(map[string]any)
		if len(d) > 0 {
			return false
		}
	}
	return true
}

// rewriteFinishReason 把 choice 上「已有且为 stop」的 finish_reason 改写成 want。
// 本来就没有 finish_reason 的中间帧一律不动（绝不凭空造收尾），已有其他值
// （length / content_filter 等）时也不动——那些收尾语义更需要被客户端看到。
// 返回是否发生了改写。
func rewriteFinishReason(obj map[string]any, want string) bool {
	changed := false
	chs, _ := obj["choices"].([]any)
	for _, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		if v, ok := c["finish_reason"].(string); ok && v == "stop" {
			c["finish_reason"] = want
			changed = true
		}
	}
	return changed
}

// markupCallFrame 以 src 帧为模板，构造一帧只带单个 delta.tool_calls 的 chunk。
// id 不在这里写：交给 writeChunk 的 id 续传逻辑补齐（src 帧先写出，firstID 已就位）。
func markupCallFrame(src map[string]any, idx int, call MarkupCall) map[string]any {
	frame := map[string]any{
		"object": "chat.completion.chunk",
		"choices": []any{map[string]any{
			"index": 0,
			"delta": map[string]any{
				"tool_calls": markupToolCalls([]MarkupCall{call}, idx),
			},
		}},
	}
	for _, k := range []string{"created", "model"} {
		if v, ok := src[k]; ok && v != nil {
			frame[k] = v
		}
	}
	return frame
}

// finishOnlyFrame 构造一帧只带 finish_reason 的收尾 chunk（空 delta）。
func finishOnlyFrame(src map[string]any, finish string) map[string]any {
	frame := map[string]any{
		"object": "chat.completion.chunk",
		"choices": []any{map[string]any{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": finish,
		}},
	}
	for _, k := range []string{"created", "model"} {
		if v, ok := src[k]; ok && v != nil {
			frame[k] = v
		}
	}
	return frame
}
