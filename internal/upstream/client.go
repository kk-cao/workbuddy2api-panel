// Package upstream 封装对 CodeBuddy 上游（chat / billing / auth）的全部 HTTP 调用，
// 以及错误分类（驱动 pool 冷却状态机）。
package upstream

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
)

// ErrKind 错误分类，pool 据此决定冷却时长。
type ErrKind int

const (
	ErrNone              ErrKind = iota // 成功
	ErrHardCredit                       // 余额不足（402 或 body 关键词）→ 长冷却
	ErrSoftRate                         // 429 软限流 → 短冷却
	ErrSessionDead                      // 401 + 12153 offline session 失效 → 禁用
	ErrNotFound                         // 404 上游偶发 → 短冷却，不累计错误计数（防雪崩）
	ErrServer                           // 5xx 上游故障
	ErrContentBlocked                   // 内容策略拦截（400 + 审核文案）→ 不罚账号，不重试
	ErrBadParams                        // 请求体解析失败（400 + Unmarshal chat params failed / 11101 / 11129 / 11152）→ 请求级错误：不罚号、不轮转，末端 400 透传原文
	ErrEmptyContent                     // 11151「a message has empty content」→ 请求级错误：不罚号、不轮转，末端 400
	ErrToolMismatch                     // 11148「tool_call_sequence_broken / tool calls and tool results do not match」→ 请求级错误：不罚号、不轮转，末端 400
	ErrModelParamInvalid                // 11133「model_param_invalid」→ 请求级错误：不罚号、不轮转，末端 400
	ErrAccountFault                     // 账号级授权/配额故障（11140 request illegal / 14017 trial not activated）→ 冷却轮换或停手禁用
	ErrChannelRefused                   // 11128 request illegal 通道校验失败（上游认为请求不是官方客户端发的）→ 不罚账号，请求级快速失败
	ErrModelBlocked                     // 11102「该后端无此模型」/ 11158「该账号类型无此模型权限」→ (账号,模型) 负缓存避让
	ErrWafBlock                         // 403 + 非业务信封体（APISIX WAF 拦截页/空体）→ 账号软冷却 + 抖动退避
	ErrPromptTooLong                    // 11115「prompt is too long」→ 请求级错误（上下文超限是请求的问题非账号的问题）：不罚号、不轮转，末端透传原文
	ErrImageInvalid                     // 图片请求格式/数据无效 → 请求级错误：不罚号、不轮转，末端透传原文
	ErrUpstreamBusy                     // 6021「queue.full.title」渠道级容量满载（非账号问题）→ 不罚号、不轮转，末端 503 + upstream_busy
	ErrClient                           // 其他 4xx / 业务错误
)

func (k ErrKind) String() string {
	switch k {
	case ErrHardCredit:
		return "hard_credit"
	case ErrSoftRate:
		return "soft_rate"
	case ErrSessionDead:
		return "session_dead"
	case ErrNotFound:
		return "not_found"
	case ErrServer:
		return "server"
	case ErrContentBlocked:
		return "content_blocked"
	case ErrBadParams:
		return "bad_params"
	case ErrEmptyContent:
		return "empty_content"
	case ErrToolMismatch:
		return "tool_mismatch"
	case ErrModelParamInvalid:
		return "model_param_invalid"
	case ErrModelBlocked:
		return "model_blocked"
	case ErrWafBlock:
		return "waf_block"
	case ErrPromptTooLong:
		return "prompt_too_long"
	case ErrImageInvalid:
		return "image_invalid"
	case ErrUpstreamBusy:
		return "upstream_busy"
	case ErrAccountFault:
		return "account_fault"
	case ErrChannelRefused:
		return "channel_refused"
	case ErrClient:
		return "client"
	default:
		return "none"
	}
}

// Error 带分类的上游错误。
type Error struct {
	Kind          ErrKind
	Status        int
	Code          int
	Msg           string
	businessMsg   string // 顶层 JSON msg 原文，供结构化业务判定使用（如重复签到）
	nestedFailure bool
	err           error // 可选底层哨兵（如 errAlreadyCheckedIn），供 errors.Is 判定
	// RetryAfter 上游明示的等待时长（Retry-After 秒 / retry-after-ms /
	// x-ratelimit-reset 头解析，见 ParseRetryAfter）。零值 = 上游未明示，
	// 冷却时长回落调用方计算值。挂载点选在 Error 信封：Kind 决定「罚不罚」，
	// RetryAfter 决定「罚多久」，同为上游响应的一等公民。
	RetryAfter        time.Duration
	NoRetry           bool   // explicit upstream prohibition, independent of error class
	LocalStop         bool   // no network attempt, never feed a refusal back into the pool
	Operation         string // fixed maintenance family, never a request path
	restricted        bool   // confirmed from the complete error, before truncating Msg
	unverifiedSession bool   // complete 401 invalid_token with an ambiguous session-expiry explanation
	denialHandled     bool   // current credential paused or response is stale
}

func (e *Error) Unwrap() error { return e.err }

func (e *Error) Error() string {
	if e.NoRetry || e.RetryAfter > 0 || e.Status == 401 || e.Status == 403 || e.Status == 429 || e.Code == 401 || e.Code == 403 || e.Code == 429 || e.Code == 12153 || e.Kind == ErrSessionDead || e.Kind == ErrChannelRefused || e.restricted {
		return fmt.Sprintf("upstream %s (http %d)", e.Kind, e.Status)
	}
	return fmt.Sprintf("upstream %s (http %d): %s", e.Kind, e.Status, e.Msg)
}

// hardMarkers 余额不足关键词（小写比较 + 中文原文比较双通道）。
var hardMarkers = []string{
	"insufficient credit", "no credit", "credit exhausted", "credits exhausted", "out of credit",
	"quota exceeded", "quota exhaust", "payment required", "credit not enough",
	"not enough credit",
	"积分不足", "额度不足", "余额不足", "积分用完", "额度用尽", "没有积分",
}

// softRateMarkers 限流/节流关键词（小写比较 + 中文原文比较双通道）。
// 上游在状态码非 429 时也会返回限流语义（如 200 + code 11140
// "The model provider is rate-limiting requests."、400 + "rate limit"），
// 此类响应若不识别，账号既不被冷却也不喂熔断，下次请求仍会被选中（issue #28）。
//
// 词表按子串匹配，宁缺毋滥：只收录明确指向「请求速率/模型用量被节流」的措辞。
// 连字符形式（rate-limiting / rate-limited）需单列——Contains 不跨 '-'。
// "too many" 会命中 "too many tokens" 这类客户端参数错误，代价是该号被软冷却
// 一个 SoftCooldown（默认 60s）后自愈，远小于漏判限流导致反复选中同一号的代价。
var softRateMarkers = []string{
	"rate limit", // rate limit / rate limits / rate limiting
	"rate-limiting",
	"rate-limited",
	"too many requests",
	"too many",
	"usage limit", // usage limit reached / model usage limit exceeded（用量节流，非计费余额）
	"请求过于频繁", "限流",
}

// isQueueFullBody 判定渠道级容量满载文案（6021 queue.full.title 家族）。
// 该形态表明上游推理集群排队队列打满，与具体账号无关；换号在任何时刻都会撞
// 同一堵墙，正确处置是不罚号不轮转（见 Classify 的 6021 分支）。子串口径但
// 用完整固定文案（"queue.full"），避免与普通限流文案误撞。
func isQueueFullBody(lower string) bool {
	return strings.Contains(lower, "queue.full") || strings.Contains(lower, "queue full")
}

// accountFaultMarkers 账号级授权/配额故障关键词（大小写不敏感子串匹配）。
//
// 定位：这类错误是**账号本身状态**决定的本机故障，不是请求格式、不是临时限流、
// 也不是内容误报——继续重试只会反复刷上游风控/配额检查，必须把该账号冷却轮换。
//   - code 14017（"trial not activated" / "The trial version is not yet activated"）→
//     上游 quota/quota_not_activated，register 未完成的试用未激活账号，同样账号级。
//
// 注意 **"request illegal" 不能作为通用 marker**：WorkBuddy 的 11128 通道校验失败
// （`{"code":"11-128","msg":"request illegal"}`，displayTips 明确说「可能不是官方客户端
// 发送」）与 11140 账号限制（`{"code":11140,"msg":"request illegal"}`）文案完全相同。
// accountFaultMarkers 非 11140 账号级未激活文案。
var accountFaultMarkers = []string{
	"trial not activated",
	"trial version is not yet activated",
}

// accountRestrictedMsg 是 WorkBuddy 11140 / 11128 常见正文关键词。
const accountRestrictedMsg = "request illegal"

// isChannelRefused 报告上游 body 是否为 WorkBuddy 的通道校验失败（11128
// "request illegal"）。11128 还承载内容审核变体（"blocked by security policy"，
// 归 ErrContentBlocked），故必须 code + 文案双条件，不能按 code 一刀切。
func isChannelRefused(body string) bool {
	if !strings.Contains(strings.ToLower(body), accountRestrictedMsg) {
		return false
	}
	return hasBusinessCode(body, "11-128")
}

// contentBlockedMarkers 内容策略拦截关键词（大小写不敏感子串匹配）。
//
// 定位：上游按逐字精确指纹审核，system 来源的模板句（如 Claude Code/Codex
// 注入指令）触发 HTTP 400 + 以下文案。这是「误报」（合法流量被审核误杀），
// 非账号问题——该账号余额健康、未限流、session 未死，故 ErrContentBlocked
// 在 applyErrorPolicy 中不罚账号（无冷却/熔断/NoteError），立即结束请求。
var contentBlockedMarkers = []string{
	"blocked by security policy",
	"unapproved channel",
	"illegal api invocation",
}

// badParamsMarkers 请求体解析失败关键词（issue #41 连带）：HTTP 400 + 上游
// "Unmarshal chat params failed..."（code 11101）。这是"发给上游的 body 有问题"，
// 与账号健康无关——不罚号，但仍轮转（commit B）。
var badParamsMarkerMsg = "Unmarshal chat params failed"

// invalidImageMarkers 图片请求格式/数据无效（HTTP 400）的**文案**形态。这类错误由
// 请求内容决定，不是账号问题：换账号不会改变同一 body 的解析结果。上游常见形态包括
// `Parse message failed: invalid image_url content`、invalid_image_data、
// `replace the image`。
//
// 业务码 11135 不放在这里：code 判定必须容忍 JSON 空白（`"code": 11135`），
// 字面量 marker 只能覆盖紧凑形态，故统一走 codeMarker（见 Classify 的 400 分支，
// 与 hint.go 的 isInvalidImageData 同口径；上游 5d5223d 的 Copilot review 修复）。
var invalidImageMarkers = []string{
	"invalid image_url content",
	"invalid_image_data",
	"replace the image",
}

// 定位：上下文超限是**请求的问题不是账号的问题**——同一个 body 换任何账号发都会
// 超限，与 WAF fail-fast 同哲学（确定与账号无关的错误不罚号不轮转，白白浪费健康号
// 的请求配额）。marker 双通道：
//   - `"code":11115`：业务信封 code 字段（JSON 空格容差；`"code":"11115"` 字符串
//     形态也命中）；
//   - "prompt is too long"：msg 文案（大小写不敏感）。
//
// 只在 400/404/413 请求级状态码上判（429+11115 概率极低且属限流语义优先，
// 5xx 属服务端故障优先）。误判代价（好 body 被归 prompt_too_long）：不罚号 +
// 不轮转 + 透传原文，客户端看到上游原文可自行排查，代价可控。
var promptTooLongMarkers = []string{
	`"code":11115`,
	`"code": 11115`,
	`"code":"11115"`,
	"prompt is too long",
}

// isPromptTooLongStatus 11115 只在请求级 4xx 上判（见 promptTooLongMarkers 注释）。
func isPromptTooLongStatus(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusNotFound ||
		status == http.StatusRequestEntityTooLarge
}

// alreadyCheckinPrefixes 重复签到文案句首前缀（长前缀优先，须接空或标点/语气词边界，防止"已签到失败"误判）。
var alreadyCheckinPrefixes = []string{
	"今天已签到",
	"今日已签到",
	"已签到",
	"already checked in today",
	"already checked in",
}
var badParamsMarkerCode = `"code":11101`

// softRateResetLoc 上游 429 6004 文案中的重置时间固定按 UTC+8 解释（上游文案如此，
// 与容器时区无关）。
var softRateResetLoc = time.FixedZone("UTC+8", 8*60*60)

// SoftRateResetLoc 暴露重置时间的固定时区（供测试构造/断言同一时区口径）。
func SoftRateResetLoc() *time.Location { return softRateResetLoc }

// modelRateLimitCode 明确指向「模型级 429 限流」的业务 code。
// 上游用它表达"该模型的使用量超限"（code 6004，msg 带「将在 … 重置」），
// 而不是账号整体被限流——账号健康，只是这个模型此刻被限（issue #31）。
const modelRateLimitCode = "6004"

// codeUsageLimitModelPool 模型池限额业务码（14024）：归入软限流与模型级限流判定。
const codeUsageLimitModelPool = "14024"

// softRateResetPatternCN/EN 匹配重置文案（CN「将在 … 重置」/ global 域英文
// "reset at <固定格式时间>"），捕获中间的时间串。
const softRateResetPatternCN = `将在 (.+?) 重置`
const softRateResetPatternEN = `(?i)reset at (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`

// 限流判定正则预编译为包级 var：IsModelRateLimit / ParseRateReset 在每次错误
// 分类、每个限流 body 上调用，函数体内 MustCompile 是纯浪费；错误风暴（429
// 轰炸）时尤甚。模式串均为纯常量。regexp 并发安全（匹配只读），无需额外锁。
var (
	reModelRateLimit  = regexp.MustCompile(`"code"\s*:\s*"?` + modelRateLimitCode + `"?`)
	reSoftRateResetCN = regexp.MustCompile(softRateResetPatternCN)
	reSoftRateResetEN = regexp.MustCompile(softRateResetPatternEN)
)

// softRateTimeLayout 上游重置时间的格式（无时区后缀；时区固定 UTC+8）。
const softRateTimeLayout = "2006-01-02 15:04:05"

// IsModelPoolLimit 报告响应 body 是否包含模型池限额业务码 14024。
func IsModelPoolLimit(body string) bool {
	return hasBusinessCode(body, codeUsageLimitModelPool)
}

// IsModelRateLimit 报告 body 是否明确指向模型级限流（6004、6023 或 14024）。
// 用于区分"账号级软限流"（按账号冷却）与"模型级用量限流"（切模型即可用）。
func IsModelRateLimit(body string) bool {
	// `"code":6004` / `"code": 6004` / `"code":"6004"` 均可命中（JSON 空格容差）。
	return reModelRateLimit.MatchString(body) || IsModelPoolLimit(body) || IsMergedModelLimit(body)
}

// modelBlockCode 明确指向「该后端无此模型」的业务 code。
const modelBlockCode = "11102"

// modelForbiddenCode 明确指向「该账号类型无权使用该模型」的业务 code。
// 同一模型在不同账号类型上权限不同，因此与 11102 同属 (账号, 模型) 级
// 负缓存：换有权限的账号仍可能成功，全部账号都拒绝时再向客户端报模型不可用。
const modelForbiddenCode = "11158"

// modelBlockMsgMarker 11102 答复的确定性文案（官方 error message 固定短语）。
// 只收这个窄短语，不收 "model ... not found" 宽正则——后者会误伤其他业务的
// not found 措辞。
const modelBlockMsgMarker = "service info not found"

const modelForbiddenMsgMarker = "is not allowed for user type"

// ModelBlockReason 11102 负缓存条目在 pool.modelCooldowns 里的 reason 前缀。
// handler 写 BlockModelBackoff；pool.BlockModelClear 按 "11102" 前缀识别条目
// （与 6004 条目的 "6004 model rate limit" reason 互不干扰）。
const ModelBlockReason = "11102 model not available"

// ModelForbiddenReason 11158 负缓存条目的 reason 前缀。
// pool.BlockModelClear 同时识别 11102/11158 两种确定性的模型级拒绝。
const ModelForbiddenReason = "11158 model not allowed for account type"

// IsModelBlocked 报告 body 是否是「该后端无此模型」(11102) 或「该账号类型无权
// 使用该模型」(11158) 的确定性答复。
//
// 只比对 code/msg 等独立字段，绝不做整段文本子串匹配：错误体还带 requestId 等字段，
// 拿整段文本匹配会把 code 撞在 ID 上、误避让一个本来能用的模型。判定 =
// code 字段精确等于 "11102"/"11158"，或 msg/message 字段命中对应窄短语。
// 只看 400/404：429 带这些 code 仍属限流语义。
// 字段遍历覆盖顶层与 error 子对象两层。
func IsModelBlocked(status int, body string) bool {
	if (status != http.StatusBadRequest && status != http.StatusNotFound) || body == "" {
		return false
	}
	lower := strings.ToLower(body)
	// 轻量预检：body 无任何已知 code/marker 时直接短路（大多数 4xx 零分配返回）。
	if !strings.Contains(body, modelBlockCode) && !strings.Contains(body, modelForbiddenCode) &&
		!strings.Contains(lower, modelBlockMsgMarker) && !strings.Contains(lower, modelForbiddenMsgMarker) {
		return false
	}
	code, msg := modelBlockFields(body)
	if code == modelBlockCode || code == modelForbiddenCode {
		return true
	}
	lowerMsg := strings.ToLower(msg)
	return strings.Contains(lowerMsg, modelBlockMsgMarker) || strings.Contains(lowerMsg, modelForbiddenMsgMarker)
}

// ModelBlockReasonFor 返回确定性模型拒绝对应的负缓存 reason。
// 11158 是账号类型权限问题；其余已由 IsModelBlocked 确认的形态沿用 11102。
func ModelBlockReasonFor(body string) string {
	code, msg := modelBlockFields(body)
	if code == modelForbiddenCode || strings.Contains(strings.ToLower(msg), modelForbiddenMsgMarker) {
		return ModelForbiddenReason
	}
	return ModelBlockReason
}

// IsBackendModelMissing 报告响应是否为 11102「该后端无此模型」（用于同域单次快速失败；区分于 11158 账号权限差异）。
func IsBackendModelMissing(body string) bool {
	code, msg := modelBlockFields(body)
	return code == modelBlockCode || strings.Contains(strings.ToLower(msg), modelBlockMsgMarker)
}

// modelBlockFields 提取顶层或 error 子对象中的业务 code 与消息。
func modelBlockFields(body string) (code, msg string) {
	var root map[string]any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return "", ""
	}
	nodes := []map[string]any{root}
	if inner, ok := root["error"].(map[string]any); ok {
		nodes = append(nodes, inner)
	}
	for _, node := range nodes {
		for _, key := range []string{"code", "errCode", "error_code"} {
			if v, ok := node[key]; ok && v != nil && code == "" {
				code = strings.TrimSpace(fmt.Sprint(v))
			}
		}
		for _, key := range []string{"msg", "message"} {
			if v, ok := node[key].(string); ok && v != "" && msg == "" {
				msg = strings.TrimSpace(v)
			}
		}
	}
	return code, msg
}

// normalizeBusinessCode 只保留数字：上游这条错误路径实际发的是
// `{"code":11-128,...}`（数字里带连字符，不是合法 JSON），日志/终端渲染又常把它
// 显示成 `11-128` 或 `"11-128"`。三者必须归一到同一个键，否则按字面比较永远不命中。
func normalizeBusinessCode(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// reBusinessCode 从原文抓 code 字段（允许带引号，允许数字里含连字符）。
// 只锚定 `"code":` 前缀，requestId 等十六进制串不会误命中。
var reBusinessCode = regexp.MustCompile(`(?i)"code"\s*:\s*"?([0-9][0-9-]*)"?`)

// hasBusinessCode reports whether an upstream error envelope contains an exact
// business code in a field named "code". Envelopes vary between top-level and
// nested error/data objects, so walk the decoded structure; bodies that are not
// valid JSON (the 11-128 path emits `"code":11-128`) fall back to a text scan.
func hasBusinessCode(body, want string) bool {
	want = normalizeBusinessCode(want)
	if want == "" {
		return false
	}
	var root any
	if err := json.Unmarshal([]byte(body), &root); err == nil {
		var walk func(any) bool
		walk = func(value any) bool {
			switch node := value.(type) {
			case map[string]any:
				if code, ok := node["code"]; ok && normalizeBusinessCode(fmt.Sprint(code)) == want {
					return true
				}
				for _, child := range node {
					if walk(child) {
						return true
					}
				}
			case []any:
				for _, child := range node {
					if walk(child) {
						return true
					}
				}
			}
			return false
		}
		if walk(root) {
			return true
		}
	}
	// 兜底：真实报文（及被截断的日志行）不是合法 JSON，解析必然失败；按原文抓。
	for _, m := range reBusinessCode.FindAllStringSubmatch(body, -1) {
		if normalizeBusinessCode(m[1]) == want {
			return true
		}
	}
	return false
}

// Use structured fields, regardless of whitespace around a JSON colon.
// An HTML, plain-text, or empty firewall response has no business envelope.
func hasBusinessEnvelope(body string) bool {
	// Some denial codes are strings containing a hyphen, not numbers.
	type fields struct {
		Code  json.RawMessage `json:"code"`
		Msg   json.RawMessage `json:"msg"`
		Error json.RawMessage `json:"error"`
		Data  json.RawMessage `json:"data"`
	}
	var root fields
	if json.Unmarshal([]byte(body), &root) != nil {
		return false
	}
	if len(root.Code) > 0 || len(root.Msg) > 0 {
		return true
	}
	var data fields
	if len(root.Data) > 0 {
		_ = json.Unmarshal(root.Data, &data)
	}
	for _, raw := range []json.RawMessage{root.Error, data.Error} {
		var child fields
		if len(raw) > 0 && json.Unmarshal(raw, &child) == nil && (len(child.Code) > 0 || len(child.Msg) > 0) {
			return true
		}
	}
	return false
}

// IsWafBlocked 报告 403 响应是否为 WAF 拦截形态：HTTP 403 且 body 无业务信封
// （无 `"code":`/`"msg":` JSON 字段——HTML 拦截页、空体、纯文本均命中）。
// 带业务信封的 403（11140 request illegal / 11128 等）仍走既有分类链。
// 403 含 accountFault 文案的维持现状（ErrAccountFault），由 Classify 的规则序保证。
func IsWafBlocked(status int, body string) bool {
	return status == http.StatusForbidden && !hasBusinessEnvelope(body)
}

// retryAfterHeaderCandidates 冷却时长优先解析的响应头候选序列：
// retry-after（秒，RFC 7231）/ retry-after-ms（毫秒）/ x-ratelimit-reset
// （epoch 秒或毫秒，取 now+ 剩余量）。大小写不敏感（http.Header.Get 已归一）。
var retryAfterHeaderCandidates = []string{"Retry-After", "Retry-After-Ms", "X-Ratelimit-Reset"}

// retryAfterSanity 解析结果的上限（超过视为上游异常值丢弃，回落本地计算），
// 与 pool 的 softRateMax 默认 2h 同量级。
const retryAfterSanity = 2 * time.Hour

// ParseRetryAfter 从限流/拦截响应头解析上游明示的等待时长：
// 依次解析 Retry-After（整数秒或 HTTP 日期）、Retry-After-Ms 及
// X-Ratelimit-Reset（epoch 秒或毫秒）。过期、非法或超限时继续尝试下一项。
func ParseRetryAfter(h http.Header) (time.Duration, bool) {
	return retryAfterAt(h, time.Now())
}

func retryAfterAt(h http.Header, now time.Time) (time.Duration, bool) {
	for _, name := range retryAfterHeaderCandidates {
		v := strings.TrimSpace(h.Get(name))
		if v == "" {
			continue
		}
		var n time.Duration
		if isAllDigits(v) {
			d, ok := parseRetryNumber(v, name, now)
			if !ok {
				continue
			}
			n = d
		} else if name == "Retry-After" {
			at, err := http.ParseTime(v)
			if err != nil {
				continue
			}
			n = at.Sub(now)
		}
		if n <= 0 || n > retryAfterSanity {
			continue // 非正/异常大：丢弃（回落本地计算）
		}
		return n, true
	}
	return 0, false
}

// isAllDigits 报告 s 是否为纯数字（前置快筛，免 strconv 之后再判语义）。
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseRetryNumber 按头名口径把纯数字串折算成时长。x-ratelimit-reset 是
// epoch 时刻而非时长：秒口径（10 位）与毫秒口径（13 位）都按「now+ 该时刻
// 的剩余量」折算，已在过去则不可用。位数不足（8 位以下）无法判定 epoch
// 语义的丢弃（宁缺毋滥：短串多半是序号之类的误用头）。
func parseRetryNumber(v, headerName string, now time.Time) (time.Duration, bool) {
	// 上限 16 位防 int64 溢出（超过 epoch 毫秒的现实量级必非法）。
	if len(v) > 16 {
		return 0, false
	}
	var n int64
	for _, r := range v {
		n = n*10 + int64(r-'0')
	}
	switch headerName {
	case "Retry-After":
		// 先做上限校验再乘 time.Second：16 位数字乘 1e9 会溢出 int64 回绕成
		// 小正数，进而通过调用方的 retryAfterSanity 校验被当作合法等待时长。
		if n > int64(retryAfterSanity/time.Second) {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	case "Retry-After-Ms":
		if n > int64(retryAfterSanity/time.Millisecond) {
			return 0, false
		}
		return time.Duration(n) * time.Millisecond, true
	default: // X-Ratelimit-Reset：epoch → 剩余量
		if len(v) >= 12 {
			return time.UnixMilli(n).Sub(now), true
		}
		return time.Unix(n, 0).Sub(now), true
	}
}

// parseQueueRetryAfter 从排队/容量信封的 JSON body 抽上游明示的重试等待秒数（data.retry_after
// 或 retry_policy.retry_after），超 retryAfterSanity 按上限封顶。解析不到或非正返回 false。
func parseQueueRetryAfter(body []byte) (time.Duration, bool) {
	var env struct {
		Data struct {
			RetryAfter int64 `json:"retry_after"`
		} `json:"data"`
		RetryPolicy struct {
			RetryAfter int64 `json:"retry_after"`
		} `json:"retry_policy"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0, false
	}
	secs := env.Data.RetryAfter
	if secs <= 0 {
		secs = env.RetryPolicy.RetryAfter
	}
	if secs <= 0 {
		return 0, false
	}
	if secs > int64(retryAfterSanity/time.Second) {
		return retryAfterSanity, true
	}
	return time.Duration(secs) * time.Second, true
}

// ParseRateReset 取有效结构化截止时间与 UTC+8 文案中较晚的一项。
// 结构化时间按 Unix 秒、毫秒或带时区的 RFC3339 读取。
//
// 是否走模型级豁免、时日对齐到 until 还是 modelCooldowns，由冷却决策侧（pool）按
// IsModelRateLimit 判定，本函数只负责「把上游明说的恢复时刻抽出来」。没有时间文案
// 的限流也照常由调用方退回有界退避（绝不臆造时间）。
func ParseRateReset(body string) (time.Time, bool) {
	latest := structuredReset(body)
	for _, pattern := range []*regexp.Regexp{reSoftRateResetCN, reSoftRateResetEN} {
		for _, match := range pattern.FindAllStringSubmatch(body, -1) {
			ts := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(match[1]), " UTC+8"))
			if t, err := time.ParseInLocation(softRateTimeLayout, ts, softRateResetLoc); err == nil && t.After(latest) {
				latest = t
			}
		}
	}
	return latest, !latest.IsZero()
}

// Classify 按 HTTP 状态码 + body 判定错误类别。
//
// 判定顺序自「严」到「宽」，每层的先后都有语义依据：
//  0. 11102（IsModelBlocked）——「该后端无此模型」确定性答复，语义最具体，最先判
//     （只认 400/404，429+11102 属限流语义走第 4 层）。
//  1. 402 —— 真正的计费余额耗尽状态码，最严、最不可自愈，最先判。
//  2. 业务码 12153 或明确离线会话文案优先于限流关键词。
//  3. accountFaultMarkers —— 账号级授权/配额故障（11140 request illegal auth 风控、
//     14017 trial not activated register 未完成）。必须先于 status==429 判定：
//     14017 常带 429 状态码，若落到 status==429 会误归 soft_rate（"限流"语义不符：
//     限流可指数退避等自愈，账号级故障等不来）。11140 的 model 级限流变体
//     （rate-limiting 文案）因 IsAccountRestricted 要求 "request illegal" 文案
//     而不命中，天然落到 softRateMarkers 层，不受影响。
//     同一层先按业务码分流 11128 通道校验失败（文案同为 "request illegal"）：
//     那是客户端指纹/通道问题，账号本身健康，归 ErrChannelRefused 不罚号。
//  4. 429 + code 14018 —— 明确的账号积分耗尽，归 ErrHardCredit（issue #175）。
//     只认结构化业务码，不靠可能跨计费/限流两界的文案猜测。
//  5. 429 + 6021 queue.full —— 渠道级容量满载（上游集群排队打满），归
//     ErrUpstreamBusy：非账号问题，不罚号不轮转（2026-10-15 实案：按限流处置
//     2 秒绞杀整池 DeepSeek 号）。判在 status==429 兜底**之前**——它是比
//     「限流」更具体的渠道级信号（同 14018 的具体优先哲学）。
//  6. status==429 —— 限流状态码兜底（先于 hardMarkers）：429 body 高频携带
//     "quota exceeded"/"额度不足" 等跨计费/限流两界的措辞，hardMarkers 先判会把
//     限流误归 ErrHardCredit 硬冷却到次日 04:00，白扔号约 12h。状态码是比关键词
//     更权威的信号；真正的余额耗尽由 402（第 1 层）或 14018（第 4 层）捕获，
//     非 429 状态码的 quota 措辞仍走下方 hardMarkers（第 7 层）。
//  7. hardMarkers —— 非 429 响应携带计费关键词（200 业务信封 / 403 信封等）。
//  8. softRateMarkers —— 非 429 状态码携带限流文案（issue #28 修复点）。
//     位于此处可覆盖 200/400/403/5xx 各状态码。
//  9. 11115 —— 「prompt is too long」请求级语义：判在 404/5xx 与通用 4xx 兜底
//     之前（404 上打 11115 若落 ErrNotFound 会误冷却账号——上下文超限与账号无关）。
//  10. 404 / 5xx —— 与限流无关的常规分类。
//  11. IsWafBlocked —— 403 且无业务信封（HTML 拦截页/空体/纯文本）：APISIX WAF
//     拦截形态。判在通用 4xx 兜底**之前**：此前该形态落 ErrClient → 只换号不罚 →
//     连环 403。带业务信封的 403 已被上方各层捕获，走不到本层。
//  12. 内容策略/参数错误/其他 4xx —— 通用兜底。
func Classify(status int, body string) ErrKind {
	// 11102「该后端无此模型」须最先判：它是「模型在后端不存在」的确定性答复，语义比
	// 计费/限流都更具体——若不先判，msg 里的 "service info not found" 会被更宽的
	// 4xx 兜底归为 ErrClient（只换号不避让），该坏号会留在池内反复被选中。
	// 只认 400/404（见 IsModelBlocked），429+11102 落下方 status==429 层走限流语义。
	if IsModelBlocked(status, body) {
		return ErrModelBlocked
	}
	// 402：真正的计费余额耗尽状态码，最严、最不可自愈，最先判。
	if status == http.StatusPaymentRequired {
		return ErrHardCredit
	}
	lower := strings.ToLower(body)
	// sessionDead / accountFault 先于 status==429：账号级终态等不来自愈，限流状态码
	// 不得掩盖它们（429+14017 必须 accountFault，401+12153 混排 "rate limit" 必须
	// sessionDead——此层 marker 是精确词，比限流层的大范围子串更具体，具体优先于宽泛）。
	if IsAccountRestriction(body) {
		return ErrAccountFault
	}
	if hasRefresh12153(body, lower) {
		return ErrSessionDead
	}
	// WorkBuddy 11128 / 11140 的 msg 同为 "request illegal"，必须按业务码分流：
	//   - 11128 = 通道校验失败（displayTips: 可能不是官方客户端发送）→ 账号健康，
	//     不罚号。误判成 account_fault 会硬禁用正常账号（issue 1849 同款误伤）。
	//   - 11140 = 账号被上游限制（异常行为/风控）→ account_fault，由 handler 禁用。
	// 两者都要求 code + 文案双条件，避免 11140 的模型级限流变体被误判（见
	// IsAccountRestricted 注释）。
	if isChannelRefused(body) {
		return ErrChannelRefused
	}
	for _, m := range accountFaultMarkers {
		if strings.Contains(lower, strings.ToLower(m)) || strings.Contains(body, m) {
			return ErrAccountFault
		}
	}
	// 14018 是明确的账号积分耗尽业务码。它必须先于通用 429 兜底，否则会被误判为
	// 可自愈的软限流并在全池冷却时反复兜底选中（issue #175）。仅按结构化 code
	// 判定；无该 code 的 "credits exhausted" 文案仍保持普通 429 的软限流语义。
	if status == http.StatusTooManyRequests && hasBusinessCode(body, "14018") {
		return ErrHardCredit
	}
	// A declared merged limit is final even if extra data mentions a queue.
	if IsMergedModelLimit(body) {
		return ErrSoftRate
	}
	// 6020「queue.waiting.title」/ 6021「queue.full.title」渠道级排队/队列满：
	// 不是账号问题——同一时刻换任何账号都撞同一堵墙，按 ErrSoftRate 逐号软冷却会在
	// 秒级把整池健康号全部误杀。结构化 code 主判（不绑定 429 防上游换状态码，也不会
	// 撞进 requestId 等非 code 字段），"queue.full" 固定文案外卡兜底。
	if hasBusinessCode(body, "6020") || hasBusinessCode(body, "6021") || isQueueFullBody(lower) {
		return ErrUpstreamBusy
	}
	// status==429 先于 hardMarkers：限流响应 body 高频携带 "quota exceeded"/
	// "额度不足" 等跨计费/限流两界的措辞，hardMarkers 先判会把限流误归
	// ErrHardCredit 硬冷却到次日 04:00，白扔号约 12h。状态码是比关键词更权威的
	// 信号：上游既然给了 429，就按限流语义处理（宁可短冷却自愈，不可长冷却弃号）；
	// 真正的余额耗尽由 402（上层）或 14018（上层）捕获，非 429 状态码的 quota
	// 措辞仍走下方 hardMarkers（历史语义不变）。
	if IsModelPoolLimit(body) {
		return ErrSoftRate
	}
	if status == http.StatusTooManyRequests {
		return ErrSoftRate
	}
	for _, m := range hardMarkers {
		if strings.Contains(lower, strings.ToLower(m)) || strings.Contains(body, m) {
			return ErrHardCredit
		}
	}
	for _, m := range softRateMarkers {
		if strings.Contains(lower, strings.ToLower(m)) || strings.Contains(body, m) {
			return ErrSoftRate
		}
	}
	// 11115「prompt is too long」：判在 404/5xx/WAF/内容策略/参数错误/通用 4xx
	// 之前——请求级语义最具体（上下文超限），须先于宽泛的状态码兜底（404 兜底会
	// 误归 ErrNotFound 只冷却不透传；ErrClient 只换号，浪费健康号配额）。
	if isPromptTooLongStatus(status) {
		for _, m := range promptTooLongMarkers {
			if strings.Contains(body, m) || (m != strings.ToLower(m) && strings.Contains(lower, strings.ToLower(m))) {
				return ErrPromptTooLong
			}
		}
	}
	if status == http.StatusNotFound {
		return ErrNotFound
	}
	if status >= 500 {
		return ErrServer
	}
	// WAF 403（无业务信封的拦截形态）：判在内容策略/参数错误/通用 4xx 之前——
	// 这些层只认带文案的 body，WAF 空体/HTML 永远不会命中它们的 marker，
	// 但落 ErrClient 兜底的代价是「只换号不罚」（连环 403 根因），必须在兜底前分流。
	// 带信封的 403 在上方各层已有权威分类，不受影响。
	if IsWafBlocked(status, body) {
		return ErrWafBlock
	}
	// 图片格式/数据错误是确定性的请求级错误：同 body 换账号结果不变，直接
	// fail-fast，避免把健康账号轮转一遍后仍把最终 503 返回给客户端。
	// 11135 业务码走 codeMarker（JSON 空白容差），文案走 invalidImageMarkers。
	if status == http.StatusBadRequest && codeMarker(lower, "11135") {
		return ErrImageInvalid
	}
	if status == http.StatusBadRequest {
		for _, m := range invalidImageMarkers {
			if strings.Contains(lower, m) {
				return ErrImageInvalid
			}
		}
	}
	// 内容策略拦截（HTTP 400 + 审核文案）：判在通用 ErrClient 之前。
	// 内容拒绝不罚账号，不自动改写重试。
	if status >= 400 {
		for _, m := range contentBlockedMarkers {
			if strings.Contains(lower, m) {
				return ErrContentBlocked
			}
		}
		if hasBusinessCode(body, "11151") || codeMarker(lower, "11151") || strings.Contains(lower, "a message has empty content") {
			return ErrEmptyContent
		}
		if hasBusinessCode(body, "11148") || codeMarker(lower, "11148") ||
			strings.Contains(lower, "tool_call_sequence_broken") ||
			strings.Contains(lower, "tool calls and tool results do not match") {
			return ErrToolMismatch
		}
		if IsModelParamInvalid(body) {
			return ErrModelParamInvalid
		}
		// 请求体解析失败 / 工具定义参数不合规（11101 / 11129 / 11152）：
		// 同一 body 换账号照样 400，不罚号、不轮转。
		if strings.Contains(body, badParamsMarkerMsg) || strings.Contains(body, badParamsMarkerCode) ||
			hasBusinessCode(body, "11129") || codeMarker(lower, "11129") ||
			hasBusinessCode(body, "11152") || codeMarker(lower, "11152") ||
			strings.Contains(lower, "invalid_function_call_parameters") {
			return ErrBadParams
		}
		return ErrClient
	}
	// HTTP 200 但业务 code 非 0 且含余额关键词的情况已被上面 hardMarkers 捕获。
	return ErrNone
}

// apiEnvelope 上游统一信封。
type apiEnvelope struct {
	nestedFailure bool
	hasCode       bool
	Code          int             `json:"code"`
	Msg           string          `json:"msg"`
	Data          json.RawMessage `json:"data"`
}

// Client 上游 HTTP 客户端。Base 字段可覆盖便于测试。
type Client struct {
	DirectoryBase string
	HTTP          *http.Client
	Maintenance   MaintenancePolicy

	// ChatHTTP 聊天 SSE 专用 client：无总时长上限（Timeout=0），首字节由
	// Transport.ResponseHeaderTimeout 约束，流中空闲由 IdleTimeout 约束。
	// 与 HTTP 共享同一个 *http.Transport 实例，连接池不重复。
	ChatHTTP *http.Client

	// HeaderTimeout 聊天 SSE 首字节前（响应头）超时；<=0 表示未设置（回落 responseHeaderTimeout）。
	HeaderTimeout time.Duration
	// headerPolicyMu 保护 HeaderTimeout 与按模型首字节超时表 modelHeaderTimeout 的并发读写。
	headerPolicyMu     sync.RWMutex
	modelHeaderTimeout map[string]time.Duration
	// IdleTimeout 聊天 SSE 流中空闲超时；<=0 表示禁用空闲监控。
	IdleTimeout time.Duration

	// effortsMu/efforts 缓存各模型 supportedEfforts（FetchModels 刷新），供请求体 effort 降级。
	// 按 realm 分层桶（cn/global）：同模型名跨域探测的 effort 集合可能不同，
	// 混桶会互相污染（C-2）。
	effortsMu sync.RWMutex
	efforts   map[string]map[string][]string
	// defaultEfforts 缓存各模型 reasoning.defaultEffort（FetchModels 刷新），供
	// thinking.go 补档：缺显式 effort 时优先用模型声明默认档，空串回退硬编码 high。
	// 与 efforts 同 realm 分层桶（同 C-2 隔离原则），共用 effortsMu。
	defaultEfforts map[string]map[string]string
	// modelRates 缓存各模型当前生效积分倍率（规范化数值，如 "0.5"）。
	// 与 efforts 共用 realm 分层和锁；每次成功刷新模型目录时整体替换对应域。
	modelRates map[string]map[string]string
	// exclusive 缓存各域里免费号调不通的模型（modelTiers accessMode=exclusive）。
	exclusive map[string]map[string]bool
	// modelMaxOut 缓存各模型输出上限（maxOutputTokens，随模型目录刷新）。
	modelMaxOut map[string]map[string]int64
	// paidMu/paidByUID 缓存各账号是否付费（来自 global billing summary 的 IsPaidUser）。
	paidMu    sync.RWMutex
	paidByUID map[string]bool

	// globalModels 缓存 global 模型名目录探测结果（成功 ∩ 静态 overlay；
	// 1h TTL + 5min 负缓存），见 global_models.go。按实例持有，测试新建 Client 即隔离。
	globalModels fetchGlobalModelsCache

	// SanitizeFingerprints 出站请求体黑名单指纹脱敏开关（默认 true；false 完全还原）。
	// 面板保存配置热改 + chat 热路径并发读写，用 atomic.Bool 消除数据竞争。
	SanitizeFingerprints atomic.Bool

	// UserAgent 出站 User-Agent 显式覆盖（非空时全路径生效，优先于默认三段式）。
	// 空 = 默认官方形态：chat/refresh/FetchModels 走
	// `WorkBuddy/<ver> WorkBuddy/<ver> CLI/<cliVer>`；billing 走 `WorkBuddy/<ver>`
	// （仅当 client_name 非空）。
	UserAgent string

	// ClientVersion WorkBuddy 客户端版本段（出站 UA 的 `WorkBuddy/<ver>` + X-IDE-Version）。
	// 空 = 内置默认（对齐官方 5.9.3 分发包）。
	ClientVersion string

	// CliVersion 出站 UA 中 `CLI/<ver>` 段版本。空 = 内置默认（官方内置 CLI 2.165.0）。
	CliVersion string

	// ModelsProbeUACN / ModelsProbeUAGlobal /v3/config 目录探测专用 UA 覆盖。
	// 空 = 内置默认：CN 用 codeBuddyIDEUA、global 用与 chat 相同的 desktop UA。
	// 注意：该端点只认 UA 的产品前缀（WorkBuddy/、CodeBuddyIDE/、CLI/），
	// 换前缀会改变下发目录；版本号不影响内容。
	ModelsProbeUACN     string
	ModelsProbeUAGlobal string

	// ClientVersionGlobal / CliVersionGlobal 国际版（global realm）专用版本段。
	// CN 与 intl 两条独立发版线（2026-11：CN 5.9.3 / intl 5.9.4），留空时 global
	// 账号回落 defaultClientVersionGlobal / defaultCliVersionGlobal。
	// 通用 ClientVersion 非空时仍优先于 realm 默认（显式覆盖语义不变）。
	ClientVersionGlobal string
	CliVersionGlobal    string

	// ClientName 用量归属头取值（X-Product / X-IDE-Name / X-IDE-Type / X-IDE-Version）。
	// 空 = 旧行为：X-Product="SaaS"，不设 X-IDE-*（向后兼容，不突变归因）。
	ClientName string

	// PassthroughIP 是否透传客户端 IP 给上游（X-Forwarded-For/X-Real-IP 首段）。
	// 缺省 false（反代安全边界）；handler 在 chat 路径按请求把 clientIP 传入 ChatStream。
	PassthroughIP bool

	// DeviceToken 设备风控 Token（X-Device-Token 头）全局兜底来源：config upstream.device_token。
	// 解析优先级：auth.Auth.DeviceToken > DeviceToken（config）> DeviceTokenFile（文件）。
	DeviceToken string

	// DeviceTokenFile 设备 token 文件路径兜底（宿主落盘的桌面端 token，5 分钟读取缓存）。
	DeviceTokenFile string

	ChatBaseCN    string
	BillingBaseCN string
	// WebBaseCN 官网（workbuddy.cn）域：部分「任务领奖」类接口只在此域提供
	// （Web 成长中心用；CLI 域 copilot.tencent.com 的同名路径返回 400）。
	WebBaseCN string

	// ChatBaseGlobal / BillingBaseGlobal 国际版（global realm）上游 base。
	// 空 = 缺省默认 https://www.workbuddy.ai（D5）。
	ChatBaseGlobal    string
	BillingBaseGlobal string

	// GlobalEnabled 是否启用 global realm 路由（config global.enabled，缺省 true）。
	// false 时即便用户 auth 写了 realm=global 也**不**路由到 global base——
	// chatBase/billingBase 返回 CN base，路径也走 CN（双保险，与 auth.Realm() 的开关闸呼应）。
	GlobalEnabled bool

	// refreshMu/refreshInFlight 同账号 refresh 单飞（按 UID 分桶）：同一时刻只允许
	// 一个 refresh 在途，其余调用等待并复用首个结果。上游对 refreshToken 反重放，
	// 并发第二发会带着已被消费的 RT 撞 12153 并整链作废（issue #215：账号从此恒
	// 401，只能人工重登）。单飞在这里是保号手段，不只是省流量。
	history            authHistory
	refreshMu          sync.Mutex
	refreshInFlight    map[string]*refreshFlight
	savedRefreshMu     sync.Mutex
	savedRefreshRT     map[string][sha256.Size]byte
	uncertainRefreshMu sync.Mutex
	uncertainRefreshRT map[[sha256.Size]byte]struct{}
	refreshWait        map[[sha256.Size]byte]time.Time

	// creditObserver 余额查询观察者（见 CreditObserver / SetCreditObserver）。
	// atomic：启动期挂载、运行期并发读，不参与任何出站决策。
	creditObserver atomic.Pointer[CreditObserver]

	// TLSFingerprint 出站 TLS ClientHello 指纹档位（"" / "node" 复刻官方 / "go" 原生）。
	TLSFingerprint string
	dialer         *net.Dialer
	connPool       accountConnPool

	degradedWarnMu   sync.Mutex
	degradedWarnSeen map[string]bool
}

// CreditObserver 余额查询观察者：每次**真实查到**余额后回调（uid + 余额绝对值）。
// 旁路通知，不改变任何透传字节；未挂载时零开销。用于积分历史留痕
// （internal/credithist）：余额查询是"积分变动"唯一可靠的观测口——签到 / 活跃
// 上报等渠道上游不落金额日志，只能靠比对余额覆盖。
type CreditObserver func(uid string, credits int64)

// New 生产默认值。Transport 由 newTransport() 集中构造（连接层加固：真正禁 h2 /
// TLS 握手超时 / 短 keepalive 探测 / 失败清池，参数见 transport.go——吸收上游
// kongjianguan 4 连击实测经验）。
func New() *Client {
	d := newDialer()
	tr := newTransportWithDialer(d)
	c := &Client{
		HTTP:           &http.Client{Timeout: 120 * time.Second, Transport: tr},
		ChatHTTP:       &http.Client{Timeout: 0, Transport: tr}, // 无总时长；首字节由 ResponseHeaderTimeout 管
		TLSFingerprint: TLSFingerprintNode,
		dialer:         d,
		ChatBaseCN:     "https://copilot.tencent.com",
		BillingBaseCN:  "https://www.codebuddy.cn",
		WebBaseCN:      "https://www.workbuddy.cn",
		// GlobalEnabled 缺省 true（与 config global.enabled 缺省 true 一致；纯 CN 部署行为不变：
		// CN 账号恒判 cn，global base 只在 realm=global 的账号上被使用）。
		GlobalEnabled: true,
	}
	c.SanitizeFingerprints.Store(true)
	return c
}

// chatHTTP 返回聊天专用 client；未设置（如测试只注入 HTTP）时回落 HTTP。
func (c *Client) chatHTTP() *http.Client {
	if c.ChatHTTP != nil {
		return c.ChatHTTP
	}
	return c.HTTP
}

// authUID 安全提取账号 UID，避免 nil auth 解引用。
func authUID(a *auth.Auth) string {
	if a == nil {
		return ""
	}
	return a.UID
}

// nicknameOf 加锁读取 a.Nickname，避免与 refreshTokenOnce 并发回写产生数据竞争。
func nicknameOf(a *auth.Auth) string {
	return a.NicknameValue()
}

// normalizeModelHeaderKey 规范化按模型首字节超时表的键：去空白转小写，
// 支持 "realm:model" 与裸名；空串或残缺的 "realm:" / ":model" 返回空串。
func normalizeModelHeaderKey(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		return ""
	}
	if idx := strings.IndexByte(k, ':'); idx >= 0 {
		realm := strings.TrimSpace(k[:idx])
		model := strings.TrimSpace(k[idx+1:])
		if realm == "" || model == "" {
			return ""
		}
		return realm + ":" + model
	}
	return k
}

// SetHeaderPolicy 设置聊天 SSE 首字节等待超时策略：默认超时 def 与按模型覆盖表 perModel。
// def > 0 时同步更新 HeaderTimeout（及基础 ChatHTTP Transport 的 ResponseHeaderTimeout，保持向后兼容）；
// perModel 键大小写不敏感，支持 "realm:model" 与裸名，非正值或非法键自动忽略。
func (c *Client) SetHeaderPolicy(def time.Duration, perModel map[string]time.Duration) {
	if c == nil {
		return
	}
	var norm map[string]time.Duration
	if len(perModel) > 0 {
		norm = make(map[string]time.Duration, len(perModel))
		for rawK, d := range perModel {
			if d <= 0 {
				continue
			}
			if k := normalizeModelHeaderKey(rawK); k != "" {
				norm[k] = d
			}
		}
		if len(norm) == 0 {
			norm = nil
		}
	}
	c.headerPolicyMu.Lock()
	if def > 0 {
		c.HeaderTimeout = def
	}
	c.modelHeaderTimeout = norm
	c.headerPolicyMu.Unlock()

	if def > 0 && c.ChatHTTP != nil {
		c.connPool.mutateBase(func() {
			if tr, ok := c.ChatHTTP.Transport.(*http.Transport); ok {
				tr.ResponseHeaderTimeout = def
			}
		})
	}
}

// HeaderTimeoutFor 解析指定 (realm, model) 生效的聊天首字节等待超时：
// 优先级 realm:model -> 裸名 -> 默认 HeaderTimeout -> responseHeaderTimeout，恒返回正值。
// 若 model 自带 "cn:"/"global:" 前缀会自动剥离并在 realm 为空时采用该前缀。
func (c *Client) HeaderTimeoutFor(realm, model string) time.Duration {
	if c == nil {
		return responseHeaderTimeout
	}
	r := strings.ToLower(strings.TrimSpace(realm))
	m := strings.ToLower(strings.TrimSpace(model))
	if idx := strings.IndexByte(m, ':'); idx > 0 {
		prefix := strings.TrimSpace(m[:idx])
		rest := strings.TrimSpace(m[idx+1:])
		if (prefix == "cn" || prefix == "global") && rest != "" {
			if r == "" {
				r = prefix
			}
			m = rest
		}
	}
	r = realmKey(r)

	c.headerPolicyMu.RLock()
	if m != "" && len(c.modelHeaderTimeout) > 0 {
		if d := c.modelHeaderTimeout[r+":"+m]; d > 0 {
			c.headerPolicyMu.RUnlock()
			return d
		}
		if d := c.modelHeaderTimeout[m]; d > 0 {
			c.headerPolicyMu.RUnlock()
			return d
		}
	}
	def := c.HeaderTimeout
	c.headerPolicyMu.RUnlock()

	if def > 0 {
		return def
	}
	return responseHeaderTimeout
}

// extractModelFromBody 从聊天请求体顶层提取 model 字段；解析失败或缺失返回空串。
func extractModelFromBody(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var env struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ""
	}
	return strings.TrimSpace(env.Model)
}

// defaultGlobalBase 缺省 global base（D5：config 未覆盖时默认 workbuddy.ai）。
const defaultGlobalBase = "https://www.workbuddy.ai"

// globalChatBase 生效的 global chat base：Client.ChatBaseGlobal 非空取之，否则默认。
func (c *Client) globalChatBase() string {
	if c.ChatBaseGlobal != "" {
		return c.ChatBaseGlobal
	}
	return defaultGlobalBase
}

// globalBillingBase 生效的 global billing base：Client.BillingBaseGlobal 非空取之，否则默认。
func (c *Client) globalBillingBase() string {
	if c.BillingBaseGlobal != "" {
		return c.BillingBaseGlobal
	}
	return defaultGlobalBase
}

// globalOn 报告账号是否路由到 global 上游：GlobalEnabled 开且账号 Realm()==global。
// 双保险：config 开关是第一道闸（上游侧），auth.Realm() 的开关闸是第二道（账号侧）。
func (c *Client) globalOn(a *auth.Auth) bool {
	return c.GlobalEnabled && a != nil && a.Realm() == "global"
}

// 路径常量：CN 与 global 共用的 chat 出站路径（/v2 单路径）。
const chatCompletionsPath = "/v2/chat/completions"

// chatPaths 返回按 realm 的 chat 路径候选序列：
// global → [/v2]（#119 固定单路径：/console 挂腾讯云 WAF body 内容规则，反引号
// printf/whoami 等命令执行特征确定性 403；/v2 同 base 不挂该规则，实测等价端点。
// 已知取舍：若上游未来关闭 /v2，global chat 整体不可用——届时应重新启用 /console
// 路径，此注释即"坏了再说"的锚点）；cn → [/v2]（单元素，现状）。
func (c *Client) chatPaths(a *auth.Auth) []string {
	return []string{chatCompletionsPath}
}

// billing 域端点路径（billingBase + path）。balance/checkin 与 report（report.go）同域，
// 统一走 billingJSON 发请求。
const (
	billingMeterPath   = "/billing/meter/get-user-resource"    // global 首选（国际版无 /v2 前缀）
	dailyCheckinPath   = "/billing/meter/daily-checkin"        // global 首选
	billingMeterPathV2 = "/v2/billing/meter/get-user-resource" // CN 现状 / global fallback
	dailyCheckinPathV2 = "/v2/billing/meter/daily-checkin"
)

// billingMeterPaths 按 realm 返回 billing/meter 域路径候选序列：
// global → [无 /v2, 有 /v2]（404 时 fallback）；cn → [有 /v2]（现状逐字，零回归）。
// 仅作用于 get-user-resource / daily-checkin（/billing/meter/* 族）；report /v2/report 不参与，
// 其他 billing 端点（growth 等）路径不含 /billing/meter 前缀，走原常量不受影响。
func (c *Client) billingMeterPaths(a *auth.Auth) []string {
	if c.globalOn(a) {
		return []string{billingMeterPath, billingMeterPathV2}
	}
	return []string{billingMeterPathV2}
}

// checkinMeterPaths 同上，针对 daily-checkin。
func (c *Client) checkinMeterPaths(a *auth.Auth) []string {
	if c.globalOn(a) {
		return []string{dailyCheckinPath, dailyCheckinPathV2}
	}
	return []string{dailyCheckinPathV2}
}

func (c *Client) chatBase(a *auth.Auth) string {
	if c.globalOn(a) {
		return c.globalChatBase()
	}
	return c.ChatBaseCN
}

// prepareBody 组装出站请求体（脱敏开关由 Client.SanitizeFingerprints 控制）。
// realm 为账号 Realm()（cn/global），供 efforts 缓存分桶（跨域 effort 集合不互相污染）。
func (c *Client) prepareBody(body []byte, realm, uid, conversationID string) []byte {
	out, _ := c.prepareBodyWithRedact(body, realm, uid, conversationID)
	return out
}

func (c *Client) prepareBodyWithRedact(body []byte, realm, uid, conversationID string) ([]byte, *RedactScope) {
	efforts, defs := c.effortsSnapshot(realm), c.defaultEffortsSnapshot(realm)
	maxOut := c.modelMaxOutSnapshot(realm)
	if realmKey(realm) == "global" {
		// global 域降级源 = 远端探测桶（权威）∪ 产品静态兜底表（全局 21 名内档位如
		// deepseek-v4.1-flash ['high']）。当前探测桶为空时也按静态表降级，不全程透传
		//（issue #84：往 WorkBuddy 上游发 low/max 非法，须降级到 high）。
		efforts, defs = globalEffortMap(efforts, defs)
	}
	out, scope, err := PrepareBodyWithRedact(body, PrepareOptions{
		Sanitize:       c.SanitizeFingerprints.Load(),
		Efforts:        efforts,
		DefaultEfforts: defs,
		MaxOut:         maxOut,
	})
	if err != nil {
		out, scope = body, nil
	}
	// prompt_cache_key 注入（P0 费用优化，费用降 ~17×）：按账号隔离的稳定缓存键，
	// 让同一客户端对同一账号的连续请求命中上游前缀缓存。
	out = InjectPromptCacheKey(out, uid, conversationID)
	return out, scope
}

// effortsSnapshot 返回 effort 能力缓存副本；nil 表示未知（透传不降级）。
func (c *Client) effortsSnapshot(realm string) map[string][]string {
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	bucket, ok := c.efforts[realmKey(realm)]
	if !ok || len(bucket) == 0 {
		return nil
	}
	cp := make(map[string][]string, len(bucket))
	for k, v := range bucket {
		cp[k] = v
	}
	return cp
}

// defaultEffortsSnapshot 返回指定 realm 的模型 defaultEffort 缓存副本；
// 该域无探测或无声明默认档 → nil（thinking.go 回退硬编码 high）。
func (c *Client) defaultEffortsSnapshot(realm string) map[string]string {
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	bucket, ok := c.defaultEfforts[realmKey(realm)]
	if !ok || len(bucket) == 0 {
		return nil
	}
	cp := make(map[string]string, len(bucket))
	for k, v := range bucket {
		cp[k] = v
	}
	return cp
}

// realmKey 归一化 efforts 缓存键：cn/global。空 realm 视为 cn（老调用/无前缀模型名）。
func realmKey(realm string) string {
	if realm == "" {
		return "cn"
	}
	return realm
}

func (c *Client) billingBase(a *auth.Auth) string {
	if c.globalOn(a) {
		return c.globalBillingBase()
	}
	return c.BillingBaseCN
}

// webBase 返回官网域（任务领奖类接口；未注入时回落默认）。
// realm 感知：global 账号切国际站 workbuddy.ai，CN 用 workbuddy.cn。
func (c *Client) webBase(a *auth.Auth) string {
	if c.globalOn(a) {
		return defaultGlobalBase
	}
	if c.WebBaseCN != "" {
		return c.WebBaseCN
	}
	return "https://www.workbuddy.cn"
}

// doJSONAttempt 保留 token 请求写入阶段的跟踪。
// body 读失败（连接中断/空闲掐流/截断）返回普通错误（非 *Error）——半截 body 不进
// Classify，不参与账号惩罚（传输层故障不该喂熔断误罚号）。
func (c *Client) doJSONAttempt(req *http.Request, status *int) (json.RawMessage, error) {
	var wroteAny atomic.Bool
	trace := &httptrace.ClientTrace{
		WroteHeaderField: func(string, []string) { wroteAny.Store(true) },
		WroteHeaders:     func() { wroteAny.Store(true) },
		WroteRequest:     func(httptrace.WroteRequestInfo) { wroteAny.Store(true) },
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	client := c.httpClientFor(strings.TrimSpace(req.Header.Get("X-User-Id")))
	resp, err := sendCredential(client, req)
	if err != nil {
		// A custom transport may fail after dispatch without emitting httptrace
		// events. Only a positive dial failure proves that nothing was sent.
		var op *net.OpError
		if resp == nil && !wroteAny.Load() && errors.As(err, &op) && op.Op == "dial" && !errors.Is(err, context.Canceled) {
			return nil, &preSendRefreshError{err: err}
		}
		return nil, err
	}
	defer resp.Body.Close()
	*status = resp.StatusCode
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if len(raw) > 1<<20 {
		err = errors.New("oversize response")
	}
	if err != nil {
		cause := fmt.Errorf("read body: %w", err)
		policy := &Error{Kind: ErrClient, Status: resp.StatusCode}
		policy.readChatPolicy(resp.Header, nil)
		if MaintenanceStopped(policy) {
			return nil, &interruptedResponse{cause: cause, policy: policy}
		}
		return nil, cause
	}
	env, failed, parseErr := decodeMaintenanceEnvelope(raw)
	// A nominal rate limit accompanied by issued tokens cannot prove
	// that the old refresh credential was unused.
	if (json.Valid(raw) || bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))) && !loginsite.ValidRefreshFields(raw, resp.StatusCode >= 300 || failed || parseErr != nil) {
		problem := &Error{Kind: ErrClient, Status: resp.StatusCode, NoRetry: true, Msg: "ambiguous refresh response"}
		problem.readChatPolicy(resp.Header, raw)
		return nil, problem
	}
	if resp.StatusCode >= 300 || failed {
		failure := rpcFailure(resp, raw, nil, env)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			if ue, ok := failure.(*Error); ok {
				ue.NoRetry = true
			}
		}
		return nil, failure
	}
	if parseErr != nil {
		return nil, fmt.Errorf("parse failed: %w", parseErr)
	}
	return env.Data, nil
}

// RefreshToken 刷新 access token；成功时更新 a 的字段（缺省值保留旧值），
// 第 1 步拿到新令牌后立即写内存并 SaveAtomic，第 2 步拉取账号资料失败仅 WARN 不回滚。
const (
	refreshIOTimeout      = 30 * time.Second
	refreshTimeoutCN      = 15 * time.Second
	refreshAccountTimeout = 8 * time.Second
)

// preSendRefreshError 表示刷新请求在写出任何字节前即失败（RT 未发送到服务端，可安全重试）。
type preSendRefreshError struct{ err error }

func (e *preSendRefreshError) Error() string { return e.err.Error() }
func (e *preSendRefreshError) Unwrap() error { return e.err }

// IsSafeRefreshRetry 仅在写包前失败或 HTTP 429 软限流时返回 true；
// 排除 12153、路由/通道错误、context.Canceled、一切 HTTP 5xx 及写包后超时，防一次性 RT 重放吊销。
func IsSafeRefreshRetry(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var ps *preSendRefreshError
	if errors.As(err, &ps) {
		return true
	}
	var ue *Error
	if errors.As(err, &ue) {
		return ue.Status == http.StatusTooManyRequests && ue.Kind == ErrSoftRate &&
			!ue.LocalStop && !ue.NoRetry && !ue.AccountRestricted() && ue.Code != 12153 && ue.Code != 11128 && ue.Code != 401 && ue.Code != 403
	}
	return false
}

// Invalid or missing lifetimes cannot be inferred from the previous login.
const refreshTokenExpiresInMax = 10 * 365 * 24 * time.Hour

// SessionDeadButUsable 判断「refresh token 已被判死但 access token 尚未过期」的态。
// 上游可提前失效 refresh session 而现有 AT 仍可正常聊天（#83 / #296），此时不应误杀账号，
// 仅标记不可续期并交由调用方结合 SessionDeadFails 判断是否真已 401。
func SessionDeadButUsable(a *auth.Auth) bool {
	return a != nil && a.AccessTokenValue() != "" && !a.NeedsRefresh(0)
}

func refreshKey(a *auth.Auth) string {
	if a.UID != "" {
		if realm := auth.ResolveRealm(a.RealmStored(), a.DomainValue()); realm != "cn" || a.EnterpriseID != "" {
			return fmt.Sprintf("%q/%q/%q", realm, a.EnterpriseID, a.UID)
		}
		return a.UID
	}
	return fmt.Sprintf("%p", a)
}

func savedRefreshKey(a *auth.Auth) string {
	if a == nil {
		return ""
	}
	if fp := strings.TrimSpace(a.FilePath); fp != "" {
		return "file:" + fp
	}
	if a.UID != "" {
		return "uid:" + a.UID
	}
	return fmt.Sprintf("ptr:%p", a)
}

func (c *Client) markSavedRefresh(a *auth.Auth, rt string) {
	if c == nil || a == nil || rt == "" {
		return
	}
	k := savedRefreshKey(a)
	c.savedRefreshMu.Lock()
	if c.savedRefreshRT == nil {
		c.savedRefreshRT = make(map[string][sha256.Size]byte)
	}
	c.savedRefreshRT[k] = sha256.Sum256([]byte(rt))
	c.savedRefreshMu.Unlock()
}

func (c *Client) clearSavedRefresh(a *auth.Auth) {
	if c == nil || a == nil {
		return
	}
	k := savedRefreshKey(a)
	c.savedRefreshMu.Lock()
	delete(c.savedRefreshRT, k)
	c.savedRefreshMu.Unlock()
}

// HasSavedRefresh 报告账号当前 RT 是否已在本客户端 refreshTokenOnce 内成功原子落盘。
func (c *Client) HasSavedRefresh(a *auth.Auth) bool {
	if c == nil || a == nil {
		return false
	}
	rt := a.RefreshTokenValue()
	if rt == "" {
		return false
	}
	c.savedRefreshMu.Lock()
	defer c.savedRefreshMu.Unlock()
	return c.savedRefreshRT[savedRefreshKey(a)] == sha256.Sum256([]byte(rt))
}

// Time cannot prove a single-use RT was not consumed. Remember only
// its digest for this client's lifetime, including across replacement logins.
func (c *Client) recordUncertainRefresh(rt string) {
	c.uncertainRefreshMu.Lock()
	defer c.uncertainRefreshMu.Unlock()
	if c.uncertainRefreshRT == nil {
		c.uncertainRefreshRT = make(map[[sha256.Size]byte]struct{})
	}
	c.uncertainRefreshRT[sha256.Sum256([]byte(strings.TrimSpace(rt)))] = struct{}{}
}

func (c *Client) uncertainRefreshBlocked(rt string) bool {
	c.uncertainRefreshMu.Lock()
	defer c.uncertainRefreshMu.Unlock()
	_, blocked := c.uncertainRefreshRT[sha256.Sum256([]byte(strings.TrimSpace(rt)))]
	return blocked
}

// RefreshUnavailable does not classify a server revocation. It indicates
// only that another automatic exchange cannot safely use this credential.
func (c *Client) RefreshUnavailable(a *auth.Auth, err error) bool {
	return a.LoginBlocked() || errors.Is(err, auth.ErrRefreshSpent) || errors.Is(err, auth.ErrCredentialChanged) ||
		c.uncertainRefreshBlocked(a.RefreshTokenValue())
}

func credentialChanged() *Error {
	return &Error{Status: 409, Kind: ErrClient, LocalStop: true, NoRetry: true, Msg: "credential changed during refresh"}
}

type refreshTokens struct{ at, rt string }

func currentTokens(a *auth.Auth) refreshTokens {
	a.Lock()
	defer a.Unlock()
	return refreshTokens{a.AccessToken, a.RefreshToken}
}

// RefreshTokenIfNeeded 仅当 NeedsRefresh(within) 成立时执行单飞刷新，锁内二次确认避免重复消费一次性 RT。
func (c *Client) RefreshTokenIfNeeded(a *auth.Auth, within time.Duration) (bool, error) {
	if a == nil || !a.NeedsRefresh(within) {
		return false, nil
	}
	return c.refreshSingleFlight(context.Background(), a, &within, "dispatch")
}

// RefreshToken 按账号、区域和企业合并在途刷新。只有凭据匹配的调用者能复用结果。
// 不从其他版本或备份中猜测哪一份凭据更新。文件变更时先停止并等待重新加载。
func (c *Client) RefreshToken(a *auth.Auth) error {
	_, err := c.refreshSingleFlight(context.Background(), a, nil, "manual")
	return err
}

// RefreshInProgress includes the profile check after rotation. A foreground
// caller must not use either the outgoing bearer or an unverified replacement.
func (c *Client) RefreshInProgress(a *auth.Auth) bool {
	key := refreshKey(a)
	c.refreshMu.Lock()
	f := c.refreshInFlight[key]
	c.refreshMu.Unlock()
	if f == nil || f.origin != a {
		return false
	}
	select {
	case <-f.done:
		return false
	default:
		return true
	}
}

// RefreshForDispatch keeps a cancellation local until the exchange is sent.
// Once sent, finish saving the result even if a waiting user disconnects.
func (c *Client) RefreshForDispatch(ctx context.Context, a *auth.Auth, within time.Duration) (bool, error) {
	return c.refreshSingleFlight(ctx, a, &within, "dispatch")
}

// Unlike a recovery after a real rejection, a preflight may exchange
// only a credential that is already expired or lacks a known lifetime.
func (c *Client) RefreshExpiredForBalance(ctx context.Context, a *auth.Auth) (bool, error) {
	var expired time.Duration
	return c.refreshSingleFlight(ctx, a, &expired, "balance")
}

func (c *Client) RefreshForBalance(ctx context.Context, a *auth.Auth) error {
	_, err := c.refreshSingleFlight(ctx, a, nil, "balance")
	return err
}

// RefreshScheduled rechecks the time window inside the existing single
// flight. A queued task must not rotate a login another caller just renewed.
func (c *Client) RefreshScheduled(ctx context.Context, a *auth.Auth, window time.Duration) (bool, error) {
	return c.refreshSingleFlight(ctx, a, &window, "keepalive")
}

func (c *Client) RefreshForKeepalive(a *auth.Auth) error {
	_, err := c.refreshSingleFlight(context.Background(), a, nil, "keepalive")
	return err
}

func (c *Client) refreshSingleFlight(ctx context.Context, a *auth.Auth, checkWithin *time.Duration, source string) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if a.LoginBlocked() {
		return false, refreshBlocked(auth.ErrRetired)
	}
	key := refreshKey(a)
	c.refreshMu.Lock()
	if c.refreshInFlight == nil {
		c.refreshInFlight = make(map[string]*refreshFlight)
	}
	if f, ok := c.refreshInFlight[key]; ok {
		c.refreshMu.Unlock()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-f.done:
		}
		if a.LoginBlocked() {
			return false, credentialChanged()
		}
		if !f.refreshed && f.err == nil {
			// A conditional leader skipped I/O. Forced callers have no result.
			if checkWithin != nil && !a.NeedsRefresh(*checkWithin) {
				return false, nil
			}
			return false, &Error{Status: 409, Kind: ErrClient, LocalStop: true, NoRetry: true, Msg: "no refresh result available"}
		}
		a.Lock()
		defer a.Unlock()
		if f.ok && a.RefreshToken == f.rt && a.AccessToken == f.at {
			return true, nil
		}
		if a.RefreshToken != f.originalRT || a.AccessToken != f.originalAT {
			return false, credentialChanged()
		}
		if f.ok {
			if a == f.origin || f.expiresAt < a.ExpiresAt {
				return false, credentialChanged()
			}
			a.AccessToken, a.RefreshToken, a.ExpiresAt = f.at, f.rt, f.expiresAt
			if f.domain != "" {
				a.Domain = f.domain
			}
			if f.nick != "" {
				a.Nickname = f.nick
			}
		}
		return f.refreshed, f.err
	}
	// Do not publish a skipped conditional refresh as an in-flight exchange.
	if checkWithin != nil && !a.NeedsRefresh(*checkWithin) {
		c.refreshMu.Unlock()
		return false, nil
	}
	expected := currentTokens(a)
	f := &refreshFlight{done: make(chan struct{}), origin: a, originalRT: expected.rt, originalAT: expected.at}
	c.refreshInFlight[key] = f
	c.refreshMu.Unlock()

	err := c.refreshTokenOnce(ctx, a, &expected, source)
	refreshed := err == nil

	a.Lock()
	if expected.at != a.AccessToken || expected.rt != a.RefreshToken {
		refreshed, err = false, credentialChanged()
	} else if refreshed {
		f.ok = true
		f.at = a.AccessToken
		f.rt = a.RefreshToken
		f.expiresAt = a.ExpiresAt
		f.domain = a.Domain
		f.nick = a.Nickname
	}
	a.Unlock()

	// 先写结果再关 channel：等待者 <-f.done 之后读到的一定是最终结果。
	f.refreshed = refreshed
	f.err = err
	close(f.done)
	c.refreshMu.Lock()
	delete(c.refreshInFlight, key)
	c.refreshMu.Unlock()
	return refreshed, err
}

// refreshFlight 是同一账号一次 refresh 的单飞票据：done 关闭即结果就绪。
type refreshFlight struct {
	originalRT string
	originalAT string
	done       chan struct{}
	origin     *auth.Auth
	refreshed  bool
	ok         bool
	at         string
	rt         string
	expiresAt  int64
	domain     string
	nick       string
	err        error
}

// isSessionDead 判定错误是否为上游 12153（会话 / RT 失效）。
func isSessionDead(err error) bool {
	var ue *Error
	return errors.As(err, &ue) && ue.Kind == ErrSessionDead
}

// Refresh callers sharing a Client wait for one result. Other Clients
// sharing only the credential must stop instead of exchanging it in parallel.
var refreshingTokens sync.Map

func (c *Client) pendingRefreshWait(key [sha256.Size]byte) error {
	c.uncertainRefreshMu.Lock()
	defer c.uncertainRefreshMu.Unlock()
	if until := c.refreshWait[key]; time.Now().Before(until) {
		return &auth.RefreshWait{Until: until}
	}
	delete(c.refreshWait, key)
	return nil
}

func (c *Client) rememberRefreshWait(key [sha256.Size]byte, until time.Time) {
	c.uncertainRefreshMu.Lock()
	defer c.uncertainRefreshMu.Unlock()
	if c.refreshWait == nil {
		c.refreshWait = make(map[[sha256.Size]byte]time.Time)
	}
	c.refreshWait[key] = until
}

func refreshBlocked(err error) *Error {
	var wait *auth.RefreshWait
	if errors.As(err, &wait) {
		return &Error{Status: 429, Kind: ErrSoftRate, LocalStop: true, NoRetry: true, RetryAfter: max(0, time.Until(wait.Until)), Msg: "refresh wait active", err: err}
	}
	msg := "refresh unavailable; verify login before retrying"
	if errors.Is(err, auth.ErrRefreshBusy) {
		msg = "refresh already in progress"
	}
	return &Error{Status: 409, Kind: ErrClient, LocalStop: true, NoRetry: true, Msg: msg, err: err}
}

// refreshTokenOnce exchanges the registered snapshot at most once. An
// uncertain result survives process exit, including a crash during I/O.
func (c *Client) refreshTokenOnce(parent context.Context, a *auth.Auth, expected *refreshTokens, source string) (result error) {
	var attempt authAttempt
	var status int
	var exchanged bool
	defer func() {
		if !exchanged && result != nil {
			c.recordAuth(a, attempt, OpRefresh, source, status, result)
		}
	}()
	rtSnapshot, atBefore := expected.rt, expected.at
	if rtSnapshot == "" || strings.TrimSpace(rtSnapshot) != rtSnapshot {
		return refreshBlocked(auth.ErrRefreshSpent)
	}
	digest := sha256.Sum256([]byte(rtSnapshot))
	if _, busy := refreshingTokens.LoadOrStore(digest, struct{}{}); busy {
		return refreshBlocked(auth.ErrRefreshBusy)
	}
	defer refreshingTokens.Delete(digest)
	if err := c.pendingRefreshWait(digest); err != nil {
		return refreshBlocked(err)
	}
	if c.uncertainRefreshBlocked(rtSnapshot) {
		return refreshBlocked(auth.ErrRefreshSpent)
	}
	if err := a.CheckRefreshSource(); err != nil {
		return refreshBlocked(err)
	}

	timeout := refreshTimeoutCN
	if c.globalOn(a) {
		timeout = refreshIOTimeout
	}
	endpoint := c.chatBase(a) + "/v2/plugin/auth/token/refresh"
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	// RefreshHeaders 读取 a 的字段（domain/uid 等）注入请求头——需在锁内取快照值，
	// 用一个显式逐字段拷贝的临时 auth 构造头（不拷贝 sync.Mutex，避免 vet copies-lock）。
	a.Lock()
	if a.AccessToken != atBefore || a.RefreshToken != rtSnapshot {
		a.Unlock()
		return credentialChanged()
	}
	hdrSnapshot := auth.Auth{
		AccessToken:  a.AccessToken,
		RefreshToken: rtSnapshot,
		ExpiresAt:    a.ExpiresAt,
		Domain:       a.Domain,
		UID:          a.UID,
		EnterpriseID: a.EnterpriseID,
		Nickname:     a.Nickname,
		DeviceToken:  a.DeviceToken,
	}
	a.Unlock()
	c.RefreshHeaders(req, &hdrSnapshot)

	if stop := c.beforeSend(a, OpRefresh); stop != nil {
		return stop
	}
	lease, err := auth.BeginRefresh(a, rtSnapshot)
	if err != nil {
		return refreshBlocked(err)
	}
	reusable := true
	defer func() {
		// A panic in transport or parsing must also leave the digest spent.
		if finishErr := lease.Finish(reusable); finishErr != nil {
			reusable = false
			if result == nil {
				result = refreshBlocked(finishErr)
			}
		}
		if !reusable {
			c.recordUncertainRefresh(rtSnapshot)
		}
	}()
	if err := a.CheckRefreshSource(); err != nil {
		return refreshBlocked(err)
	}
	if stop := c.beforeSend(a, OpRefresh); stop != nil {
		return stop
	}
	if currentTokens(a) != *expected {
		return credentialChanged()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	reusable = false
	guard := c.maintenanceGuard(a, OpRefresh)
	attempt = c.beginAttempt()
	data, err := c.doJSONAttempt(req, &status)
	c.endAttempt()
	if err != nil {
		reusable = IsSafeRefreshRetry(err)
		if reusable && a.CheckRefreshSource() != nil {
			reusable = false
		}
		var limit *Error
		if reusable && errors.As(err, &limit) && limit.Status == http.StatusTooManyRequests {
			wait := limit.RetryAfter
			if wait <= 0 {
				wait = time.Minute
			}
			until := time.Now().Add(wait)
			c.rememberRefreshWait(digest, until)
			if waitErr := lease.SaveWait(until); waitErr != nil {
				reusable = false
			}
		}
		if errors.As(err, &limit) && limit.Code == 12153 && IsAuthRejected(limit) && currentTokens(a) == *expected {
			limit.Operation = OpRefresh
			guard.handle(err)
		}
		if IsRevokedRefresh(err) && currentTokens(a) == *expected {
			if guard, ok := c.Maintenance.(dispatchPolicy); ok {
				guard.RevokeRefresh(a, rtSnapshot)
			}
		}
		return err
	}

	var tok struct {
		UID          string `json:"uid"`
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		ExpiresIn    int64  `json:"expiresIn"`
		Domain       string `json:"domain"`
	}
	if err := json.Unmarshal(data, &tok); err != nil || strings.TrimSpace(tok.AccessToken) == "" ||
		tok.ExpiresIn <= 0 || tok.ExpiresIn >= int64(refreshTokenExpiresInMax/time.Second) ||
		tok.UID != "" && tok.UID != a.UID ||
		tok.AccessToken != strings.TrimSpace(tok.AccessToken) ||
		tok.RefreshToken != strings.TrimSpace(tok.RefreshToken) ||
		tok.Domain != "" && auth.ResolveRealm("", tok.Domain) != auth.ResolveRealm(a.RealmStored(), a.DomainValue()) ||
		tok.AccessToken == atBefore && (tok.RefreshToken == "" || tok.RefreshToken == rtSnapshot) {
		return fmt.Errorf("refresh_failed: invalid token or region in response — re-login required")
	}

	savedRT := tok.RefreshToken
	if savedRT == "" {
		savedRT = rtSnapshot
	}
	if savedRT != rtSnapshot && c.uncertainRefreshBlocked(savedRT) {
		return refreshBlocked(auth.ErrRefreshSpent)
	}
	rotation := auth.Rotation{Access: tok.AccessToken, Refresh: savedRT, Domain: tok.Domain, IssuedAt: attempt.started.Unix(), ExpiresAt: attempt.started.Unix() + tok.ExpiresIn}
	if err := a.CommitRotation(atBefore, rtSnapshot, rotation); err != nil {
		c.clearSavedRefresh(a)
		return refreshBlocked(err)
	}
	*expected = refreshTokens{tok.AccessToken, savedRT}
	hasFile := a.FilePath != ""
	nickname := a.NicknameValue()
	if hasFile {
		c.markSavedRefresh(a, savedRT)
	}
	// A successful, non-rotating exchange leaves the current RT usable.
	// Release the OS lock before optional profile I/O.
	reusable = savedRT == rtSnapshot
	if err := lease.Finish(reusable); err != nil {
		return refreshBlocked(err)
	}

	exchanged = true
	c.recordAuth(a, attempt, OpRefresh, source, status, nil)
	// Profile failure never rolls back an already saved exchange.
	var nick string
	var perr error
	for attempt := 0; attempt < 2; attempt++ {
		if currentTokens(a) != *expected {
			return credentialChanged()
		}
		if parent.Err() != nil {
			return nil
		}
		nick, perr = c.fetchRenewedProfile(a)
		if errors.Is(perr, errProfileIdentity) {
			c.recordAuth(a, authAttempt{}, "profile", "identity", 200, perr)
			if err := a.QuarantineIdentity(expected.at, expected.rt); err != nil {
				return refreshBlocked(err)
			}
			return perr
		}
		if IsAuthRejected(perr) || MaintenanceStopped(perr) || Refusal(perr) != nil {
			// The profile is a separate call. Never attribute its rejection to
			// the already completed token exchange or proceed to a chat.
			status := http.StatusServiceUnavailable
			var detail *Error
			if errors.As(perr, &detail) && (detail.AccountRestricted() || detail.Status == 403 || detail.Code == 403) {
				status = http.StatusForbidden
			}
			return &Error{Status: status, Kind: ErrClient, NoRetry: true, LocalStop: true, Msg: "account profile unavailable after refresh"}
		}
		if perr == nil || !isTransientBillingErr(perr) {
			break
		}
	}
	if perr != nil {
		log.Print("WARN: [refresh] profile unavailable, rotated credentials preserved")
		return nil
	}
	if nick != "" && nick != nickname {
		a.Lock()
		if a.AccessToken != expected.at || a.RefreshToken != expected.rt {
			a.Unlock()
			return credentialChanged()
		}
		a.Nickname = nick
		a.Unlock()
		if hasFile {
			if serr := a.SaveAtomic(); serr != nil {
				log.Print("WARN: [refresh] could not persist nickname")
			}
		}
	}
	return nil
}

// ChatStream 发 chat 请求并返回原始 SSE body 流（调用方负责 Close）。
// 等价于 ChatStreamContext(context.Background(), ...)：不带调用方取消语义。
// 需要客户端断开联动的调用方用 ChatStreamContext 传入请求 ctx。
//
// global realm：先打 /console/chat/completions，404/405 时同一 base 二次换 /v2/chat/completions
// （上游新旧路径分叉，PLAN R9 fallback 顺序）。cn：/v2/chat/completions 现状不变。
func (c *Client) ChatStream(a *auth.Auth, body []byte, clientIP string, meta ChatMeta) (rc io.ReadCloser, status int, respBody []byte, err error) {
	// Auxiliary task chats use this entry point. User chats have their own
	// request context and per-model dispatch policy.
	if !c.AllowMaintenance(a) || c.OperationWait(a, "tasks") > 0 {
		return nil, 0, nil, maintenancePaused()
	}
	guard := c.maintenanceGuard(a, "tasks")
	rc, status, respBody, err = c.ChatStreamContext(context.Background(), a, body, clientIP, meta)
	if rc != nil && guard != nil {
		rc = &guardedAuxiliaryStream{ReadCloser: rc, guard: guard}
	}
	if guard.handle(err) {
		return
	}
	if e := Refusal(err); e != nil && !e.denialHandled && c.Maintenance != nil {
		e.Operation = "tasks"
		c.Maintenance.MaintenanceRefused(a, e, e.restricted)
	}
	return
}

// ChatStreamContext 同 ChatStream，但从 ctx 派生请求 context：调用方（handler）传入
// r.Context() 后，客户端断连/请求取消会立即中断在途上游调用、释放连接与账号在途名额，
// 不再空转到 IdleTimeout。ctx 为 nil 时回落 Background。成功流的 cancel 仍由
// monitorBody 的 Close 接管（reqCtx 取消与显式 Close 任一触发即断）。
//
// 错误路径（≥400 且非 fallback 状态码）除 (status, respBody) 外还返回**已分类的**
// *Error（Kind 信封 + Retry-After 头解析）：客户端错误分类在此一次完成，handler
// 不再对 body 二次 Classify（消除「上游分类一次、网关再分类一次」的双路径漂移面），
// Retry-After 也随信封流动。respBody 仍原样返回（错误透传语义：message 透传上游
// 原文）。判定为 ErrNone 的响应（理论上不存在，防御）err 为 nil，handler 按
// respBody 自行兜底。
//
// global chat 自 #119 实测后固定走 /v2（chat 层无 fallback 链；billing 层的 404
// fallback 独立存在，语义不受影响）。ensureConsoleSystem 在 prepareBody 后统一套用
// 全局脚本：首条消息非 system 时前置兜底 system（防 console 域上游 code 11-128；
// #119 后 global 出站固定 /v2，该兜底保留——上游对 /v2 是否需要 system 无实测
// 反证，删了无回滚路径）。
const gzipMinChatBody = 1024

// Reuse compression state only. The result buffer belongs to this request.
var chatCompressors = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return zw
}}

func gzipBody(src []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := chatCompressors.Get().(*gzip.Writer)
	zw.Reset(&buf)
	defer func() {
		zw.Reset(io.Discard)
		chatCompressors.Put(zw)
	}()
	if _, err := zw.Write(src); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (c *Client) ChatStreamContext(ctx context.Context, a *auth.Auth, body []byte, clientIP string, meta ChatMeta) (rc io.ReadCloser, status int, respBody []byte, err error) {
	rc, status, respBody, _, err = c.ChatStreamContextWithRedact(ctx, a, body, clientIP, meta)
	return rc, status, respBody, err
}

func (c *Client) ChatStreamContextWithRedact(ctx context.Context, a *auth.Auth, body []byte, clientIP string, meta ChatMeta) (rc io.ReadCloser, status int, respBody []byte, redact *RedactScope, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if meta.ConversationRequestID == "" {
		meta.ConversationRequestID = session.NewMessageID()
	}
	var uid, realm string
	if a != nil {
		uid = a.UID
		realm = a.Realm()
	}
	prepared, redactScope := c.prepareBodyWithRedact(body, realm, uid, cacheKeySource(meta))
	if tid := effectiveTraceID(uid, meta); tid != "" {
		meta.TraceID = tid
		prepared = stampHistoryTrace(prepared, tid)
	}
	if c.globalOn(a) {
		prepared = ensureConsoleSystem(prepared)
	}
	prepared = injectConversationFields(prepared, meta.ConversationRequestID)
	c.headerPolicyMu.RLock()
	needModel := len(c.modelHeaderTimeout) > 0
	c.headerPolicyMu.RUnlock()
	var reqModel string
	if needModel {
		reqModel = extractModelFromBody(prepared)
		if reqModel == "" {
			reqModel = extractModelFromBody(body)
		}
	}
	hdrTimeout := c.HeaderTimeoutFor(realm, reqModel)
	chatCl := c.chatClientFor(uid)
	var attempt authAttempt
	defer func() {
		if attempt.number != 0 {
			c.endAttempt()
			if err != nil {
				c.recordAuth(a, attempt, "chat", "http", status, err)
			}
		}
	}()
	// reqCtx 的 cancel 在每个出口显式调用（Do 失败 / ≥400 / 成功分支移交 monitorBody），
	// 循环本身各分支必 return——无循环尾兜底代码（此前外层 var cancel 从未赋值 +
	// 尾部不可达 cancel() 是潜伏 nil-panic，已删；chatPaths 恒非空由构造保证）。
	for _, path := range c.chatPaths(a) {
		endpoint := c.chatBase(a) + path
		outBody := prepared
		gzipped := false
		if len(outBody) >= gzipMinChatBody && os.Getenv("WB2A_NO_CHAT_GZIP") != "1" {
			if z, zerr := gzipBody(outBody); zerr == nil {
				outBody, gzipped = z, true
			}
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(outBody))
		if err != nil {
			return nil, 0, nil, nil, err
		}
		c.ChatHeaders(req, a, clientIP, meta)
		if gzipped {
			req.Header.Set("Content-Encoding", "gzip")
		}
		// 从调用方 ctx 派生：保留取消传播（父 ctx 取消 → 本 ctx 取消），
		// 首字节阶段由 hdrTimer 独立约束，拿到响应头后立即停表不截断后续流式读取，
		// 同时 monitorBody.Close 仍能独立 cancel 本分支（空闲掐流）。
		if stop := c.beforeSend(a, ""); stop != nil {
			return nil, stop.Status, nil, nil, stop
		}
		if stop := c.checkAccessRequest(a, req); stop != nil {
			return nil, stop.Status, nil, nil, stop
		}
		reqCtx, cancel := context.WithCancel(ctx)
		req = req.WithContext(reqCtx)
		var (
			hdrMu       sync.Mutex
			hdrDone     bool
			hdrTimedOut bool
		)
		hdrTimer := time.AfterFunc(hdrTimeout, func() {
			hdrMu.Lock()
			if !hdrDone {
				hdrTimedOut = true
				cancel()
			}
			hdrMu.Unlock()
		})
		attempt = c.beginAttempt()
		resp, err := sendCredential(chatCl, req)
		hdrMu.Lock()
		hdrDone = true
		timedOut := hdrTimedOut
		hdrMu.Unlock()
		hdrTimer.Stop()
		if err == nil && timedOut {
			// 边界竞态：响应头刚到达的同时首字节定时器触发了 cancel，底流已取消，按首字节超时收口。
			resp.Body.Close()
			err = fmt.Errorf("upstream response header timeout (%s): %w", hdrTimeout, context.DeadlineExceeded)
		} else if err != nil && timedOut && ctx.Err() == nil {
			err = fmt.Errorf("upstream response header timeout (%s): %w", hdrTimeout, context.DeadlineExceeded)
		}
		if err != nil {
			cancel()
			log.Printf("ERR: [upstream] chat transport failure realm=%s", realm)
			// 传输层失败 → 清空该账号连接池的空闲连接（连接层加固）：失败连接可能仍
			// 留在空闲池里，下一个请求会继续捡到它——仅靠 IdleConnTimeout 等过期
			// 不够，主动清池才断根，且不误伤其他账号的健康连接。
			// Cancellation and the independent header deadline do not imply
			// that unrelated idle connections in this account are bad.
			if ctx.Err() == nil && !timedOut {
				roundTripCloseIdle(chatCl.Transport)
			}
			return nil, 0, nil, nil, err
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			cancel()
			resp.Body.Close()
			return nil, resp.StatusCode, nil, nil, &Error{Kind: ErrClient, Status: 403, NoRetry: true, Msg: "upstream redirect refused"}
		}
		if resp.StatusCode >= 400 {
			// An error response can stall after its headers. Bound the whole
			// diagnostic read, including a peer that only trickles bytes.
			raw, rerr := readChatError(resp.Body, c.IdleTimeout, cancel)
			// An incomplete error body is not trustworthy enough to penalize
			// an account. The status and retry headers are still authoritative.
			// Protect on the received status even if cancellation interrupted
			// reading the body. Never classify partial bytes.
			env, _, _ := decodeMaintenanceEnvelope(raw)
			problem := rpcFailure(resp, raw, rerr, env)
			c.guardSessionDenial(a, req, problem)
			if rerr != nil {
				raw = nil
			}
			var ue *Error
			if errors.As(problem, &ue) {
				log.Printf("WARN: [upstream] chat realm=%s status=%d kind=%s", realm, resp.StatusCode, ue.Kind)
				if resp.StatusCode >= 500 && ue.NoRetry {
					raw = nil
				}
			}
			return nil, resp.StatusCode, raw, nil, problem
		}
		// Always release the child request context, even with idle monitoring disabled.
		if c.IdleTimeout <= 0 {
			return &cancelBody{ReadCloser: resp.Body, cancel: cancel}, resp.StatusCode, nil, redactScope, nil
		}
		monitored := monitorBody(resp.Body, c.IdleTimeout, cancel)
		if b, ok := monitored.(*idleMonitoringBody); ok {
			b.firstLimit = hdrTimeout
		}
		return monitored, resp.StatusCode, nil, redactScope, nil
	}
	panic("unreachable: chatPaths is never empty") // for range 空集时编译器仍要求兜底 return；chatPaths 恒非空（构造保证），永不触达
}

// ModelInfo 动态模型信息（含 maxInputTokens/maxOutputTokens + 上游模型对象全字段）。
// CN /console 与 global /v2 的模型对象同构，故共用此结构；上游省略的字段保持零值，
// /v1/models 侧按「空值省略」透出（不编造）。
type ModelInfo struct {
	ID            string
	Name          string
	ContextWindow int64    // = maxInputTokens
	MaxTokens     int64    // = maxOutputTokens（思考与最终回答共享此预算，上游无独立思考上限字段）
	Efforts       []string // reasoning.supportedEfforts（空=未知/固定档）
	DefaultEffort string   // reasoning.defaultEffort（新模型键）或 reasoning.effort（老模型键）；空=未返回

	// 模型目录全字段（models-full-fields）：
	Description        string   // descriptionZh 中文描述
	Credits            string   // credits 积分倍率原文（如 "x0.05"），仅展示不参与选号
	Tags               []string // tags 模型标签（含 badge:限时免费 等）
	Vendor             string   // vendor 厂商标识
	IsDefault          bool     // isDefault 是否默认模型
	SupportsReasoning  bool     // supportsReasoning 是否支持推理
	SupportsToolCall   bool     // supportsToolCall 是否支持工具调用
	OnlyReasoning      bool     // onlyReasoning 是否纯推理模型
	SupportsImages     bool     // 顶层 supportsImages（多模态能力，透出到 /v1/models）
	MaxAllowedSize     int64    // maxAllowedSize 最大允许上下文（与 maxInputTokens 口径并列，上游各自下发）
	CanDisableThinking bool     // reasoning.canDisableThinking：思考可关（off 档可用）
	ReasoningEffort    string   // reasoning.effort 推理模式（与 supportedEfforts 数组不同源）
	ReasoningSummary   string   // reasoning.summary 推理摘要模式（如 "auto"）

	// 优惠（modelPromotions，/v3/config data.modelPromotions）：Credits 是**牌价**
	//（转正后基准倍率），Promo* 是当前生效的限时优惠——面板据此显示「生效价 +
	// 标签 + 牌价」。PromoFactor 为 nil 表示无 machine-readable 折扣（如「错峰
	// 使用」只有时段文案无 factor），仅挂标签/提示。
	PromoFactor  *float64 // 折扣系数（0=限时免费，0.5=五折）；nil=无
	PromoCredits string   // 折扣后倍率原文（如 "0x" / "0.50x"），仅展示
	PromoLabel   string   // 徽章文案（限时免费 / 夜间折扣 / 错峰使用）
	PromoNote    string   // hover 说明原文（含时段/日期描述）

	// 付费层级（modelTiers）：Tier 供展示；Exclusive 仅 accessMode=exclusive 为 true。
	Tier      string
	Exclusive bool
}

// dynModelEntry 上游模型目录（CN /console 与 global /v2 同构）的单条模型解析形态，
// FetchModels 与 global_models.go 的探测共用。iconUrl/descriptionEn/生成参数等
// 按「不透出」原则不解析。modelInfo() 是 dynEntry→ModelInfo 映射的单一事实来源，
// 杜绝两域映射漂移。
type dynModelEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// ModelID / Model id 的宽松回退键（仅 global 目录的多信封兜底用，CN 目录
	// 不下发这两个键；字段加在这里只是让 typed 解析能"看见"它们）。
	ModelID         string   `json:"modelId"`
	Model           string   `json:"model"`
	Description     string   `json:"descriptionZh"`
	Credits         string   `json:"credits"`
	Tags            []string `json:"tags"`
	Vendor          string   `json:"vendor"`
	IsDefault       bool     `json:"isDefault"`
	MaxInputTokens  int64    `json:"maxInputTokens"`
	MaxOutputTokens int64    `json:"maxOutputTokens"`
	MaxAllowedSize  int64    `json:"maxAllowedSize"`
	Disabled        bool     `json:"disabled"`
	SupportsImages  bool     `json:"supportsImages"`
	SupportsReason  bool     `json:"supportsReasoning"`
	SupportsTool    bool     `json:"supportsToolCall"`
	OnlyReasoning   bool     `json:"onlyReasoning"`
	Reasoning       struct {
		Effort             string   `json:"effort"`
		Summary            string   `json:"summary"`
		DefaultEffort      string   `json:"defaultEffort"`
		CanDisableThinking bool     `json:"canDisableThinking"`
		SupportedEfforts   []string `json:"supportedEfforts"`
	} `json:"reasoning"`
}

// modelInfo 按解析条目构造 ModelInfo（dynEntry→ModelInfo 映射的单一事实来源）。
// defaultEffort 新老双键兼容：defaultEffort 优先，缺省回落 effort。
func (m dynModelEntry) modelInfo() ModelInfo {
	def := m.Reasoning.DefaultEffort
	if def == "" {
		def = m.Reasoning.Effort
	}
	return ModelInfo{
		ID:                 m.ID,
		Name:               m.Name,
		ContextWindow:      m.MaxInputTokens,
		MaxTokens:          m.MaxOutputTokens,
		Efforts:            m.Reasoning.SupportedEfforts,
		DefaultEffort:      def,
		SupportsImages:     m.SupportsImages,
		Description:        m.Description,
		Credits:            m.Credits,
		Tags:               m.Tags,
		Vendor:             m.Vendor,
		IsDefault:          m.IsDefault,
		SupportsReasoning:  m.SupportsReason,
		SupportsToolCall:   m.SupportsTool,
		OnlyReasoning:      m.OnlyReasoning,
		MaxAllowedSize:     m.MaxAllowedSize,
		CanDisableThinking: m.Reasoning.CanDisableThinking,
		ReasoningEffort:    m.Reasoning.Effort,
		ReasoningSummary:   m.Reasoning.Summary,
	}
}

// nonChatModel 判定是否非对话模型（应从模型列表过滤掉）。
// 来源：harness buddy.ts:547-555。三类规则：
//   - id 前缀 nes-/completion-/codewise-：嵌入/补全/代码专用模型，选了报 code=11102。
//   - maxOutputTokens ≤ 256：tiny 输出非对话模型。
//   - tags 含生成类标签（图片/视频）：生成模型走各自专用端点，作为对话模型
//     选上去只会报 11102，非本网关用途。
//
// 生成类标签随上游扩充：早期只有 text-to-image，桌面端目录（2026-10-02 实测）
// 另有 text-to-video / image-to-video（seedance 系列）与 image-to-image
// （gpt-image 系列）——后者已由 text-to-image 覆盖，此处补齐视频两类。
// 注意本函数 CN 与 global 共用，新增标签对两域同时生效。
func nonChatModel(id string, maxOutputTokens int64, tags []string) bool {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range [...]string{"nes-", "completion-", "codewise-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	if maxOutputTokens > 0 && maxOutputTokens <= 256 {
		return true
	}
	for _, t := range tags {
		switch t {
		case "text-to-image", "image-to-image", "text-to-video", "image-to-video":
			return true
		}
	}
	return false
}

// codeBuddyIDEUA /v3/config 要求能解析出 CodeBuddy 版本号的 UA。
// 版本号跟官方 IDE 发版走（当前 4.12.2，2026-10-14）；版本段不影响目录内容，
// 只影响画像真实度（实测 4.12.0 / 4.20.0 / 5.0.0 / 5.8.3 都返回 24 条）。
// CLI 三段式 WorkBuddy UA 会拿到精简目录（flash 输出 128K、无 supportedEfforts）；
// 官方 IDE 头 `CodeBuddyIDE/4.12.0 CodeBuddy/4.12.0` 才返回完整能力
// （flash：393216 + low/high/max）。
// 版本号需随上游 IDE 发版跟进：UAn 版本过旧时该端点可能同样返回精简目录。
// codeBuddyIDEUA /v3/config 要求能解析出 CodeBuddy 版本号的 UA（跟随 CN IDE 4.12.4）。
const codeBuddyIDEUA = "CodeBuddyIDE/4.12.4 CodeBuddy/4.12.4"

// codeBuddyCLIUA CLI 三段式 UA（跟随 npm @tencent-ai/codebuddy-code 2.191.3）。
// 该常量仅用于 global 侧第二路探测；CN 侧仍走 codeBuddyIDEUA 单路。
const codeBuddyCLIUA = "CLI/2.191.3 CodeBuddy/2.191.3"

// FetchModels 调上游动态模型接口（CN 侧；global 账号见 global_models.go 家族）。
//
// 先取 /v3/config，再用企业目录补缺。首路明确拒绝时不启动第二次请求。
// 404、网络错误或解析失败仍可降级，合并时保留 v3 的同名模型字段。
func (c *Client) FetchModels(a *auth.Auth) ([]ModelInfo, error) {
	var v3, enterprise probeResult
	v3.infos, v3.err = c.fetchV3Models(a)
	if MaintenanceStopped(v3.err) || IsAuthRejected(v3.err) {
		return nil, v3.err
	}
	enterprise.infos, enterprise.err = c.fetchEnterpriseModels(a)
	if enterprise.err != nil && v3.err != nil {
		return nil, enterprise.err // 两路全失败：返回企业端点错误（既有调用方语义零漂移）
	}
	if v3.err != nil {
		// /v3 失败降级：不拖累企业端点结果（降级仅企业端点 + warn）。
		c.degradedWarnOnce("fetch-models/v3", "WARN: [upstream] fetch models: v3/config probe failed (degraded to enterprise endpoint): %v", v3.err)
	}
	if enterprise.err != nil {
		c.degradedWarnOnce("fetch-models/enterprise", "WARN: [upstream] fetch models: enterprise endpoint failed (v3/config only): %v", enterprise.err)
	}
	out := mergeModelInfos(v3.infos, enterprise.infos)
	if len(out) == 0 {
		return nil, fmt.Errorf("models api returned empty list")
	}
	c.storeModelRates(a.Realm(), out)
	c.storeModelMaxOut(a.Realm(), out)
	// 刷新 effort 能力缓存（供请求体降级；无 supportedEfforts 的模型不入桶）。
	// 空桶时跳过写：避免「某探测无档位数据」清掉既有桶。
	cache := make(map[string][]string, len(out))
	defCache := make(map[string]string, len(out))
	for _, mi := range out {
		if len(mi.Efforts) > 0 {
			cache[mi.ID] = mi.Efforts
		}
		if mi.DefaultEffort != "" {
			defCache[mi.ID] = mi.DefaultEffort
		}
	}
	if len(cache) == 0 && len(defCache) == 0 {
		return out, nil
	}
	// 按探测账号的 realm 写入对应桶：CN 探测只进 cn 桶，global 同模型名不被污染（C-2）。
	c.storeEfforts(a.Realm(), cache, defCache)
	return out, nil
}

// mergeModelInfos 合并两路模型目录：primary 为主（同 id 以 primary 条目为准——
// credits 等字段以主端点为权威），secondary 只补 primary 缺失的 id。
// 去重 key = 模型 id；输出顺序 = primary 原序在前、secondary 补充项（secondary 原序）
// 在后——稳定输出，不依赖 map 迭代序。
func mergeModelInfos(primary, secondary []ModelInfo) []ModelInfo {
	if len(secondary) == 0 {
		return primary
	}
	seen := make(map[string]bool, len(primary)+len(secondary))
	out := make([]ModelInfo, 0, len(primary)+len(secondary))
	for _, mi := range primary {
		if mi.ID == "" || seen[mi.ID] {
			continue
		}
		seen[mi.ID] = true
		out = append(out, mi)
	}
	for _, mi := range secondary {
		if mi.ID == "" || seen[mi.ID] {
			continue
		}
		seen[mi.ID] = true
		out = append(out, mi)
	}
	return out
}

// fetchEnterpriseModels 单路探测企业模型端点（/console/enterprises/personal/models）。
// 解析口径：agents[cli].models 过滤 + nonChatModel 剔除 + disabled 剔除。
func (c *Client) fetchEnterpriseModels(a *auth.Auth) ([]ModelInfo, error) {
	// 局部变量名避开 url（本包已 import net/url，同名会造成阅读混淆）。
	endpoint := c.chatBase(a) + "/console/enterprises/personal/models"
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.CommonHeaders(req, a) // 复用共享请求头（Origin/Referer/UA/Accept/Content-Type）
	// AccessToken 加锁快照（见 auth.AccessTokenValue：keepalive 刷新在 a.mu 内改写）。
	req.Header.Set("Authorization", "Bearer "+a.AccessTokenValue())
	raw, err := c.readMaintenance(a, req, 1<<20, false)
	if err != nil {
		return nil, err
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Models []dynModelEntry `json:"models"`
			Agents []struct {
				Name   string   `json:"name"`
				Models []string `json:"models"`
			} `json:"agents"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("models parse: %w", err)
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("models api code=%d", env.Code)
	}
	var cliIDs []string
	for _, ag := range env.Data.Agents {
		if ag.Name == "cli" {
			cliIDs = ag.Models
			break
		}
	}
	if len(cliIDs) == 0 {
		return nil, fmt.Errorf("no cli agent models found")
	}
	// dynMap 收集模型字段；nonChatModel 过滤在写入 dynMap 前执行，
	// 确保非对话条目（nes-/completion-/codewise- 前缀、maxOutputTokens≤256、
	// tags 含 text-to-image）根本不进返回列表（来源：harness buddy.ts:547-555）。
	dynMap := make(map[string]dynModelEntry, len(env.Data.Models))
	for _, m := range env.Data.Models {
		if nonChatModel(m.ID, m.MaxOutputTokens, m.Tags) {
			continue
		}
		dynMap[m.ID] = m
	}
	out := make([]ModelInfo, 0, len(cliIDs))
	for _, id := range cliIDs {
		if m, ok := dynMap[id]; ok && !m.Disabled {
			out = append(out, m.modelInfo())
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("models api returned empty list")
	}
	return out, nil
}

// fetchV3Models 单路探测 /v3/config（IDE UA 完整能力版，见 codeBuddyIDEUA）。
// v3 面取全量 models（不按 agents[cli] 过滤，与 global 探测口径一致），按同一
// nonChatModel 规则剔除非对话条目（selected 会选模型报 code=11102）。
// 失败返回错误（调用方降级为仅企业端点）。
func (c *Client) fetchV3Models(a *auth.Auth) ([]ModelInfo, error) {
	// 目录探测仍用 codeBuddyIDEUA（CodeBuddyIDE/4.12.0）。
	//
	// 试过改用 desktop UA 与 chat 统一身份，实测代价不可接受：CN 桌面端目录返回
	// 62 条原始模型，比 IDE 目录多出 gpt-6-astra / gemini-3.8-flash / grok-4.7 /
	// auto-chat 等 **CN 基址根本不存在的模型**（调用直接 400 model_unavailable），
	// 列表会从 22 条干净目录膨胀到 51 条、其中约 8 条是死条目。
	// 权衡后保留 IDE 探测：该端点 1 小时才拉一次，多一种身份的暴露面远小于
	// "模型列表里塞一半打不通的模型"。若上游开始按账号做 UA 一致性校验，再评估。
	byID, err := c.fetchV3ConfigModelMap(a, c.modelsProbeUA(a))
	if err != nil {
		return nil, err
	}
	out := make([]ModelInfo, 0, len(byID))
	for _, mi := range byID {
		if nonChatModel(mi.ID, mi.MaxTokens, mi.Tags) {
			continue
		}
		out = append(out, mi)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("v3/config returned empty models")
	}
	return out, nil
}

// v3ModelPromotion /v3/config data.modelPromotions 单条优惠定义（2026-09-23 实测
// 7 条：deepseek 系错峰五折、glm-5.2 夜间五折、hy3 与 hy4-preview-f 限时免费）。
// discount 只在部分条目上存在：有 factor 的可算生效价；「错峰使用」类只有时段
// 文案（factor 藏在 hover 文本里，无机器可读值），仅透出标签与说明。
type v3ModelPromotion struct {
	Enabled  bool     `json:"enabled"`
	Priority int      `json:"priority"`
	ModelIDs []string `json:"modelIds"`
	Badge    *struct {
		Label string `json:"label"`
	} `json:"badge"`
	Discount *struct {
		DiscountedCredits string  `json:"discountedCredits"`
		Factor            float64 `json:"factor"`
	} `json:"discount"`
	Hover *struct {
		TextZh string `json:"textZh"`
	} `json:"hover"`
	Schedule *struct {
		Daily []struct {
			Start string `json:"start"` // "23:00"
			End   string `json:"end"`   // "7:50"（可跨午夜）
		} `json:"daily"`
		Timezone   string `json:"timezone"`  // 实测恒 Asia/Shanghai
		ValidFrom  string `json:"validFrom"` // RFC3339，可缺省
		ValidUntil string `json:"validUntil"`
	} `json:"schedule"`
}

// promoZone 优惠时区：上游恒 Asia/Shanghai（UTC+8 无夏令时），用 FixedZone 免依赖
// 系统 tzdata（Windows 无 IANA 库时 LoadLocation 会失败）。
var promoZone = time.FixedZone("CST", 8*3600)

// promoClock 解析 "HH:MM" 为当日分钟数；坏值返回 (-1, false)。
func promoClock(hhmm string) (int, bool) {
	parts := strings.Split(hhmm, ":")
	if len(parts) != 2 {
		return -1, false
	}
	h, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	m, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || h < 0 || h > 24 || m < 0 || m > 59 {
		return -1, false
	}
	return h*60 + m, true
}

// promoActive 评估优惠在 now 是否生效：enabled + validFrom/validUntil 内 + 落在
// 任一 daily 窗口（支持跨午夜，如 23:00→7:50）。schedule 为 nil 视为全天生效。
func promoActive(p *v3ModelPromotion, now time.Time) bool {
	if !p.Enabled {
		return false
	}
	if sc := p.Schedule; sc != nil {
		if sc.ValidFrom != "" {
			from, err := time.Parse(time.RFC3339, sc.ValidFrom)
			if err == nil && now.Before(from) {
				return false
			}
		}
		if sc.ValidUntil != "" {
			until, err := time.Parse(time.RFC3339, sc.ValidUntil)
			if err == nil && !now.Before(until) {
				return false
			}
		}
		if len(sc.Daily) > 0 {
			cur := now.Hour()*60 + now.Minute()
			inWindow := false
			for _, w := range sc.Daily {
				st, ok1 := promoClock(w.Start)
				ed, ok2 := promoClock(w.End)
				if !ok1 || !ok2 {
					continue
				}
				if st <= ed {
					if cur >= st && cur < ed {
						inWindow = true
						break
					}
				} else if cur >= st || cur < ed { // 跨午夜（23:00→7:50）
					inWindow = true
					break
				}
			}
			if !inWindow {
				return false
			}
		}
	}
	return true
}

// applyModelPromotions 把当前生效的优惠挂到目录条目：同模型多条命中取 priority
// 最高（实测 glm-5.2 白天 badge-only(50) 与夜间五折(100) 靠 priority+daily 双轨
// 切换）。无 discount 对象的条目也挂标签/说明（错峰类），PromoFactor 留 nil。
func applyModelPromotions(out map[string]ModelInfo, promos []v3ModelPromotion) {
	if len(promos) == 0 || len(out) == 0 {
		return
	}
	now := time.Now().In(promoZone)
	type cand struct {
		prio int
		p    *v3ModelPromotion
	}
	best := map[string]cand{}
	for i := range promos {
		p := &promos[i]
		if !promoActive(p, now) {
			continue
		}
		for _, id := range p.ModelIDs {
			if _, ok := out[id]; !ok {
				continue // 目录外模型（如同名 global 变体）不挂
			}
			if b, seen := best[id]; !seen || p.Priority > b.prio {
				best[id] = cand{prio: p.Priority, p: p}
			}
		}
	}
	for id, c := range best {
		mi := out[id]
		if c.p.Badge != nil {
			mi.PromoLabel = c.p.Badge.Label
		}
		if c.p.Hover != nil {
			mi.PromoNote = c.p.Hover.TextZh
		}
		if c.p.Discount != nil {
			f := c.p.Discount.Factor
			mi.PromoFactor = &f
			mi.PromoCredits = c.p.Discount.DiscountedCredits
		}
		out[id] = mi
	}
}

// storeEfforts 按 realm 写入 effort 能力缓存桶（efforts + defaultEfforts），并发安全。
// 供 CN FetchModels 与 global 探测共用：拉取到的模型档位落桶后，出站请求体
// normalizeReasoningEffort 才能按域降级。efforts 与 defs 均空时删除该 realm 桶
// （等价「该域无可降级档位」）。调用方负责在「无新数据」时跳过写。
func (c *Client) storeEfforts(realm string, efforts map[string][]string, defs map[string]string) {
	c.effortsMu.Lock()
	defer c.effortsMu.Unlock()
	if c.efforts == nil {
		c.efforts = make(map[string]map[string][]string)
	}
	if c.defaultEfforts == nil {
		c.defaultEfforts = make(map[string]map[string]string)
	}
	k := realmKey(realm)
	if len(efforts) == 0 && len(defs) == 0 {
		delete(c.efforts, k)
		delete(c.defaultEfforts, k)
		return
	}
	c.efforts[k] = efforts
	c.defaultEfforts[k] = defs
}

// normalizeModelRate 把上游倍率原文规范化为可比较的数值键。
// 兼容 "x0.05" / "x0.05 credits" / "0.50x" 等形态；无法数值化时保留去除
// credits 后缀与空白后的原文，避免编造倍率。
func normalizeModelRate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(s), "credits") {
		s = strings.TrimSpace(s[:len(s)-len("credits")])
	}
	if strings.HasPrefix(strings.ToLower(s), "x") {
		s = strings.TrimSpace(s[1:])
	} else if strings.HasSuffix(strings.ToLower(s), "x") {
		s = strings.TrimSpace(s[:len(s)-1])
	}
	if s == "" {
		return ""
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// effectiveModelRate 返回模型当前生效倍率：有机器可读优惠时取折扣价，
// 否则取牌价；两者均缺省时为空。
func effectiveModelRate(mi ModelInfo) string {
	if mi.PromoFactor != nil && strings.TrimSpace(mi.PromoCredits) != "" {
		return normalizeModelRate(mi.PromoCredits)
	}
	return normalizeModelRate(mi.Credits)
}

type v3ModelTier struct {
	Enabled    bool     `json:"enabled"`
	Priority   int      `json:"priority"`
	ModelIDs   []string `json:"modelIds"`
	AccessMode string   `json:"accessMode"`
	Badge      *struct {
		Label string `json:"label"`
	} `json:"badge"`
}

var proOnlyFallback = []string{"primary-model"}

// applyModelTiers 给受限模型挂付费层级文案与 AccessMode=exclusive 门控标记（同模型取高优先级）。
func applyModelTiers(out map[string]ModelInfo, tiers []v3ModelTier) {
	if len(out) == 0 {
		return
	}
	best := map[string]int{}
	for _, t := range tiers {
		if !t.Enabled || t.Badge == nil || strings.TrimSpace(t.Badge.Label) == "" {
			continue
		}
		for _, id := range t.ModelIDs {
			mi, ok := out[id]
			if !ok {
				continue
			}
			if p, seen := best[id]; seen && p >= t.Priority {
				continue
			}
			best[id] = t.Priority
			mi.Tier = t.Badge.Label
			if strings.EqualFold(strings.TrimSpace(t.AccessMode), "exclusive") {
				mi.Exclusive = true
			}
			out[id] = mi
		}
	}
	for _, id := range proOnlyFallback {
		if mi, ok := out[id]; ok && mi.Tier == "" {
			mi.Tier = "Pro Only"
			mi.Exclusive = true
			out[id] = mi
		}
	}
}

// storeModelRates 按 realm 整体替换模型倍率快照。目录成功刷新但没有可解析
// 倍率时写入空桶，使旧倍率不会继续冒充当前价。
func (c *Client) storeModelRates(realm string, infos []ModelInfo) {
	rates := make(map[string]string, len(infos))
	excl := make(map[string]bool)
	for _, mi := range infos {
		if mi.ID == "" {
			continue
		}
		if mi.Exclusive {
			excl[mi.ID] = true
		}
		if rate := effectiveModelRate(mi); rate != "" {
			rates[mi.ID] = rate
		}
	}
	c.effortsMu.Lock()
	defer c.effortsMu.Unlock()
	if c.modelRates == nil {
		c.modelRates = make(map[string]map[string]string)
	}
	if c.exclusive == nil {
		c.exclusive = make(map[string]map[string]bool)
	}
	c.modelRates[realmKey(realm)] = rates
	c.exclusive[realmKey(realm)] = excl
}

// ModelExclusive 报告 (域, 模型) 是否为免费号不可调用的 exclusive 模型；未知返回 false。
func (c *Client) ModelExclusive(realm, model string) bool {
	if c == nil || model == "" {
		return false
	}
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	return c.exclusive[realmKey(realm)][model]
}

// NotePaidUser 记录账号是否为付费号（仅在收到明确的 IsPaidUser 字段时调用）。
func (c *Client) NotePaidUser(uid string, paid bool) {
	if c == nil || uid == "" {
		return
	}
	c.paidMu.Lock()
	defer c.paidMu.Unlock()
	if c.paidByUID == nil {
		c.paidByUID = make(map[string]bool)
	}
	c.paidByUID[uid] = paid
}

// PaidUser 返回观测过的付费状态；第二个返回值 known=false 表示未知（不等同免费）。
func (c *Client) PaidUser(uid string) (paid, known bool) {
	if c == nil {
		return false, false
	}
	c.paidMu.RLock()
	defer c.paidMu.RUnlock()
	paid, known = c.paidByUID[uid]
	return paid, known
}

// storeModelMaxOut 按 realm 整体替换模型输出上限快照（maxOutputTokens）。
func (c *Client) storeModelMaxOut(realm string, infos []ModelInfo) {
	m := make(map[string]int64, len(infos))
	for _, mi := range infos {
		if mi.ID != "" && mi.MaxTokens > 0 {
			m[mi.ID] = mi.MaxTokens
		}
	}
	c.effortsMu.Lock()
	defer c.effortsMu.Unlock()
	if c.modelMaxOut == nil {
		c.modelMaxOut = make(map[string]map[string]int64)
	}
	c.modelMaxOut[realmKey(realm)] = m
}

// StoreModelMaxOutForTest 跨包测试钩子：直接写入某域的模型输出上限快照。
func (c *Client) StoreModelMaxOutForTest(realm string, maxOut map[string]int64) {
	infos := make([]ModelInfo, 0, len(maxOut))
	for id, n := range maxOut {
		infos = append(infos, ModelInfo{ID: id, MaxTokens: n})
	}
	c.storeModelMaxOut(realm, infos)
}

func (c *Client) modelMaxOutSnapshot(realm string) map[string]int64 {
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	bucket := c.modelMaxOut[realmKey(realm)]
	if len(bucket) == 0 {
		return nil
	}
	cp := make(map[string]int64, len(bucket))
	for k, v := range bucket {
		cp[k] = v
	}
	return cp
}

// ModelRate 返回最近成功刷新的指定域模型生效倍率；未知返回空串。
func (c *Client) ModelRate(realm, model string) string {
	if c == nil || model == "" {
		return ""
	}
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	return c.modelRates[realmKey(realm)][model]
}

// GlobalEffortSnapshot 导出 global 域 effort 能力缓存（探测下发 ∪ 静态兜底合并后的桶），
// 供 /v1/models 输出 reasoning_supported_efforts / reasoning_default_effort。
// 返回副本；桶未填充（无 global 账号或从未探测）→ nil（调用方回落静态兜底表）。
func (c *Client) GlobalEffortSnapshot() (efforts map[string][]string, defaults map[string]string) {
	return c.effortsSnapshot("global"), c.defaultEffortsSnapshot("global")
}

// v3ConfigDomain /v3/config 的 X-Domain：优先账号落盘 domain，否则 chatBase host。
func v3ConfigDomain(a *auth.Auth, chatBase string) string {
	if a != nil {
		// Domain 加锁快照（见 auth.DomainValue：keepalive 刷新在 a.mu 内改写）。
		if d := strings.TrimSpace(a.DomainValue()); d != "" {
			d = strings.TrimPrefix(d, "https://")
			d = strings.TrimPrefix(d, "http://")
			return strings.TrimSuffix(d, "/")
		}
	}
	if u, err := url.Parse(chatBase); err == nil && u.Host != "" {
		return u.Host
	}
	return "copilot.tencent.com"
}

// fetchV3ConfigModelMap 拉官方 IDE 配置目录，按模型 id 建能力表。
// 该端点对 UA 敏感：必须带 CodeBuddy/CodeBuddyIDE 版本，否则 400 code=12403。
// ua 为该次请求的 User-Agent；空串等价 codeBuddyIDEUA。该端点对 UA 的**产品前缀**
// 敏感（WorkBuddy/、CodeBuddyIDE/、CLI/ 三族各下发不同目录），但**版本号不影响结果**
// （实测 4.12.0 与 5.8.3 同为 24 条，CLI 2.63.2 与 2.171.0 同为 35 条）。
// 因此版本段可以安全跟随官方发版更新，只影响"客户端画像"的真实度。
func (c *Client) fetchV3ConfigModelMap(a *auth.Auth, ua string) (map[string]ModelInfo, error) {
	req, err := http.NewRequest(http.MethodGet, c.chatBase(a)+"/v3/config", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	// AccessToken 加锁快照（同 fetchEnterpriseModels）。
	req.Header.Set("Authorization", "Bearer "+a.AccessTokenValue())
	if a != nil && a.UID != "" {
		req.Header.Set("X-User-Id", a.UID)
	}
	req.Header.Set("X-Domain", v3ConfigDomain(a, c.chatBase(a)))
	req.Header.Set("X-Product", "SaaS")
	if ua == "" {
		ua = codeBuddyIDEUA
	}
	req.Header.Set("User-Agent", ua)
	c.injectClientIdentityHeaders(req, a)
	raw, err := c.readMaintenance(a, req, 2<<20, false)
	if err != nil {
		return nil, err
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Models []dynModelEntry `json:"models"`
			// 试用模型横幅：上游把「N 天免费试用」的模型放在这里，**不在 data.models 里**。
			// 实测 global 侧 hy4-preview-f 只出现在此（modelId=hy4-preview-f、
			// targetModelId=hy4-preview、trialDays=14），纯 data.models 解析会漏掉它。
			ProductFeaturesConfig struct {
				ModelTrialBanner struct {
					Banners []struct {
						ModelID       string `json:"modelId"`
						TargetModelID string `json:"targetModelId"`
					} `json:"banners"`
				} `json:"ModelTrialBanner"`
			} `json:"productFeaturesConfig"`
			ModelPromotions []v3ModelPromotion `json:"modelPromotions"`
			ModelTiers      []v3ModelTier      `json:"modelTiers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("v3/config parse: %w", err)
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("v3/config code=%d", env.Code)
	}
	out := make(map[string]ModelInfo, len(env.Data.Models))
	for _, m := range env.Data.Models {
		if strings.TrimSpace(m.ID) == "" {
			continue
		}
		out[m.ID] = m.modelInfo()
	}
	// 补入试用横幅模型（ModelTrialBanner）：上游把「N 天免费试用」的模型只放在这里，
	// data.models 里没有，故纯目录解析会漏（实测 global 侧 hy4-preview-f 即如此，
	// 但该模型**实际可调用**）。
	//
	// 元数据口径：能力字段（context/maxTokens/efforts/reasoning 等）从 targetModelId
	// 的既有条目继承——试用版与其转正目标是同族模型，能力应当一致；
	// 但 **Credits 与 Tags 显式清空**——它们描述的是"转正后"的计费与营销信息
	// （如 hy4-preview 的 x0.29 与 badge），用在免费试用版上会误导下游展示。
	//
	// firstUseTimeKey / trialDays 属**账号级**试用状态，不透出给下游。
	for _, b := range env.Data.ProductFeaturesConfig.ModelTrialBanner.Banners {
		id := strings.TrimSpace(b.ModelID)
		if id == "" {
			continue
		}
		if _, exists := out[id]; exists {
			continue
		}
		mi := ModelInfo{ID: id}
		if tgt := strings.TrimSpace(b.TargetModelID); tgt != "" {
			if base, ok := out[tgt]; ok {
				mi = base
				mi.ID = id
			}
		}
		mi.Credits = ""
		mi.Tags = nil
		out[id] = mi
	}
	// 挂当前生效的限时优惠（modelPromotions）：Credits 字段是**牌价**（转正后基准
	// 倍率，如 hy4-preview-f 的 x0.29），而 WorkBuddy 客户端显示的是生效价（试用/
	// 折扣窗口内 factor 打折）——面板据此展示「生效价 + 标签 + 牌价」。
	applyModelPromotions(out, env.Data.ModelPromotions)
	applyModelTiers(out, env.Data.ModelTiers)

	if len(out) == 0 {
		return nil, fmt.Errorf("v3/config returned empty models")
	}
	return out, nil
}

// UserResource 查询账号积分余额与总额度（所有套餐聚合）。remain 负值钳 0；
// total 取与 remain 同源的额度字段（CycleCapacitySize 优先，无周期额度退
// CapacitySize），上游缺 size 的套餐按 remain 兜底，保证百分比不超 100%。
// CreditPackage 单个积分包的构成明细（面板「积分构成」用）。
//
// 两个账号即使任务完成度完全一致，余额也可能相差上千——差别藏在包的**面额与
// 来源**里（「国内运营裂变包」「拉新权益包」按次发放，面额 6~1500 不等）。
// 只看聚合值看不出这件事，所以把逐包明细暴露出来。
type CreditPackage struct {
	Name   string `json:"name"`
	Remain int64  `json:"remain"`
	Used   int64  `json:"used"`
	Size   int64  `json:"size"`
	// EndTime 该包的失效时刻：优先 DeductionEndTime（可抵扣窗口结束，真「用不完
	// 就没了」），缺失依次回落 ExpiredTime / PackageEndTime / CycleEndTime（周期
	// 边界，仅兜底）。RFC3339 或上游墙钟字符串，前端取日期部分展示。
	EndTime string `json:"end_time,omitempty"`
	// ExpiresAt 与 EndTime 同源的 Unix 毫秒时间戳，供面板按精确剩余天数聚合。
	ExpiresAt int64 `json:"expires_at,omitempty"`
	// CreatedAt 发放时刻，RFC3339。**这是区分「首登赠送」与「活动奖励」的唯一依据**：
	// 两类包的 PackageName 与 PackageCode 完全相同（例如都是「国内运营裂变包」+
	// TCACA_code_007_*），只看名字无法区分，只有时间能说明它是不是账号首次授权那刻发的。
	CreatedAt string `json:"created_at,omitempty"`
	// PackageCode / SubProductCode 上游的包类型标识。同 Name 不同 Code 的包可能
	// 是不同来源；同 Code 不同面额则是同来源分批发放（首登 1500 与活动 300 即如此）。
	PackageCode    string `json:"package_code,omitempty"`
	SubProductCode string `json:"sub_product_code,omitempty"`
	SubProductName string `json:"sub_product_name,omitempty"`
	// Cycle 为 true 表示按周期发放的包（读 Cycle* 字段），否则读 Capacity*。
	Cycle bool `json:"cycle,omitempty"`
}

// ExpiryBucket 单个自然日到期的积分合计（按真实失效时刻 DeductionEndTime 聚合）。
// 面板首页「积分到期提醒」快照与「检查」（逐包明细）共用同一口径：
//   - Date 为该日（UTC+8，YYYY-MM-DD），前端按这个日期分组展示；
//   - ExpireAt 是该日最早一批的精确时刻，供「最早到期优先」选号路由使用；
//   - Remain 是该日所有正余额包的剩余量之和。
type ExpiryBucket struct {
	Date     string    `json:"date"`
	ExpireAt time.Time `json:"expires_at,omitempty"`
	Remain   int64     `json:"remain"`
}

// packageEffectiveEnd 返回套餐的真实失效时刻：DeductionEndTime（可抵扣窗口结束，
// epoch 毫秒）优先，缺失依次回落 ExpiredTime / PackageEndTime / CycleEndTime。
// 与 CreditPackages 的字段优先级必须一致——快照与逐包明细两条路径口径分叉过一次
// （快照把体验版的周期重置日 10-31 当成到期日，实际 DeductionEndTime 在 2035 年）。
func packageEffectiveEnd(deductionEndMS int64, expired, packageEnd, cycleEnd string) (time.Time, bool) {
	if deductionEndMS > 0 {
		return time.UnixMilli(deductionEndMS).In(softRateResetLoc), true
	}
	for _, raw := range []string{expired, packageEnd, cycleEnd} {
		if t, ok := parsePackageEndTime(raw); ok {
			return t, true
		}
	}
	return time.Time{}, false
}

// CreditPackages 返回账号当前的逐包构成。remain/size 为各包求和。
//
// 字段选择与 UserResourceDetailed 的聚合口径一致：CycleCapacitySize > 0 时按
// 周期字段算，否则按 Capacity 字段算——两条路径不能混，否则同一个包会被算两次。
func (c *Client) CreditPackages(a *auth.Auth) ([]CreditPackage, int64, int64, error) {
	now := time.Now()
	if a != nil && !a.IsEnterprise() && c.globalOn(a) {
		if packs, left, total, err := c.globalCreditPackages(a, now); err == nil {
			return packs, left, total, nil
		} else if MaintenanceStopped(err) || IsAuthRejected(err) {
			return nil, 0, 0, err
		}
	}
	body := map[string]any{
		"PageNumber":               1,
		"PageSize":                 100,
		"ProductCode":              "p_tcaca",
		"Status":                   []int{0, 3},
		"PackageEndTimeRangeBegin": now.Format(packageEndLayout),
		"PackageEndTimeRangeEnd":   now.Add(365 * 101 * 24 * time.Hour).Format(packageEndLayout),
	}
	data, err := c.billingMeterJSON(a, c.billingMeterPaths(a), http.MethodPost, body)
	if err != nil {
		return nil, 0, 0, err
	}
	if a != nil && a.Realm() == "cn" && !a.IsEnterprise() {
		return c.cnCreditPackages(a, data, now)
	}
	return decodeCreditPackages(data)
}

func decodeCreditPackages(data json.RawMessage) ([]CreditPackage, int64, int64, error) {
	// 注意层级：doJSON 已经解过 apiEnvelope 并返回 env.Data，所以这里从
	// Response 开始解析——**不能**再套一层 Code/Data，否则 Accounts 恒为空，
	// 表现为「每个号都 0 个包」（实测踩过）。
	var resp struct {
		Response struct {
			Data struct {
				Accounts []struct {
					PackageName string `json:"PackageName"`
					resourceAmounts
					// 到期时间字段名在上游存在三种口径：ExpiredTime / PackageEndTime
					// 在 CN/global 实测字段全集里均恒 miss（见 UserResourceDetailed
					// 处注释），真实下发的是 CycleEndTime——三者都读，谁有值用谁。
					ExpiredTime    string `json:"ExpiredTime"`
					PackageEndTime string `json:"PackageEndTime"`
					CycleEndTime   string `json:"CycleEndTime"`
					// DeductionEndTime 可抵扣窗口结束（epoch 毫秒）——「这个包什么时候
					// 不能再花」的真失效时刻。CycleEndTime 是周期边界（额度重置点），
					// 两者语义不同：判「用不完就没了」以本字段为准，CycleEndTime 兜底
					//（OkRoromori 分支实测结论：请求参数叫 PackageEndTimeRange*，但
					// 响应里 ExpiredTime 恒空，真正的失效时刻只有这里下发）。
					DeductionEndTime int64 `json:"DeductionEndTime"`
					// 发放时刻（epoch 毫秒）。
					CreateTime     int64  `json:"CreateTime"`
					PackageCode    string `json:"PackageCode"`
					SubProductCode string `json:"SubProductCode"`
					SubProductName string `json:"SubProductName"`
					CapacityUnit   string `json:"CapacityUnit"`
				} `json:"Accounts"`
			} `json:"Data"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, 0, 0, fmt.Errorf("packages parse: %w", err)
	}
	packs := resp.Response.Data.Accounts
	if packs == nil {
		return nil, 0, 0, errors.New("missing resource accounts")
	}
	out := make([]CreditPackage, 0, len(packs))
	var sumRemain, sumSize int64
	for _, p := range packs {
		if !isCreditUnit(p.CapacityUnit) {
			continue
		}
		cp := CreditPackage{
			Name:           p.PackageName,
			PackageCode:    p.PackageCode,
			SubProductCode: p.SubProductCode,
			SubProductName: p.SubProductName,
		}
		// EndTime 先给一个可读回落值（解析失败时前端仍可按字符串取日期）；
		// 真实失效时刻统一由 packageEffectiveEnd 判定，与快照路径同口径。
		switch {
		case p.ExpiredTime != "":
			cp.EndTime = p.ExpiredTime
		case p.PackageEndTime != "":
			cp.EndTime = p.PackageEndTime
		case p.CycleEndTime != "":
			cp.EndTime = p.CycleEndTime
		}
		if end, ok := packageEffectiveEnd(p.DeductionEndTime, p.ExpiredTime, p.PackageEndTime, p.CycleEndTime); ok {
			cp.EndTime = end.Format(time.RFC3339)
			cp.ExpiresAt = end.UnixMilli()
		}
		// CreateTime 是 epoch 毫秒；0 表示上游没给，留空而不是伪造 1970。
		if p.CreateTime > 0 {
			cp.CreatedAt = time.UnixMilli(p.CreateTime).Format(time.RFC3339)
		}
		amounts, ok := p.confirmedAmounts()
		if !ok {
			return nil, 0, 0, errors.New("missing package balance")
		}
		cp.Cycle = p.CycleCapacitySize > 0
		cp.Remain, cp.Used, cp.Size = packageRemainUsed(amounts)
		sumRemain += cp.Remain
		sumSize += cp.Size
		out = append(out, cp)
	}
	// 面额降序：大包一眼可见，正是差异最可能出现的地方。
	sort.SliceStable(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	return out, sumRemain, sumSize, nil
}

func (c *Client) UserResource(a *auth.Auth) (remain, total int64, err error) {
	remain, total, _, err = c.UserResourceDetailed(a, 0)
	return remain, total, err
}

// packageEndLayout 上游套餐到期时间的墙钟格式（UTC+8，与 softRateResetLoc 同口径）。
const packageEndLayout = "2006-01-02 15:04:05"

// parsePackageEndTime 统一解析上游套餐到期时间。空值、格式异常返回 false，
// 调用方据此保守地不把该包计入最早到期路由。
func parsePackageEndTime(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(packageEndLayout, raw, softRateResetLoc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// UserResourceDetailed 在 UserResource 基础上额外返回「快过期」积分子集：
// soon > 0 且套餐 CycleEndTime 解析成功且到期时刻 ≤ now+soon 的余额计入 expiring
// （pool 据此优先消耗，避免官方活动赠送的奖励积分到期作废）；soon ≤ 0 时 expiring
// 恒 0（禁用分桶，行为与引入前一致）。expiring 是 remain 的一部分。
//
// 到期时间判据是 CycleEndTime（上游实测：CN/global 两域字段全集均无 PackageEndTime，
// 旧判据恒 miss 致 expiring 恒 0；CycleEndTime 是上游真实下发的到期时刻——
// global Bonus Pack 14 天赠送积分的到期时间即此字段）。解析失败/缺失的套餐保守
// 不计入 expiring（不误标为快过期而插队）。
// 单套餐取数统一调 packageRemainUsed（与 CreditPackages 同一事实来源，含 remain
// 钳 [0,size] 与 used 修正；消除双份逻辑漂移——旧中间 switch 只钳负值，上游脏数据
// CycleRemain>Size 时会高估）。
func (c *Client) UserResourceDetailed(a *auth.Auth, soon time.Duration) (remain, total, expiring int64, err error) {
	remain, total, expiring, _, _, err = c.UserResourceDetailedWithExpiry(a, soon)
	return remain, total, expiring, err
}

// enterpriseUnlimitedRemain / enterpriseUnlimitedTotal 企业版「不限量」在池内的等价表示
// （上游 limitNum == -1；桌面端同判为 unlimited）。
//
// 池内没有"不限"状态位，而 credits 同时参与两处判定——路由权重（credits/maxCredits）与
// credit_floor（余额低于阈值则不接收费模型）——不限量必须两处都"不构成限制"，故剩余量
// 取一个足够大的值；total 记 -1 供面板显示「不限」。total 仅用于展示与快照，
// 不参与任何判定（已核对全仓库引用面）。
const (
	enterpriseUnlimitedRemain int64 = 1 << 40
	enterpriseUnlimitedTotal  int64 = -1
)

// enterpriseResource 查询**企业版账号**的分配额度，并归一到个人口径的
// (remain, total, expiring, earliestAt, earliestRemaining)。
//
// 为什么必须分流：企业额度不在「个人资源包」体系内——/billing/meter/get-user-resource*
// 对 enterpriseId 非空的账号恒返回空 Accounts（实测 code 0 且 Accounts null），
// 面板因此长期显示 0/未知（额度其实是有的）。
//
// 上游口径（实测 2026-10-07，企业号 a6239ec8）：
//
//	POST /v2/billing/meter/get-enterprise-user-usage   （X-Enterprise-Id 由 BillingHeaders 注入）
//	{"credit":812.45,"limitNum":2000,
//	 "cycleStartTime":"2026-09-27 00:00:00","cycleEndTime":"2026-10-26 23:59:59",
//	 "cycleResetTime":"2026-10-27 00:00:00"}
//
// credit = **本周期已用**（与个人口径 CapacityRemain「剩余」语义相反），
// limitNum = **分配给本账号的额度**。故 remain = limitNum - credit、total = limitNum。
// 注意：企业**池**总额度是另一回事，成员账号无权查询（实测所有池端点 403 not_authorized），
// 本函数只反映该账号被分配的额度。
//
// 分桶：企业配额按周期重置、未用完即作废，与个人「奖励积分到期作废」同性质，故把
// cycleEndTime 作为唯一到期批次——周期末企业号会被 prefer_expiring 优先选中（期望行为）。
// limitNum < 0（不限量）无作废语义，不参与分桶。
func (c *Client) enterpriseResource(a *auth.Auth, soon time.Duration) (remain, total, expiring int64, earliestAt time.Time, earliestRemaining int64, err error) {
	// 与个人口径一致：余额是签到后的紧邻调用，偶发 500 值得有界重试。
	var data json.RawMessage
	err = c.retryBillingTransient(func() error {
		var e error
		data, e = c.billingJSON(a, http.MethodPost, "/v2/billing/meter/get-enterprise-user-usage", map[string]any{})
		return e
	})
	if err != nil {
		return 0, 0, 0, time.Time{}, 0, err
	}
	// 兼容上游两套字段命名（桌面端两条解析路径分别读 camelCase 与 snake_case）。
	var resp struct {
		Credit         float64 `json:"credit"`
		LimitNum       *int64  `json:"limitNum"`
		LimitNumSnake  *int64  `json:"limit_num"`
		UsedNum        float64 `json:"used_num"`
		CycleEndTime   string  `json:"cycleEndTime"`
		CycleResetTime string  `json:"cycleResetTime"`
	}
	if uerr := json.Unmarshal(data, &resp); uerr != nil {
		return 0, 0, 0, time.Time{}, 0, fmt.Errorf("enterprise resource parse: %w", uerr)
	}
	if resp.LimitNum == nil && resp.LimitNumSnake == nil {
		return 0, 0, 0, time.Time{}, 0, errors.New("missing enterprise resource limit")
	}
	var limit int64
	if resp.LimitNum != nil {
		limit = *resp.LimitNum
	}
	if limit == 0 && resp.LimitNumSnake != nil {
		limit = *resp.LimitNumSnake
	}
	used := resp.Credit
	if used == 0 && resp.UsedNum != 0 {
		used = resp.UsedNum
	}
	// 不限量：池内无对应状态位，用大剩余量让路由权重与 credit_floor 都不构成限制。
	if limit < 0 {
		return enterpriseUnlimitedRemain, enterpriseUnlimitedTotal, 0, time.Time{}, 0, nil
	}
	// credit 是浮点（如 812.45），池内 credits 是整数：四舍五入到最近整数
	// （向下取整会低报剩余额度，与"额度还有多少"的展示意图相悖）。
	usedInt := int64(used)
	if used-float64(usedInt) >= 0.5 {
		usedInt++
	}
	remain = limit - usedInt
	if remain < 0 {
		remain = 0
	}
	total = limit
	// 周期到期批次：cycleEndTime 优先，缺失回落 cycleResetTime。
	now := time.Now()
	end, ok := parsePackageEndTime(resp.CycleEndTime)
	if !ok {
		end, ok = parsePackageEndTime(resp.CycleResetTime)
	}
	if ok && remain > 0 && end.After(now) {
		earliestAt, earliestRemaining = end, remain
		if soon > 0 && !end.After(now.Add(soon)) {
			expiring = remain
		}
	}
	return remain, total, expiring, earliestAt, earliestRemaining, nil
}

// UserResourceDetailedWithExpiry 在 UserResourceDetailed 基础上返回最早未来到期批次：
// earliestAt 是最早的可用到期时刻，earliestRemaining 是该自然日全部正余额包的剩余量
// 之和（与面板「检查」按日汇总的口径一致）。已过期、剩余为 0、缺少或无法解析到期时间
// 的包都不会成为最早批次；无有效批次时返回零值。
func (c *Client) UserResourceDetailedWithExpiry(a *auth.Auth, soon time.Duration) (remain, total, expiring int64, earliestAt time.Time, earliestRemaining int64, err error) {
	remain, total, expiring, earliestAt, earliestRemaining, _, err = c.UserResourceSnapshot(a, soon)
	return
}

// UserResourceSnapshot 在 UserResourceDetailedWithExpiry 基础上额外返回按自然日聚合的
// 到期批次（buckets）。日期/剩余量口径与面板「检查」（CreditPackages 前端按日汇总）
// 完全一致，首页快照据此可零上游请求渲染出同样的内容。
//
// 关键：到期时刻统一走 packageEffectiveEnd（DeductionEndTime 优先）。此前本函数只读
// CycleEndTime，把「个人体验版」的月度周期重置日（如 2026-10-31）当成了到期日，而它
// 真实的可抵扣窗口到 2034/2035 年——首页快照因此长期错报最近到期时间与数量。
func (c *Client) UserResourceSnapshot(a *auth.Auth, soon time.Duration) (remain, total, expiring int64, earliestAt time.Time, earliestRemaining int64, buckets []ExpiryBucket, err error) {
	// 企业版额度不在「个人资源包」体系内：get-user-resource* 对 enterpriseId 非空账号
	// 恒返回空 Accounts（实测 code 0 且 Accounts null），故分流到企业口径端点。
	if a.IsEnterprise() {
		remain, total, expiring, earliestAt, earliestRemaining, err = c.enterpriseResource(a, soon)
		if err == nil && earliestRemaining > 0 && !earliestAt.IsZero() && earliestAt.After(time.Now()) {
			buckets = []ExpiryBucket{{
				Date:     earliestAt.In(softRateResetLoc).Format("2006-01-02"),
				ExpireAt: earliestAt,
				Remain:   earliestRemaining,
			}}
		}
		c.notifyCredits(a, remain, err)
		return
	}
	if c.globalOn(a) {
		rm, tt, ex, ea, er, bk, gerr := c.globalUserResource(a, soon)
		if gerr == nil {
			return rm, tt, ex, ea, er, bk, nil
		}
		if MaintenanceStopped(gerr) || IsAuthRejected(gerr) {
			err = gerr
			return
		}
		log.Print("WARN: [billing] global summary unavailable, checking resource packages")
	}
	now := time.Now()
	body := map[string]any{
		"PageNumber":               1,
		"PageSize":                 100,
		"ProductCode":              "p_tcaca",
		"Status":                   []int{0, 3},
		"PackageEndTimeRangeBegin": now.Format(packageEndLayout),
		"PackageEndTimeRangeEnd":   now.Add(365 * 101 * 24 * time.Hour).Format(packageEndLayout),
	}
	// 余额查询同样做瞬时错误有界重试（签到后紧接着的 user-resource 偶发 500 会让
	// 该账号错过本次解冻/到期快照更新，只能等下一个刷新周期）。
	var data json.RawMessage
	err = c.retryBillingTransient(func() error {
		var e error
		data, e = c.billingMeterJSON(a, c.billingMeterPaths(a), http.MethodPost, body)
		return e
	})
	if err != nil {
		return 0, 0, 0, time.Time{}, 0, nil, err
	}
	if a.Realm() == "cn" {
		packs, left, capacity, parseErr := c.cnCreditPackages(a, data, now)
		if parseErr != nil {
			return 0, 0, 0, time.Time{}, 0, nil, parseErr
		}
		ex, at, first, bk := creditExpiry(packs, left, now, soon)
		c.notifyCredits(a, left, nil)
		return left, capacity, ex, at, first, bk, nil
	}
	var resp struct {
		Response struct {
			Data struct {
				Accounts []struct {
					PackageName      string `json:"PackageName"`
					CycleEndTime     string `json:"CycleEndTime"` // "2006-01-02 15:04:05"，缺省/空 = 无到期
					ExpiredTime      string `json:"ExpiredTime"`
					PackageEndTime   string `json:"PackageEndTime"`
					DeductionEndTime int64  `json:"DeductionEndTime"` // 可抵扣窗口结束（epoch 毫秒），真失效时刻
					resourceAmounts
					CapacityUnit string `json:"CapacityUnit"`
				} `json:"Accounts"`
			} `json:"Data"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return 0, 0, 0, time.Time{}, 0, nil, fmt.Errorf("resource parse: %w", err)
	}
	if resp.Response.Data.Accounts == nil {
		return 0, 0, 0, time.Time{}, 0, nil, errors.New("missing resource accounts")
	}
	byDate := make(map[string]*ExpiryBucket)
	for _, acct := range resp.Response.Data.Accounts {
		if !isCreditUnit(acct.CapacityUnit) {
			continue
		}
		amounts, confirmed := acct.confirmedAmounts()
		if !confirmed {
			return 0, 0, 0, time.Time{}, 0, nil, errors.New("missing package balance")
		}
		r, _, size := packageRemainUsed(amounts)
		if r < 0 {
			r = 0
		}
		if size < r {
			size = r
		}
		remain += r
		total += size
		if r <= 0 {
			continue
		}
		end, ok := packageEffectiveEnd(acct.DeductionEndTime, acct.ExpiredTime, acct.PackageEndTime, acct.CycleEndTime)
		if !ok || !end.After(now) {
			continue
		}
		if earliestAt.IsZero() || end.Before(earliestAt) {
			earliestAt = end
		}
		// 按自然日（UTC+8）聚合：与 CreditPackages → 前端 end_time.slice(0,10) 同口径。
		day := end.In(softRateResetLoc).Format("2006-01-02")
		b, seen := byDate[day]
		if !seen {
			b = &ExpiryBucket{Date: day, ExpireAt: end}
			byDate[day] = b
		} else if end.Before(b.ExpireAt) {
			b.ExpireAt = end
		}
		b.Remain += r
		// 分桶：仅 soon>0 且确实在窗口内 → expiring。
		if soon > 0 && !end.After(now.Add(soon)) {
			expiring += r
		}
	}
	dates := make([]string, 0, len(byDate))
	for d := range byDate {
		dates = append(dates, d)
	}
	sort.Strings(dates)
	buckets = make([]ExpiryBucket, 0, len(dates))
	for _, d := range dates {
		buckets = append(buckets, *byDate[d])
	}
	// earliestRemaining 是该自然日全部正余额包的合计（不是单个包的剩余量）。
	if len(buckets) > 0 {
		earliestRemaining = buckets[0].Remain
	}
	c.notifyCredits(a, remain, nil)
	return remain, total, expiring, earliestAt, earliestRemaining, buckets, nil
}

// SetCreditObserver 挂载/注销（nil）余额观察者。可在启动后任意时刻调用；
// 观察者必须自身并发安全且快速返回——它在余额查询的调用栈上同步执行。
func (c *Client) SetCreditObserver(fn CreditObserver) {
	if c == nil {
		return
	}
	if fn == nil {
		c.creditObserver.Store(nil)
		return
	}
	c.creditObserver.Store(&fn)
}

// notifyCredits 查询成功（err == nil）后旁路通知观察者。失败不是观测值：
// 网络抖动返回的 0 余额若被留痕，会在下一次成功时造出一条假变动。
func (c *Client) notifyCredits(a *auth.Auth, credits int64, err error) {
	if c == nil || err != nil || a == nil {
		return
	}
	fn := c.creditObserver.Load()
	if fn == nil {
		return
	}
	// 观察者是纯旁路：它 panic 绝不能打断余额刷新/签到这条主流程（调度器 goroutine
	// 里未恢复的 panic 会直接带走整个进程）。与"落盘失败只记日志"同一哲学。
	defer func() {
		if r := recover(); r != nil {
			log.Printf("WARN: [upstream] 余额观察者 panic 已忽略: %v", r)
		}
	}()
	(*fn)(a.UID, credits)
}

// Resource replies may supply remaining directly or only size and used.
// Missing amounts never imply a zero balance. An explicit zero is valid.
type resourceAmounts struct {
	CapacitySize                           int64
	CapacityRemain, CapacityUsed           *int64
	CycleCapacitySize                      int64
	CycleCapacityRemain, CycleCapacityUsed *int64
}

func (r resourceAmounts) confirmedAmounts() (respAccount, bool) {
	size, remaining, used := r.CapacitySize, r.CapacityRemain, r.CapacityUsed
	if r.CycleCapacitySize > 0 {
		size, remaining, used = r.CycleCapacitySize, r.CycleCapacityRemain, r.CycleCapacityUsed
	}
	var left, spent int64
	if used != nil {
		spent = *used
	}
	if remaining != nil {
		left = *remaining
	} else if size > 0 && used != nil && spent >= 0 && spent <= size {
		left = size - spent
	} else {
		return respAccount{}, false
	}
	if r.CycleCapacitySize > 0 {
		return respAccount{CycleCapacitySize: size, CycleCapacityRemain: left, CycleCapacityUsed: spent}, true
	}
	return respAccount{CapacitySize: size, CapacityRemain: left, CapacityUsed: spent}, true
}

type respAccount struct {
	CapacityRemain      int64
	CapacityUsed        int64
	CapacitySize        int64
	CycleCapacityRemain int64
	CycleCapacityUsed   int64
	CycleCapacitySize   int64
}

// packageRemainUsed 聚合单套餐的 remain/used/size（与 CreditPackages/cmd/credit 的
// 历史口径一致，收敛至此作为单一事实来源）。Cycle 期套餐优先：用 CycleCapacity
// 三字段，used 取 CycleUsed 与 size-remain 的较大者；否则回退 Capacity 三字段。
func packageRemainUsed(a respAccount) (remain, used, size int64) {
	if a.CycleCapacitySize > 0 {
		remain = a.CycleCapacityRemain
		size = a.CycleCapacitySize
		if remain < 0 {
			remain = 0
		}
		if remain > size {
			remain = size
		}
		used = size - remain
		if a.CycleCapacityUsed > used {
			used = a.CycleCapacityUsed
			if size >= used {
				remain = size - used
			}
		}
		return remain, used, size
	}
	remain = a.CapacityRemain
	used = a.CapacityUsed
	size = a.CapacitySize
	if used == 0 && size > remain {
		used = size - remain
	}
	return remain, used, size
}

// isCreditUnit 报告资源包容量单位是否属于积分口径（排除 "point" 等资源点包）。
func isCreditUnit(unit string) bool {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "credits", "credit":
		return true
	default:
		return false
	}
}

var errAlreadyCheckedIn = errors.New("already checked in")

// DailyCheckin 执行每日签到。已签到（业务 code 非 0）也返回错误，调用方按 IsAlreadyCheckin 区分。
// global 账号先行查签到活动状态（Active 兼容缺失仅显式 false 拦截；已签返回哨兵 errAlreadyCheckedIn）。
// 偶发上游 5xx（code 10000）做有界重试（见 retryBillingTransient）。
func (c *Client) DailyCheckin(a *auth.Auth) error {
	if c.globalOn(a) {
		st, err := c.GetCheckinActivityStatus(a)
		if err != nil {
			return err
		}
		if !st.Active {
			return &Error{Kind: ErrClient, Msg: "checkin activity inactive"}
		}
		if st.TodayCheckedIn {
			return &Error{
				Kind:        ErrClient,
				Code:        1001,
				Msg:         "code=1001 msg=already checked in",
				businessMsg: "already checked in",
				err:         errAlreadyCheckedIn,
			}
		}
	}
	return c.retryBillingTransient(func() error {
		_, err := c.billingMeterJSON(a, c.checkinMeterPaths(a), http.MethodPost, map[string]any{})
		return err
	})
}

// IsAlreadyCheckin 结构化判定 err 是否表示"今天已签到"（上游幂等拒绝重复签到）。
// 仅命中本地活动状态已签哨兵 errAlreadyCheckedIn，或 Code ∈ {0, 10001, 14001} 且
// businessMsg（空退 Msg）符合句首前缀 + 结尾/标点/了啦边界（排除 "已签到 失败"）。
func IsAlreadyCheckin(err error) bool {
	if StopFollowups(err) {
		return false
	}
	if errors.Is(err, errAlreadyCheckedIn) {
		return true
	}
	var ue *Error
	if !errors.As(err, &ue) || ue.nestedFailure || ue.Status >= 500 {
		return false
	}
	switch ue.Code {
	case 0, 10001, 14001:
	default:
		return false
	}
	msg := strings.TrimSpace(ue.businessMsg)
	if msg == "" {
		msg = strings.TrimSpace(ue.Msg)
	}
	lower := strings.ToLower(msg)
	for _, p := range alreadyCheckinPrefixes {
		if hasCheckinBoundaryPrefix(lower, p) {
			return true
		}
	}
	return false
}

func hasCheckinBoundaryPrefix(s, prefix string) bool {
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	rest := s[len(prefix):]
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return strings.ContainsRune(",.;:!~()，。；：！、～（）了啦", r)
}

func truncate(s string, n int) string {
	return logfmt.Truncate(s, n)
}

// CatalogStatus describes the provenance of the displayed CN directory.
type CatalogStatus struct {
	Reason    string     `json:"reason,omitempty"`
	Disk      bool       `json:"disk,omitempty"`
	Source    string     `json:"source"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	RetryAt   *time.Time `json:"retry_at,omitempty"`
	Stale     bool       `json:"stale"`
	Expired   bool       `json:"expired"`
}
