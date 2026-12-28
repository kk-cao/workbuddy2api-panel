// 冷却与熔断：Cooldown（固定时长账号级冷却）、CooldownSoftRate（账号级软冷却，对齐
// 上游重置时间或有界退避）、CooldownSoftForModel（模型级软冷却，对齐重置墙钟）、
// BlockModelBackoff/Clear（11102 负缓存）、软冷却封顶、熔断失败累计、签到解冻。
package pool

import (
	"log"
	"sort"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func (p *Pool) SetCredits(uid string, credits, total int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.byUID[uid]; ok {
		e.credits = credits
		e.creditsTotal = total
		p.dirty.Store(true)
	}
}

func (p *Pool) SetNickname(uid, nickname string) bool {
	return p.SetNicknameFor(p.AuthByUID(uid), nickname)
}

// SetNicknameFor 更新账号昵称并回写发起请求时的凭据文件。
// 昵称未变化时不写盘；uid 不存在 / 昵称为空返回 false。与 token 刷新共用
// auth 自身的锁与 SaveAtomic 原子写，无半更新窗口。
func (p *Pool) SetNicknameFor(a *auth.Auth, nickname string) bool {
	if a == nil || a.UID == "" || nickname == "" || p.AuthByUID(a.UID) != a {
		return false
	}
	a.Lock()
	changed := a.Nickname != nickname
	if changed {
		a.Nickname = nickname
	}
	a.Unlock()
	if !changed {
		return false
	}
	if err := a.SaveAtomic(); err != nil {
		log.Printf("WARN: [pool] nickname save %s: %v", a.UID, err)
		return false
	}
	return true
}

// NoteCheckinDone 标记账号今日已签到（签到成功与上游"今天已签到"幂等拒绝均算）。
// 记录本地日期，跨零点自然过期；不触碰冷却/禁用状态（签到与冷却域正交）。
func (p *Pool) NoteCheckinDone(uid string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[uid]; e != nil {
		p.checkinDoneLocked(e)
	}
}

func (p *Pool) NoteLoginCheckin(login LoginAttempt) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if !e.matchesLogin(login) || e.disabled || e.paused || e.credentialPaused() {
		return false
	}
	p.checkinDoneLocked(e)
	return true
}

func (p *Pool) checkinDoneLocked(e *entry) {
	day := time.Now().Format("2006-01-02")
	if e.lastCheckinDay != day {
		e.lastCheckinDay = day
		p.dirty.Store(true)
	}
}

// CreditsSnapshot 一次余额查询的完整结果（含按日到期批次）。
// 调度器/面板把 upstream.UserResourceSnapshot 的输出转换成本结构后写入池。
type CreditsSnapshot struct {
	Remain            int64
	Total             int64
	Expiring          int64
	EarliestAt        time.Time
	EarliestRemaining int64
	ExpiryBuckets     []ExpiryBucket
}

// SetCreditsSnapshot 更新账号余额/总额、窗口内快过期子集、最早到期批次与按日到期批次。
// 有 buckets 时以 buckets 为准重算最早批次（同一天多个包合计）；无 buckets 时沿用
// 入参 earliestAt/earliestRemaining（兼容旧调用与测试）。所有数值钳到 [0, credits]，
// 避免上游脏数据污染选号。
func (p *Pool) SetCreditsSnapshot(uid string, s CreditsSnapshot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return
	}
	p.setCreditsSnapshotLocked(e, s)
}

// ApplyBalance only reconciles the login that originated the query.
// A response from the previous login must not clear the new login's cooldown.
func (p *Pool) ApplyBalance(a *auth.Auth, s CreditsSnapshot) bool {
	return p.RecordBalance(p.LoginAttempt(a), s, true)
}

// RecordBalance rejects replies for replaced or rotated credentials. Only
// reconciliation jobs may undo an existing credit hold.
func (p *Pool) RecordBalance(login LoginAttempt, s CreditsSnapshot, reconcile bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if !e.matchesLogin(login) || e.disabled || e.paused || e.credentialPaused() {
		return false
	}
	if reconcile && s.Remain > 0 {
		p.reviveCoolingLocked(e, s.Remain, s.Total)
	}
	p.setCreditsSnapshotLocked(e, s)
	return true
}

func (p *Pool) setCreditsSnapshotLocked(e *entry, s CreditsSnapshot) {
	credits := s.Remain
	if credits < 0 {
		credits = 0
	}
	expiring := s.Expiring
	if expiring < 0 {
		expiring = 0
	}
	if expiring > credits {
		expiring = credits
	}
	now := time.Now()
	e.balanceObservedAt = now
	buckets := sanitizeExpiryBuckets(s.ExpiryBuckets, now)
	earliestAt, earliestRemaining := s.EarliestAt, s.EarliestRemaining
	if len(buckets) > 0 {
		earliestAt = buckets[0].ExpireAt
		earliestRemaining = buckets[0].Remain
	}
	if earliestRemaining < 0 {
		earliestRemaining = 0
	}
	if earliestRemaining > credits {
		earliestRemaining = credits
	}
	if earliestAt.IsZero() || !earliestAt.After(now) || earliestRemaining == 0 {
		earliestAt = time.Time{}
		earliestRemaining = 0
	}
	e.credits = credits
	e.creditsTotal = s.Total
	e.creditsExpiring = expiring
	e.creditsEarliestExpiry = earliestAt
	e.creditsEarliestRemaining = earliestRemaining
	e.expiryBuckets = buckets
	p.dirty.Store(true)
}

// SetCreditsDetailed 旧入口：只有聚合余额与最早一批，没有按日批次。
// 保留给测试与只关心最早批次的调用方；生产路径统一走 SetCreditsSnapshot。
func (p *Pool) SetCreditsDetailed(uid string, credits, total, expiring int64, earliestAt time.Time, earliestRemaining int64) {
	p.SetCreditsSnapshot(uid, CreditsSnapshot{
		Remain:            credits,
		Total:             total,
		Expiring:          expiring,
		EarliestAt:        earliestAt,
		EarliestRemaining: earliestRemaining,
	})
}

// sanitizeExpiryBuckets 深拷贝并清洗：只保留有日期、未过期、正剩余的桶，按日期升序。
// ExpireAt 缺失时按日期补当天 00:00（本地时区），保证排序与最早批次仍可用。
func sanitizeExpiryBuckets(in []ExpiryBucket, now time.Time) []ExpiryBucket {
	if len(in) == 0 {
		return nil
	}
	today := now.Format("2006-01-02")
	out := make([]ExpiryBucket, 0, len(in))
	for _, b := range in {
		if b.Remain <= 0 || b.Date == "" || b.Date < today {
			continue
		}
		if b.ExpireAt.IsZero() {
			if t, err := time.ParseInLocation("2006-01-02", b.Date, time.Local); err == nil {
				b.ExpireAt = t
			}
		}
		if b.ExpireAt.IsZero() || !b.ExpireAt.After(now) {
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ExpireAt.Before(out[j].ExpireAt)
	})
	return out
}

// ClearExpiringSnapshots 清空所有账号的快过期/最早到期缓存。配置窗口改变时调用，
// 避免在新快照写入前继续使用旧窗口得到的路由数据；下一次签到或余额刷新会重建。
func (p *Pool) ClearExpiringSnapshots() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.byUID {
		e.balanceObservedAt = time.Time{}
		e.creditsExpiring = 0
		e.creditsEarliestExpiry = time.Time{}
		e.creditsEarliestRemaining = 0
	}
	p.dirty.Store(true)
}

// Cooldown 冷却账号至 now+d（即时冷却：CoolHard 余额耗尽 / CoolSoft 固定短冷却）。
//
// 重构后本入口是「固定时长的账号级冷却」，不再做两件旧事：
//   - 不再喂熔断器失败计数：熔断器只对「反复失败」（NoteError，5xx）退避。
//     软限流/余额耗尽各有权威恢复时刻（重置墙钟 / 04:00 签到），再并入"连续失败"
//     会让用户正常重试越堆越厚。熔断语义由 NoteError 唯一驱动（与 until 正交保持）。
//   - 不再做 softStreak 指数堆加：固定 d 即最终时长。CoolSoft 的精确对齐请用
//     CooldownSoftRate（有界、对齐上游重置时间）。
func (p *Pool) Cooldown(uid string, kind CoolKind, d time.Duration, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.byUID[uid]; ok && !e.disabled {
		e.until = time.Now().Add(d)
		e.coolKind = kind
		e.reason = reason
		e.enforceDeadline(time.Now())
		e.clearLocalModels(true)
		p.dirty.Store(true)
	}
}

// CooldownSoftForModel applies an upstream model reset. Without a reset, the
// ordinary 6004 fallback is account-wide and uses local exponential backoff.
func (p *Pool) CooldownSoftForModel(uid string, base time.Duration, resetAt time.Time, model, reason string) {
	if resetAt.IsZero() {
		p.CooldownSoftRate(uid, base, resetAt, reason)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[uid]
	if e == nil {
		return
	}
	old := e.modelCooldowns[model]
	if !old.AuditOnly && !resetAt.After(old.ResetAt) {
		return
	}
	if e.modelCooldowns == nil {
		e.modelCooldowns = map[string]modelCooldown{}
	}
	// A longer local estimate can be cleared by a late success. Preserve
	// the independent upstream floor even if the account was just disabled.
	if !old.AuditOnly && old.Until.After(resetAt) {
		old.ResetAt, old.ResetReason = resetAt, reason
		e.modelCooldowns[model] = old
	} else {
		e.modelCooldowns[model] = modelCooldown{Until: resetAt, ResetAt: resetAt, Reason: reason}
	}
	p.dirty.Store(true)
}

// ModelBackoff estimates the wait for a model-pool limit without a reset.
func (p *Pool) ModelBackoff(uid, model string, base time.Duration, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[uid]
	if e == nil || e.disabled {
		return
	}
	e.setLocalModelWait(model, modelCooldown{Until: time.Now().Add(min(base, p.softRateMaxOr())), Reason: reason})
	p.dirty.Store(true)
}

func (e *entry) setLocalModelWait(model string, local modelCooldown) {
	old := e.modelCooldowns[model]
	if !old.AuditOnly && old.Until.After(local.Until) {
		return
	}
	if !old.AuditOnly && old.ResetAt.After(time.Now()) {
		local.ResetAt, local.ResetReason = old.ResetAt, old.explicitReason()
	}
	if e.modelCooldowns == nil {
		e.modelCooldowns = map[string]modelCooldown{}
	}
	e.modelCooldowns[model] = local
}

func (mc modelCooldown) explicitReason() string {
	if mc.ResetReason != "" {
		return mc.ResetReason
	}
	return mc.Reason
}

func (e *entry) dropModelEstimate(model string, now time.Time) {
	mc := e.modelCooldowns[model]
	if !mc.AuditOnly && now.Before(mc.ResetAt) {
		e.modelCooldowns[model] = modelCooldown{Until: mc.ResetAt, ResetAt: mc.ResetAt, Reason: mc.explicitReason()}
	} else {
		delete(e.modelCooldowns, model)
	}
}

// RecordModelRateLimitAudit 记录无法参与模型路由的 6004 展示项。
// 典型场景是 6004 没有可解析重置时间：账号仍按原有有界退避冷却，
// 本方法只把模型名挂到 e.until 上供账号页展示，不影响 healthyForModel。
func (p *Pool) RecordModelRateLimitAudit(uid, model, reason string) {
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return
	}
	now := time.Now()
	if old, exists := e.modelCooldowns[model]; exists && !old.AuditOnly && old.Until.After(now) {
		return // 已有真实模型冷却，审计记录不得覆盖路由截止
	}
	until := e.until
	if until.IsZero() || !until.After(now) {
		until = now.Add(p.softRateMaxOr())
	}
	if e.modelCooldowns == nil {
		e.modelCooldowns = make(map[string]modelCooldown)
	}
	e.modelCooldowns[model] = modelCooldown{
		Until:     until,
		Reason:    reason,
		AuditOnly: true,
	}
	p.dirty.Store(true)
}

// A local reset can drop inference and optionally audit rows, never upstream waits.
func (e *entry) clearLocalModels(keepAudit bool) {
	now := time.Now()
	for name, mc := range e.modelCooldowns {
		if !keepAudit || !mc.AuditOnly {
			e.dropModelEstimate(name, now)
		}
	}
	if len(e.modelCooldowns) == 0 {
		e.modelCooldowns = nil
	}
}

// modelBlock TTL 常量（11102 负缓存退避）：
// 首次命中 6h；半开到期后允许放行重试，再次命中 TTL = base × 2^min(hits-1, shift)；
// 封顶 24h（最多一天再试一次）。该模型请求成功即由 BlockModelClear 清除。
const (
	modelBlockBaseTTL = 6 * time.Hour
	modelBlockShift   = 4
	modelBlockMaxTTL  = 24 * time.Hour
)

// BlockModelBackoff 11102「该后端无此模型」的 (账号, 模型) 负缓存入口
// （handler.applyErrorPolicy 调用）。复用 modelCooldowns 机制（不新建平行状态）：
// 写 modelCooldowns[model]，Until 为指数退避 TTL，选号侧 healthyForModel 自动对该
// 账号避开该模型。
//
// A simultaneous explicit limit is tracked independently of the local estimate.
func (p *Pool) BlockModelBackoff(uid, model, reason string) {
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return
	}
	now := time.Now()
	hits := e.modelCooldowns[model].Hits + 1
	ttl := modelBlockBaseTTL
	if d := ttl * (1 << uint(min(hits-1, modelBlockShift))); d < modelBlockMaxTTL {
		ttl = d
	} else {
		ttl = modelBlockMaxTTL
	}
	e.setLocalModelWait(model, modelCooldown{Until: now.Add(ttl), Reason: reason, Hits: hits})
	p.dirty.Store(true)
}

// BlockModelClear 清除 (账号, 模型) 的确定性模型拒绝负缓存（11102/11158；该模型
// 实测又通了）。半开探测或正常请求对该模型成功后调用（handler 成功路径）。只清
// 这两类条目、不碰 6004 独立冷却表——6004 有自身上游重置墙钟语义，成功不该抹掉。
func (p *Pool) BlockModelClear(uid, model string) {
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok || len(e.modelCooldowns) == 0 {
		return
	}
	mc, exists := e.modelCooldowns[model]
	if !exists || (!strings.HasPrefix(mc.Reason, "11102") && !strings.HasPrefix(mc.Reason, "11158")) {
		return
	}
	e.dropModelEstimate(model, time.Now())
	if len(e.modelCooldowns) == 0 {
		e.modelCooldowns = nil
	}
	p.dirty.Store(true)
}

// ModelBlockStatus 描述某模型在全池范围内因模型级冷却而不可选的情况。
type ModelBlockStatus struct {
	Blocked bool      // true = 每个非禁用账号都对该模型处于冷却中
	Reason  string    // 冷却原因（通常为上游原文，如 "11102 model ... not found"）
	Until   time.Time // 最早解封时间（零值 = 上游未给重置时刻）
	Count   int       // 因此被挡的账号数
}

// ModelBlocked 报告该模型是否在全池范围内被模型级冷却挡住。
//
// 为什么需要它：选号失败时客户端只会拿到 no_healthy_account（"没有可用账号"），
// 但真实原因常常是「号都在、只是都对这个模型关闭」。两者对调用方的处置完全不同
// ——前者该等，后者换个模型才有用——此前却无法区分：首次请求还能看到上游原文
// （lastErr 非空），一旦负缓存写入，后续请求 lastErr 为空，就只剩"池子没号"
// （issue #102 附带发现 1）。上游原文与解封时间在那里被丢掉。
//
// 跨 realm 判定：调用方失败前已依次尝试过各域，所以只要有**任意**账号还能服务该
// 模型，就不能算全池阻塞 —— 此时返回 Blocked=false，让上层继续用原有的
// no_healthy_account 文案（选号失败另有原因：在途占满/积分保底/账号级冷却）。
//
// 口径必须与选号一致：用 modelCooled 而非直接查 map，这样 AuditOnly 条目
// （只审计不拦截）不会被误报成阻塞。
func (p *Pool) ModelBlocked(model string) ModelBlockStatus {
	return p.ModelBlockedForRealm(model, "")
}

// ModelBlockedForRealm 与 ModelBlocked 同口径，但只统计指定 realm 的可选账号。
// 模型请求已按 realm 分池时（如 global:gpt-5.6-sol 只走 global 账号），另一域的
// 未冷却账号不构成“还能服务”的证明，否则会把本域全锁误报成 no_healthy_account。
func (p *Pool) ModelBlockedForRealm(model, realm string) ModelBlockStatus {
	if model == "" {
		return ModelBlockStatus{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()

	var st ModelBlockStatus
	for _, e := range p.byUID {
		if realm != "" && e.a.Realm() != realm {
			continue
		}
		// 暂停选号（paused）号与禁用号同口径跳过：它此刻不可选，「能服务」的
		// 证明不成立——否则一个暂停的健康号会掩盖「其余号全被模型级冷却挡住」。
		if e.disabled || e.paused {
			continue // 禁用/暂停号不参与：它们的不可用与模型无关
		}
		if !e.modelCooled(now, model) {
			// 还有账号能服务这个模型 → 不是模型级阻塞。
			return ModelBlockStatus{}
		}
		st.Count++
		if mc, ok := e.modelCooldowns[model]; ok {
			if st.Reason == "" {
				st.Reason = mc.Reason
			}
			// 取最早解封：那才是"再等多久值得重试"的答案。
			if !mc.Until.IsZero() && (st.Until.IsZero() || mc.Until.Before(st.Until)) {
				st.Until = mc.Until
			}
		}
	}
	if st.Count == 0 {
		// 池里压根没有非禁用账号：这是"真的没号"，不是模型问题。
		return ModelBlockStatus{}
	}
	st.Blocked = true
	return st
}

// CooldownSoftRate keeps the latest explicit account deadline. The local
// exponential backoff cap only applies when the server gave no deadline.
func (p *Pool) CooldownSoftRate(uid string, base time.Duration, resetAt time.Time, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[uid]
	if e == nil {
		return
	}
	now := time.Now()
	if !resetAt.IsZero() {
		if !resetAt.After(e.upstreamUntil) {
			return
		}
		e.upstreamUntil = resetAt
		p.dirty.Store(true)
		if e.disabled || (e.coolKind == CoolHard && e.until.After(resetAt)) {
			e.enforceDeadline(now)
			return
		}
		e.until = resetAt
	} else {
		if e.disabled {
			return
		}
		if e.coolKind != CoolSoft || !now.Before(e.until) {
			d := p.softDurationLocked(base, e.softStreak+1)
			e.softStreak++
			e.until = now.Add(d)
		}
	}
	e.coolKind = CoolSoft
	e.reason = reason
	e.enforceDeadline(now)
	e.clearLocalModels(true)
	p.dirty.Store(true)
}

// Local operations and late responses must not shorten a server deadline.
func (e *entry) enforceDeadline(now time.Time) {
	if !now.Before(e.upstreamUntil) {
		return
	}
	if e.until.Before(e.upstreamUntil) || e.coolKind == CoolHard && e.until.Equal(e.upstreamUntil) {
		e.until = e.upstreamUntil
		e.coolKind = CoolSoft
		if !e.disabled {
			e.reason = "upstream rate limit"
		}
	}
}

// softRateMaxOr 返回生效的 softRateMax（未注入时按默认 2h），供封顶计算。
// 调用方必须已持有 p.mu。
func (p *Pool) softRateMaxOr() time.Duration {
	if p.softRateMax > 0 {
		return p.softRateMax
	}
	return defaultSoftRateMax
}

// softDurationLocked 按连续软冷却次数把基数 d 指数放大：d << (streak-1)，封顶 softRateMax。
// softRateMax 未注入（<=0）时按 defaultSoftRateMax 算。streak<=1 时原样返回 d。
// 左移位数受 softStreakShiftMax 限制，避免 streak 极大时移位溢出。
// 调用方必须已持有 p.mu。
func (p *Pool) softDurationLocked(d time.Duration, streak int) time.Duration {
	if streak <= 1 {
		return d
	}
	shift := streak - 1
	if shift > softStreakShiftMax {
		shift = softStreakShiftMax
	}
	d <<= shift
	max := p.softRateMax
	if max <= 0 {
		max = defaultSoftRateMax
	}
	if d > max || d <= 0 { // d<=0：左移溢出成负数/零，同样按封顶兜底
		d = max
	}
	return d
}

// recordBreakerFailureLocked 累计一次熔断失败；达到阈值则按指数退避熔断。
// 熔断与冷却（until）解耦：冷却按错误类别给固定时长，熔断则对"反复失败"逐次加长封禁。
// 调用方必须已持有 p.mu。
func (p *Pool) recordBreakerFailureLocked(e *entry) {
	e.fails++
	if e.fails < p.breakerThreshold {
		return
	}
	d := p.breakerCooldown
	for i := 0; i < e.retryCount; i++ {
		d *= 2
		if d >= p.breakerCooldownMax {
			d = p.breakerCooldownMax
			break
		}
	}
	// 触发熔断：重置失败计数供下一轮重新累计；retryCount 递增放大退避指数。
	e.fails = 0
	e.retryCount++
	e.breakerUntil = time.Now().Add(d)
}

// CooldownUntilTomorrow4AM 冷却到下一个 04:00（本地时区）。
// 用于 ErrHardCredit 场景：积分耗尽账号等签到任务（09:00/21:00）恢复。
func (p *Pool) CooldownUntilTomorrow4AM(uid string, reason string) {
	now := time.Now()
	p.Cooldown(uid, CoolHard, nextDay4AM(now).Sub(now), reason)
}

// nextDay4AM 返回 now 之后最近的一个 04:00（与 now 同一时区）。
// now 在当天 04:00 之前（凌晨 00:00~04:00）时返回当天 04:00——此时签到尚未执行，
// 该窗内触发的硬冷却等当天签到即可恢复；返回次日会白冷约一天。
// 04:00 整及之后返回次日 04:00。
// time.Date 对日溢出自动进位（月末→下月 1 号、年末→下年 1 号），天然覆盖跨日/跨月/跨年。
func nextDay4AM(now time.Time) time.Time {
	if now.Hour() < 4 {
		return time.Date(now.Year(), now.Month(), now.Day(), 4, 0, 0, 0, now.Location())
	}
	return time.Date(now.Year(), now.Month(), now.Day()+1, 4, 0, 0, 0, now.Location())
}

// ReenableIfCredits 签到/余额刷新后解冻：仅当 remain > 0 且账号非禁用时，解冻
// **余额耗尽冷却**（CoolHard）。软限流（CoolSoft）与模型级台账（modelCooldowns）
// 不在此清除——它们的恢复证据是上游重置墙钟到期，不是余额恢复（余额刷新周期
// 任务每 5 分钟到达这里，全清会把限流冷却实际寿命压到一个刷新周期内）。
// 注意：不碰熔断器——熔断到期（breakerUntil 过期）或下次 chat 成功（NoteSuccess）才恢复。
// reviveCoolingLocked 已迁至 transition.go（状态机迁移唯一权威实现）。
