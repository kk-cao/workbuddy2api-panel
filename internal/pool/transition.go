// 本地禁用、冷却和熔断各自独立。平台限制、已撤销凭据及上游明确
// 等待期限由 protection.go 和 cooldown.go 维护，不能由本地操作清除。
package pool

import "time"

// clearCoolingLocked resets inferred backoff only. Caller holds the pool lock.
func (e *entry) clearCoolingLocked() {
	e.until = time.Time{}
	e.coolKind = 0
	e.reason = ""
	e.softStreak = 0
	e.clearLocalModels(false)
	e.enforceDeadline(time.Now())
}

// An ordinary disable must not replace a platform restriction or its deadline.
func (p *Pool) disableLocked(e *entry, reason string) {
	sessionFailure := reason == sessionDeadReason || reason == "refresh session dead"
	if sessionFailure && e.protected() {
		return
	}
	if isRestrictedReason(reason) {
		p.setRestrictionLocked(e.a.UID)
		e.restricted = true
	}
	if e.restricted {
		reason = restrictedReason
	} else if e.disabled && e.reason == manualReason && reason != manualReason {
		return
	}
	p.stopQueuedLocked(e)
	e.clearCoolingLocked()
	e.disabled = true
	e.paused = false // 禁用是比暂停更强的终态，二者不叠加（禁用后须 revive 才能复用）
	e.reason = reason
	p.dirty.Store(true)
}

// Pause keeps existing waits and stops both routing and background work.
func (p *Pool) pauseLocked(e *entry) {
	p.stopQueuedLocked(e)
	e.paused = true
	p.dirty.Store(true)
}

// resumeLocked 解除暂停选号（幂等）：只清 paused，账号若不在其它惩罚期即恢复可选。
func (p *Pool) resumeLocked(e *entry) {
	e.paused = false
	p.dirty.Store(true)
}

// reviveCoolingLocked 余额恢复解冻：只清**余额耗尽冷却**（CoolHard 的
// until/coolKind/reason）并更新 credits/creditsTotal。
//
// 不动 CoolSoft 软限流退避、softStreak 与 modelCooldowns（6004 模型级台账）：
// 后两者的恢复证据是上游重置墙钟到期或探测成功，不是「余额有钱」。余额刷新
// 周期任务（每 5 分钟）经 ReenableIfCredits 到达这里——若在此清空整个冷却域，
// 任何限流冷却的实际寿命都被压到一个刷新周期内：6004 台账被抹后撞限号被误判
// 健康、重新选中再撞 429，全池冷却保护形同虚设（两号池实测复现）。softStreak
// 亦保留：退避计数与余额无关，由 NoteSuccess（成功是最强恢复证据）或自然到期
// 收敛。硬冷却（CoolHard）的权威恢复证据正是余额恢复（remain>0），照旧解冻。
// 不动熔断器（fails/retryCount/breakerUntil）——签到成功只证明余额恢复与
// billing 通道健康，不证明 chat 通道健康。调用方必须已持有 p.mu。
func (p *Pool) reviveCoolingLocked(e *entry, credits, total int64) {
	e.credits = credits
	e.creditsTotal = total
	if e.coolKind == CoolHard {
		e.until = time.Time{}
		e.coolKind = 0
		e.reason = ""
		e.enforceDeadline(time.Now())
	}
}
