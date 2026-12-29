// 连败降权（issue #114）：NoteFailures 计数 + 达阈临时出池 + NoteSuccess 清零。
// 与冷却/熔断「并存取更长者不叠加」由 entry.healthy 的并列或门天然保证
// （三个截止是或门，任一未到期即不可选，生效的一定是最远者——见 entry.degradeUntil 注释）。
package pool

import (
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// LoginAttempt is transient and never logged or persisted. A replacement login
// changes Gen, while automatic renewal can change the tokens on the same object.
type LoginAttempt struct {
	UID             string
	Gen             uint64
	access, refresh string
	started         time.Time
}

func (p *Pool) LoginAttempt(a *auth.Auth) LoginAttempt {
	return snapshotLogin(a, p.CredGenFor(a))
}
func snapshotLogin(a *auth.Auth, gen uint64) LoginAttempt {
	a.Lock()
	defer a.Unlock()
	return LoginAttempt{a.UID, gen, a.AccessToken, a.RefreshToken, time.Now()}
}

// Caller holds the pool lock. The auth lock synchronizes with token exchange.
func (e *entry) matchesLogin(login LoginAttempt) bool {
	if e == nil || login.Gen == 0 || e.credGen != login.Gen {
		return false
	}
	e.a.Lock()
	defer e.a.Unlock()
	return e.a.AccessToken == login.access && e.a.RefreshToken == login.refresh
}

// LoginCurrent also detects a rotation on the same Auth object.
func (p *Pool) LoginCurrent(login LoginAttempt) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.byUID[login.UID].matchesLogin(login)
}

func (p *Pool) DisableSession(login LoginAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[login.UID]; e.matchesLogin(login) {
		p.disableAfterRefreshLocked(e, sessionDeadReason)
	}
}

// Keep the local 60-second hold separate from an explicit server deadline.
// A first rejection is also recorded by access digest until real recovery.
const loginHoldKey = "login_denied"
const renewalProbeKey = "renewal_probe"
const loginHold = time.Minute

// Responses already in flight before the first rejection cannot begin
// another wave or prove recovery, even if they arrive much later.
func (e *entry) lateAuthResult(login LoginAttempt) bool {
	return login.started.Before(e.gateway401Until) && e.gateway401Access == stopKey(login.access)
}

// A past deadline still limits this credential to a single foreground
// request until a genuine success. It follows the credential across reloads.
func (e *entry) firstDenialDeadline() time.Time {
	if len(e.firstDenials) == 0 {
		return time.Time{}
	}
	return e.firstDenials[stopKey(e.a.AccessTokenValue())]
}

func (e *entry) loginUntil() time.Time {
	if len(e.firstDenials) != 0 {
		key := stopKey(e.a.AccessTokenValue())
		if !e.sessionChecks[key] {
			return e.firstDenials[key]
		}
	}
	return e.operationHolds[loginHoldKey]
}

func (p *Pool) firstDenialLocked(e *entry, login LoginAttempt, deadline time.Time) {
	if login.access == "" {
		return
	}
	if p.stops == nil {
		p.stops = make(map[string]accountStop)
	}
	id := stopKey(login.UID)
	stop := p.stops[id]
	if stop.FirstDenials == nil {
		stop.FirstDenials = make(map[string]time.Time)
	}
	stop.FirstDenials[stopKey(login.access)] = deadline
	p.stops[id] = stop
	e.firstDenials = stop.FirstDenials
	p.dirty.Store(true)
	p.saveLocked()
}

func (p *Pool) NoteGateway401(login LoginAttempt) {
	p.HoldUnauthorized(login, 0)
}

// Until a successful chat, a new login or actual expiry pressure, don't
// force another token exchange to diagnose an HTML edge denial.
func (p *Pool) DeferRenewalProbe(login LoginAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if !e.matchesLogin(login) || e.disabled || e.paused {
		return
	}
	until := accessExpiry(e)
	if !until.After(time.Now()) || !until.After(e.operationHolds[renewalProbeKey]) {
		return
	}
	if e.operationHolds == nil {
		e.operationHolds = make(map[string]time.Time)
	}
	e.operationHolds[renewalProbeKey] = until
	p.dirty.Store(true)
}

func (p *Pool) RenewalProbeDeferred(a *auth.Auth) bool {
	return p.OperationWait(a, renewalProbeKey) > 0 && !a.NeedsRefresh(auth.DefaultRefreshSkew)
}

// HoldUnauthorized stops traffic on this login without calling the upstream
// or treating a bare 401 as proof of revocation. Late replies cannot affect
// a new credential. Explicit upstream waits are separate from this local hold.
func (p *Pool) HoldUnauthorized(login LoginAttempt, wait time.Duration) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if !e.matchesLogin(login) {
		return 0
	}
	now := time.Now()
	if wait > 0 && now.Add(wait).After(e.upstreamUntil) {
		e.upstreamUntil = now.Add(wait)
		e.enforceDeadline(now)
		p.dirty.Store(true)
	}
	// Compare when the attempt began with the first observed denial. An
	// already-running request can finish long after both clocks expire.
	// Its server-specified deadline above remains authoritative.
	first := e.firstDenialDeadline()
	if !e.disabled && !e.lateAuthResult(login) && !login.started.Before(first) && (e.verifyLogin || !e.credentialPaused()) {
		e.gateway401Until = now.Add(5 * time.Second)
		e.gateway401Access = stopKey(login.access)
		p.noteFailureLocked(e, now)
		// A shared failed refresh may already be isolated. Count its single
		// physical result without downgrading the existing stop to a first hold.
		if !e.verifyLogin {
			if e.operationHolds == nil {
				e.operationHolds = make(map[string]time.Time)
			}
			e.operationHolds[loginHoldKey] = now.Add(loginHold)
			if first.IsZero() {
				p.stopQueuedLocked(e)
				p.firstDenialLocked(e, login, e.operationHolds[loginHoldKey])
			} else {
				p.isolateLoginLocked(e, login, wait)
			}
		}
	}
	return max(0, e.loginUntil().Sub(now), e.upstreamUntil.Sub(now), e.degradeUntil.Sub(now))
}

// NoteFailures 记录一次「不罚号的失败」（issue #114 连败兜底的喂入口）：
// consecutiveFails++，达到 degradeThreshold 触发降权（degradeUntil = now +
// 降权时长，计数清零供下一轮重新累计——同 recordBreakerFailureLocked 哲学）。
// **已在降权期内**（degradeUntil 未到期）再次达阈：不延长、不翻倍（防用户重试
// 把降权越堆越厚，与 CooldownSoftRate 兜底探测同哲学）——计数清零，到期放行后
// 需重新连败满阈值才再降。成功（NoteSuccess）清零计数并清降权截止。
//
// 谁该喂：ErrClient（未知 4xx，applyErrorPolicy default 只换号不罚）与传输层
// 失败（handler 网络抖动分支，同样只换号不罚）——两者都是「不知道原因的失败」，
// 正是连败兜底的目标形态。带权威分类的错误（429/WAF/402/5xx/12153/11140/11102）
// 各有「知道原因的惩罚」（冷却/熔断/禁用/负缓存），不喂本计数器——惩罚已存在，
// 再喂连败是重复计罚（任务书纪律：两机制并存取更长者，不叠加）。
func (p *Pool) NoteFailures(uid string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return
	}
	p.noteFailureLocked(e, time.Now())
}

func (p *Pool) noteFailureLocked(e *entry, now time.Time) {
	e.consecutiveFails++
	if e.consecutiveFails < p.degradeThreshold {
		p.dirty.Store(true)
		return
	}
	e.consecutiveFails = 0
	if now.Before(e.degradeUntil) {
		// 降权期内的连败达阈：不延长（取更长者语义由 healthy 或门保证）。计数
		// 已清零——到期放行后需重新连败满阈值才再降。
		p.dirty.Store(true)
		return
	}
	e.degradeUntil = now.Add(p.degradeDurationLocked())
	p.dirty.Store(true)
}

// degradeDurationLocked 返回降权时长（当前实现为固定 degradeCooldown，钳到
// [defaultDegradeCooldown, degradeCooldownMax]）。不做指数升级：触发计数在达阈时
// 清零、不持久化历史触发次数，档位不可推导；固定时长已满足「临时出池一段时间」
// 的语义（真持续坏号会在下一轮 5 连败里再降一次）。调用方必须已持有 p.mu。
func (p *Pool) degradeDurationLocked() time.Duration {
	d := p.degradeCooldown
	if d <= 0 {
		d = defaultDegradeCooldown
	}
	max := p.degradeCooldownMax
	if max <= 0 {
		max = defaultDegradeCooldownMax
	}
	if d > max {
		d = max
	}
	return d
}
