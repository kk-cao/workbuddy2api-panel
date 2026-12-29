package pool

import (
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func storedRegion(a *auth.Auth) string {
	if a.RealmStored() == "global" || auth.ResolveRealm("", a.DomainValue()) == "global" {
		return "global"
	}
	return "cn"
}

func (e *entry) regionDisabled() bool {
	return !auth.GlobalEnabled() && storedRegion(e.a) == "global"
}

// ExplicitWait returns the upstream floor separately from local backoff.
func (p *Pool) ExplicitWait(a *auth.Auth, model string) time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if e := p.byUID[a.UID]; e != nil && e.a == a {
		until := e.upstreamUntil
		if mc := e.modelCooldowns[model]; model != "" && !mc.AuditOnly && mc.ResetAt.After(until) {
			until = mc.ResetAt
		}
		return max(0, time.Until(until))
	}
	return 0
}

// DispatchStillAllowed rechecks identity and administrative stops after refresh.
func (p *Pool) DispatchStillAllowed(a *auth.Auth) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.byUID[a.UID]
	return e != nil && e.a == a && !e.disabled && !e.paused && !e.regionDisabled() && !e.credentialPaused() && !time.Now().Before(e.loginUntil())
}

func (p *Pool) LoginWait(a *auth.Auth) time.Duration {
	return p.OperationWait(a, loginHoldKey)
}

// MaintenanceIdle is a last check after the scheduler's stagger. Do not
// rotate a credential under an active chat or search.
func (p *Pool) MaintenanceIdle(a *auth.Auth) bool {
	if a == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.byUID[a.UID]
	return e != nil && e.a == a && e.inFlight.Load() == 0
}

// NeedsBalancePoll reuses a recently reconciled snapshot in place. Never
// replay stored totals over local chat deductions or a new login.
func (p *Pool) NeedsBalancePoll(a *auth.Auth, freshness time.Duration) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.byUID[a.UID]
	return e != nil && e.a == a && e.inFlight.Load() == 0 &&
		(e.balanceObservedAt.IsZero() || time.Since(e.balanceObservedAt) >= freshness ||
			e.coolKind == CoolHard && time.Now().Before(e.until))
}

// CanMaintain checks live state, not the snapshot captured when work was queued.
// A credit deficit alone is recoverable by check-in and balance reconciliation.
// No maintenance request may use a removed or replaced credential, or
// start another probe while a foreground recovery is outstanding.
func (p *Pool) CanMaintain(a *auth.Auth) bool {
	if a == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.byUID[a.UID]
	now := time.Now()
	if e == nil || e.a != a || e.disabled || e.paused || e.regionDisabled() || e.credentialPaused() || e.renewDead || !e.firstDenialDeadline().IsZero() || now.Before(e.loginUntil()) || now.Before(e.maintenanceUntil) || now.Before(e.upstreamUntil) ||
		now.Before(e.breakerUntil) || now.Before(e.degradeUntil) ||
		(e.coolKind != CoolHard && now.Before(e.until)) {
		return false
	}
	// A model-specific rejection is not a refusal to reconcile the account.
	return true
}

// Only fixed operation names are stored, never URLs, model names, or request data.
func activeHolds(holds map[string]time.Time, now time.Time) map[string]time.Time {
	var out map[string]time.Time
	for op, until := range holds {
		if now.Before(until) {
			if out == nil {
				out = make(map[string]time.Time)
			}
			out[op] = until
		}
	}
	return out
}

func (p *Pool) HoldOperation(a *auth.Auth, op string, wait time.Duration) {
	if a == nil || op == "" || wait <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[a.UID]
	if e == nil || e.a != a {
		return
	}
	until := time.Now().Add(wait)
	if until.After(e.operationHolds[op]) {
		if e.operationHolds == nil {
			e.operationHolds = make(map[string]time.Time)
		}
		e.operationHolds[op] = until
		p.dirty.Store(true)
	}
}

func (p *Pool) OperationWait(a *auth.Auth, op string) time.Duration {
	if a == nil || op == "" {
		return 0
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if e := p.byUID[a.UID]; e != nil && e.a == a {
		if op == loginHoldKey {
			return max(0, time.Until(e.loginUntil()))
		}
		return max(0, time.Until(e.operationHolds[op]))
	}
	return 0
}

// RetryAfter returns the first actual recovery time when all active accounts
// are cooling. An account can only be used after ALL its applicable waits.
func (p *Pool) RetryAfter(realm, model string) time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	var earliest time.Time
	for _, e := range p.byUID {
		if e.disabled || e.paused || e.regionDisabled() || e.credentialPaused() || realm != "" && e.a.Realm() != realm {
			continue
		}
		until := e.until
		for _, t := range []time.Time{e.upstreamUntil, e.breakerUntil, e.degradeUntil, e.loginUntil()} {
			if t.After(until) {
				until = t
			}
		}
		if m := e.modelCooldowns[model]; !m.AuditOnly && m.Until.After(until) {
			until = m.Until
		}
		if !now.Before(until) {
			return 0
		}
		if earliest.IsZero() || until.Before(earliest) {
			earliest = until
		}
	}
	return max(0, earliest.Sub(now))
}

// Explicit restrictions apply across replacement logins for the same
// account and region. Other maintenance results stay bound to one login.
func (p *Pool) StopMaintenance(a *auth.Auth, wait time.Duration, restricted bool) bool {
	if a == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[a.UID]
	if e == nil || restricted && e.restricted {
		return false
	}
	if e.a != a && (!restricted || storedRegion(e.a) != storedRegion(a)) {
		return false
	}
	if restricted {
		p.disableLocked(e, restrictedReason)
		return true
	}
	if until := time.Now().Add(wait); wait > 0 && until.After(e.maintenanceUntil) {
		e.maintenanceUntil = until
		p.dirty.Store(true)
	}
	return false
}
