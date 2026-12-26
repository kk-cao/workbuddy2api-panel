package pool

import (
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// DispatchStillAllowed rechecks only account identity and administrative
// stops after a refresh. Normal chat retains its own per-model routing.
func (p *Pool) DispatchStillAllowed(a *auth.Auth) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.byUID[a.UID]
	return e != nil && e.a == a && !e.disabled && !e.paused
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
// No maintenance request may use a removed or replaced credential.
func (p *Pool) CanMaintain(a *auth.Auth) bool {
	if a == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.byUID[a.UID]
	now := time.Now()
	if e == nil || e.a != a || e.disabled || e.paused || now.Before(e.maintenanceUntil) ||
		now.Before(e.breakerUntil) || now.Before(e.degradeUntil) ||
		(e.coolKind != CoolHard && now.Before(e.until)) {
		return false
	}
	for _, m := range e.modelCooldowns {
		if !m.AuditOnly && m.Hits == 0 && now.Before(m.Until) {
			return false
		}
	}
	return true
}

// StopMaintenance never shortens a wait or marks a replacement login as
// restricted. Only a confirmed account restriction disables foreground use.
func (p *Pool) StopMaintenance(a *auth.Auth, wait time.Duration, restricted bool) bool {
	if a == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[a.UID]
	if e == nil || e.a != a || e.disabled {
		return false
	}
	if restricted {
		p.disableLocked(e, "account restricted by upstream (11140)")
		return true
	}
	if until := time.Now().Add(wait); wait > 0 && until.After(e.maintenanceUntil) {
		e.maintenanceUntil = until
		p.dirty.Store(true)
	}
	return false
}
