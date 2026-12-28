package pool

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

const (
	restrictedReason = "account restricted by upstream (11140)"
	revokedReason    = "refresh token revoked; sign in again"
	manualReason     = "manual disable (panel)"
)

// Retain only digests when credentials are removed. Re-importing the same
// account or token is not evidence that an upstream decision has changed.
type accountStop struct {
	Restricted bool            `json:"restricted,omitempty"`
	Revoked    map[string]bool `json:"revoked,omitempty"`
}

func stopKey(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func isRestrictedReason(reason string) bool {
	return reason == restrictedReason || strings.HasPrefix(reason, restrictedReason+";")
}
func (e *entry) protected() bool {
	return e.restricted || e.renewDeadKind == "revoked" && e.disabled
}

func (p *Pool) setRestrictionLocked(uid string) {
	if p.stops == nil {
		p.stops = make(map[string]accountStop)
	}
	key := stopKey(uid)
	stop := p.stops[key]
	stop.Restricted = true
	p.stops[key] = stop
}

func (p *Pool) restoreStopLocked(a *auth.Auth) {
	if len(p.stops) == 0 {
		return
	}
	e := p.byUID[a.UID]
	stop := p.stops[stopKey(a.UID)]
	if stop.Restricted {
		e.restricted, e.disabled, e.reason = true, true, restrictedReason
	}
	if len(stop.Revoked) == 0 {
		return
	}
	rt := a.RefreshTokenValue()
	if rt == "" || stop.Revoked[stopKey(rt)] {
		if !e.disabled {
			e.disabled, e.reason = true, revokedReason
		}
		e.renewDead, e.renewDeadKind = true, "revoked"
	} else if e.disabled && e.reason == revokedReason && !e.restricted {
		e.disabled, e.reason = false, ""
		p.dirty.Store(true)
	}
}

// AddLogin is atomic with respect to any late platform refusal. Replacing
// credentials does not lift a manual disable, a pause or an upstream hold.
func (p *Pool) AddLogin(a *auth.Auth) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.byUID[a.UID]
	changed := prev != nil && a.RefreshTokenValue() != "" && prev.a.RefreshTokenValue() != a.RefreshTokenValue()
	p.upsertLocked(a)
	e := p.byUID[a.UID]
	// 只清上次登录的本地连败状态。真实限流、手工停用和撤销记录仍由原逻辑处理。
	if changed && !e.protected() && (e.consecutiveFails != 0 || !e.degradeUntil.IsZero()) {
		e.consecutiveFails, e.degradeUntil = 0, time.Time{}
		p.dirty.Store(true)
	}
	if changed && e.disabled && !e.protected() && (e.reason == sessionDeadReason || e.reason == "refresh session dead") {
		e.disabled, e.reason = false, ""
		p.dirty.Store(true)
	}
}

// RevokeRefresh is called before a single-flight exchange releases waiters.
// Ignore late failures from an older login or a previously rotated token.
func (p *Pool) RevokeRefresh(a *auth.Auth, token string) {
	if a == nil || token == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[a.UID]; e != nil && e.a.RefreshTokenValue() == token {
		p.markRenewDeadLocked(e, "revoked")
	}
}

func (p *Pool) markRenewDeadLocked(e *entry, kind string) {
	if e.protected() {
		return
	}
	e.renewDead, e.renewDeadKind = true, kind
	if kind != "revoked" {
		return
	}
	rt := e.a.RefreshTokenValue()
	if rt == "" {
		return
	}
	if p.stops == nil {
		p.stops = make(map[string]accountStop)
	}
	key := stopKey(e.a.UID)
	stop := p.stops[key]
	if stop.Revoked == nil {
		stop.Revoked = make(map[string]bool)
	}
	stop.Revoked[stopKey(rt)] = true
	p.stops[key] = stop
	if !e.disabled {
		e.disabled, e.reason = true, revokedReason
	}
	p.dirty.Store(true)
}

// RouteHold retains only an explicitly requested model/region deadline.
type RouteHold struct {
	Status int       `json:"status"`
	Until  time.Time `json:"until"`
}

func activeRoutes(src map[string]RouteHold, now time.Time) map[string]RouteHold {
	var out map[string]RouteHold
	for k, h := range src {
		if !now.Before(h.Until) || len(k) > 263 || (h.Status != 403 && h.Status != 429 && h.Status != 503) {
			continue
		}
		if out == nil {
			out = make(map[string]RouteHold)
		}
		out[k] = h
	}
	return out
}

func (p *Pool) RouteHolds() map[string]RouteHold {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return activeRoutes(p.routeHolds, time.Now())
}

func (p *Pool) HoldRoute(key string, hold RouteHold) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !hold.Until.After(p.routeHolds[key].Until) {
		return
	}
	if len(p.routeHolds) >= 1024 {
		p.routeHolds = activeRoutes(p.routeHolds, time.Now())
	}
	if p.routeHolds == nil {
		p.routeHolds = make(map[string]RouteHold)
	}
	p.routeHolds[key] = hold
	p.dirty.Store(true)
}
