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
	// An explicit server deadline still applies if an account was absent
	// during a rescan, even when a different credential is later supplied.
	UpstreamUntil time.Time `json:"upstream_until,omitzero"`
	// Keyed by access digest. A first rejection survives removal and restart,
	// but never follows a different login. The time is the initial local hold.
	FirstDenials  map[string]time.Time `json:"first_denials,omitempty"`
	Restricted    bool                 `json:"restricted,omitempty"`
	Revoked       map[string]bool      `json:"revoked,omitempty"`
	SessionChecks map[string]bool      `json:"session_checks,omitempty"`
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

func (p *Pool) rememberWaitLocked(e *entry) {
	if !e.upstreamUntil.After(time.Now()) {
		return
	}
	if p.stops == nil {
		p.stops = make(map[string]accountStop)
	}
	key := stopKey(e.a.UID)
	stop := p.stops[key]
	if e.upstreamUntil.After(stop.UpstreamUntil) {
		stop.UpstreamUntil = e.upstreamUntil
		p.stops[key] = stop
		p.dirty.Store(true)
	}
}

func (p *Pool) restoreStopLocked(a *auth.Auth) {
	if len(p.stops) == 0 {
		return
	}
	e := p.byUID[a.UID]
	stop := p.stops[stopKey(a.UID)]
	e.sessionChecks = stop.SessionChecks
	e.firstDenials = stop.FirstDenials
	if now := time.Now(); stop.UpstreamUntil.After(now) && stop.UpstreamUntil.After(e.upstreamUntil) {
		e.upstreamUntil = stop.UpstreamUntil
		e.enforceDeadline(now)
		p.dirty.Store(true)
	}

	if stop.Restricted {
		e.restricted, e.disabled, e.reason = true, true, restrictedReason
	}
	if len(stop.Revoked) == 0 {
		return
	}
	rt := a.RefreshTokenValue()
	if rt == "" && !a.LoginBlocked() || stop.Revoked[stopKey(rt)] || a.LoginBlocked() && e.reason == revokedReason {
		if !e.disabled {
			e.disabled, e.reason = true, revokedReason
		}
		e.renewDead, e.renewDeadKind = true, "revoked"
	} else if rt != "" && e.disabled && e.reason == revokedReason && !e.restricted {
		e.disabled, e.reason = false, ""
		p.dirty.Store(true)
	}
}

// A local pause is independent of manual pause and server revocation. A
// subscription expiry or a gateway failure alone does not prove revocation.
func (e *entry) credentialPaused() bool {
	return e.verifyLogin || e.a.LoginBlocked() || e.renewDead && !e.a.ActiveLogin() ||
		len(e.sessionChecks) > 0 && e.sessionChecks[stopKey(e.a.AccessTokenValue())]
}

// CheckDeniedSession stops a confirmed session refusal even near expiry.
// An ordinary access-token expiry is not this signal.
func (p *Pool) CheckDeniedSession(login LoginAttempt, bearer string, wait time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if login.access == "" || (bearer != "" && bearer != "Bearer "+login.access) || !e.matchesLogin(login) ||
		e.protected() {
		return false
	}
	p.isolateLoginLocked(e, login, wait)
	return true
}

// Keep the stop separate from a ban or revoked refresh credential. Persist
// it before releasing queued requests so a restart cannot clear the stop.
func (p *Pool) isolateLoginLocked(e *entry, login LoginAttempt, wait time.Duration) {
	if p.stops == nil {
		p.stops = make(map[string]accountStop)
	}
	id := stopKey(login.UID)
	stop := p.stops[id]
	if stop.SessionChecks == nil {
		stop.SessionChecks = make(map[string]bool)
	}
	key := stopKey(login.access)
	changed := !stop.SessionChecks[key]
	delete(stop.FirstDenials, key)
	stop.SessionChecks[key] = true
	p.stops[id] = stop
	e.sessionChecks = stop.SessionChecks
	if now := time.Now(); wait > 0 && now.Add(wait).After(e.upstreamUntil) {
		e.upstreamUntil = now.Add(wait)
		e.enforceDeadline(now)
		changed = true
	}
	if changed {
		p.stopQueuedLocked(e)
		p.dirty.Store(true)
		p.saveLocked()
	}
}

// StopRenewal consumes one physical result. A still-live access token is
// not marked as revoked. Pause this login for verification without probing
// the same refresh credential just to reach a failure threshold.
func (p *Pool) StopRenewal(login LoginAttempt, kind string, accessRejected bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if !e.matchesLogin(login) || e.protected() || e.verifyLogin {
		return
	}
	e.verifyLogin = true
	if login.access != "" {
		p.isolateLoginLocked(e, login, 0)
	}
	if kind != "unverified" {
		e.renewDead, e.renewDeadKind = true, kind
		if accessRejected || !e.a.ActiveLogin() || e.sessionDeadFails > 0 {
			e.sessionDeadFails++
		}
	}
	p.dirty.Store(true)
}

// CredentialConflict also checks previous imports. A credential is never
// proof of ownership for a second account.
func (p *Pool) CredentialConflict(a *auth.Auth) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	access, refresh := a.AccessTokenValue(), a.RefreshTokenValue()
	for uid, e := range p.byUID {
		if uid == a.UID || e.a == nil {
			continue
		}
		e.a.Lock()
		conflict := e.a.AccessToken == access || e.a.RefreshToken == refresh
		e.a.Unlock()
		if conflict {
			return true
		}
	}
	return false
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
	if changed && !e.protected() {
		delete(e.operationHolds, renewalProbeKey)
		delete(e.operationHolds, loginHoldKey)
		p.dirty.Store(true)
	}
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

// RevokeLogin also covers standalone schedulers without a dispatch policy.
func (p *Pool) RevokeLogin(login LoginAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[login.UID]; e.matchesLogin(login) {
		p.markRenewDeadLocked(e, "revoked")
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
