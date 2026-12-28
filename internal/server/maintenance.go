package server

import (
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// Background work uses the same account and realm stops as foreground
// requests. It must not take the foreground recovery probe slot.
func (h *Handler) AllowMaintenance(a *auth.Auth) bool {
	if !h.cfg.Pool.CanMaintain(a) || h.wafIP.active() {
		return false
	}
	if h.globalCredentialBlocked(a) {
		return false
	}
	_, paused := h.restrict.paused(a.Realm())
	return !paused
}

// Realm() falls back to CN when Global is off. Never send a stored Global
// credential to CN, including pre-dispatch refresh and queued requests.
func (h *Handler) globalCredentialBlocked(a *auth.Auth) bool {
	return (!h.cfg.GlobalEnabled || !auth.GlobalEnabled()) &&
		(a.RealmStored() == "global" || auth.ResolveRealm("", a.DomainValue()) == "global")
}

func (h *Handler) OperationWait(a *auth.Auth, op string) time.Duration {
	return h.cfg.Pool.OperationWait(a, op)
}

func (h *Handler) MaintenanceRefused(a *auth.Auth, e *upstream.Error, restricted bool) {
	if e != nil && e.Kind == upstream.ErrWafBlock {
		h.wafIP.noteWaf(a.UID)
	}
	if restricted {
		if h.cfg.Pool.StopMaintenance(a, 0, true) {
			h.noteAccountRestriction(a.Realm(), a.UID)
		}
		return
	}
	wait := e.RetryAfter
	if reset, ok := upstream.ParseRateReset(e.Msg); ok {
		wait = max(wait, time.Until(reset))
	}
	service := e.Operation == upstream.OpRefresh || e.Operation == upstream.OpSearch
	forbidden := e.Status == 403 || e.Code == 403
	if wait <= 0 {
		// A rejected prompt must not prevent a new, unrelated search.
		if e.Operation == upstream.OpSearch && e.Kind == upstream.ErrContentBlocked {
			return
		}
		wait = h.softCooldown()
		if !service {
			wait = max(wait, time.Hour)
			if forbidden {
				wait = max(wait, 6*time.Hour)
			}
		}
	}
	account := e.Kind == upstream.ErrWafBlock || e.Kind == upstream.ErrAccountFault || e.Kind == upstream.ErrSessionDead
	if service || e.Operation != "" && forbidden && !account && e.Kind != upstream.ErrSoftRate {
		h.cfg.Pool.HoldOperation(a, e.Operation, wait)
		if !account {
			return
		}
	}
	h.cfg.Pool.StopMaintenance(a, wait, false)
}

// A refusal ends this operation, even if other accounts remain healthy. The
// exchange protocol and the session-death checks stay with the existing client.
func (h *Handler) stopOnRefusal(a *auth.Auth, op string, err error) *upstream.Error {
	e := upstream.Refusal(err)
	if e == nil || e.LocalStop {
		return e
	}
	e.Operation = op
	h.MaintenanceRefused(a, e, e.AccountRestricted())
	switch {
	case e.AccountRestricted() || e.Status == 403 || e.Code == 403:
		e.Status = 403
	case e.Kind == upstream.ErrSoftRate || e.Code == 429:
		e.Status = 429
	case e.Status < 400:
		e.Status = 503
	}
	e.NoRetry = true
	if op == upstream.OpRefresh {
		e.Msg = "credential refresh declined by upstream"
	}
	return e
}

func (h *Handler) refreshForDispatch(a *auth.Auth) (bool, error, *upstream.Error) {
	if !a.NeedsRefresh(h.cfg.RefreshSkew) {
		return false, nil, nil
	}
	if wait := h.OperationWait(a, upstream.OpRefresh); wait > 0 {
		return false, nil, &upstream.Error{Status: 429, Kind: upstream.ErrSoftRate, Msg: "credential refresh is temporarily paused", RetryAfter: wait, NoRetry: true}
	}
	if stop := h.BeforeSend(a, upstream.OpRefresh); stop != nil {
		return false, nil, stop
	}
	rt := a.RefreshTokenValue()
	did, err := h.cfg.Upstream.RefreshTokenIfNeeded(a, h.cfg.RefreshSkew)
	if upstream.IsRevokedRefresh(err) {
		h.RevokeRefresh(a, rt)
		return false, err, &upstream.Error{Status: 403, Kind: upstream.ErrSessionDead, NoRetry: true, Msg: "refresh credential revoked; sign in again"}
	}
	return did, err, h.stopOnRefusal(a, upstream.OpRefresh, err)
}

// Keep a separate maintenance deadline. A refusal from a single endpoint
// must not turn into an account-wide ban on unrelated user conversations.
func (h *Handler) pauseMaintenanceOnChatError(a *auth.Auth, e *upstream.Error) {
	if e != nil && e.Kind == upstream.ErrWafBlock {
		h.MaintenanceRefused(a, e, false)
	}
}

// FirewallWait is used by account-less login requests on the same gateway.
func (h *Handler) FirewallWait() time.Duration { return h.wafIP.remaining() }

func (h *Handler) firewallStop() *dispatchRefusal {
	if wait := h.wafIP.remaining(); wait > 0 {
		return &dispatchRefusal{503, "waf_ip_blocked", "Upstream firewall hold is active.", wait}
	}
	return nil
}

// BeforeSend rechecks queued work at the transport boundary. A local stop
// must not count as a new refusal or change the release time.
func (h *Handler) BeforeSend(a *auth.Auth, op string) *upstream.Error {
	if h.globalCredentialBlocked(a) {
		return &upstream.Error{Status: 403, Kind: upstream.ErrClient, Msg: "global access is disabled", NoRetry: true, LocalStop: true}
	}
	wait := h.wafIP.remaining()
	if wait == 0 {
		wait, _ = h.restrict.paused(a.Realm())
	}
	if wait == 0 && op != "" {
		wait = h.OperationWait(a, op)
	}
	if wait > 0 {
		return &upstream.Error{Status: 503, Kind: upstream.ErrClient, Msg: "dispatch temporarily paused", NoRetry: true, LocalStop: true, RetryAfter: wait}
	}
	if wait := h.cfg.Pool.ExplicitWait(a, ""); wait > 0 {
		return &upstream.Error{Status: 429, Kind: upstream.ErrSoftRate, Msg: "upstream wait is active", NoRetry: true, LocalStop: true, RetryAfter: wait}
	}
	if !h.cfg.Pool.DispatchStillAllowed(a) {
		return &upstream.Error{Status: 403, Kind: upstream.ErrClient, Msg: "account unavailable", NoRetry: true, LocalStop: true}
	}
	return nil
}

func (h *Handler) RevokeRefresh(a *auth.Auth, token string) {
	h.cfg.Pool.RevokeRefresh(a, token)
}
