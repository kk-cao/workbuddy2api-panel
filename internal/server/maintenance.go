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
	// Realm() falls back to CN when the global switch is off. Never use that
	// fallback to send a stored US account to a CN maintenance endpoint.
	if (!h.cfg.GlobalEnabled || !auth.GlobalEnabled()) &&
		(a.RealmStored() == "global" || auth.ResolveRealm("", a.DomainValue()) == "global") {
		return false
	}
	_, paused := h.restrict.paused(a.Realm())
	return !paused
}

func (h *Handler) OperationWait(a *auth.Auth, op string) time.Duration {
	return h.cfg.Pool.OperationWait(a, op)
}

func (h *Handler) MaintenanceRefused(a *auth.Auth, e *upstream.Error, restricted bool) {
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
	if e == nil {
		return nil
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
	did, err := h.cfg.Upstream.RefreshTokenIfNeeded(a, h.cfg.RefreshSkew)
	return did, err, h.stopOnRefusal(a, upstream.OpRefresh, err)
}

// Keep a separate maintenance deadline. A refusal from a single endpoint
// must not turn into an account-wide ban on unrelated user conversations.
func (h *Handler) pauseMaintenanceOnChatError(a *auth.Auth, e *upstream.Error) {
	if e != nil && e.Kind == upstream.ErrWafBlock {
		h.MaintenanceRefused(a, e, false)
	}
}
