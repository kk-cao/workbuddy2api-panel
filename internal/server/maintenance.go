package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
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
	return !paused && h.cfg.Pool.SessionLossWait(a.Realm()) == 0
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

func (h *Handler) CheckDeniedSession(a *auth.Auth, bearer string, wait time.Duration) bool {
	if a == nil || bearer == "" {
		return false
	}
	p := h.cfg.Pool
	login := p.LoginAttempt(a)
	if bearer != "Bearer "+a.AccessTokenValue() || !p.LoginCurrent(login) {
		return true
	}
	return p.CheckDeniedSession(login, bearer, wait) || !p.LoginCurrent(login)
}

// One response, one decision. Keep the ordinary near-expiry balance
// renewal path, but never exchange a credential after a session denial.
func (h *Handler) MaintenanceAuthGuard(a *auth.Auth, op string) func(*upstream.Error) bool {
	login := h.cfg.Pool.LoginAttempt(a)
	return func(e *upstream.Error) bool {
		if !h.cfg.Pool.LoginCurrent(login) {
			return true
		}
		if op == upstream.OpRefresh {
			// The exchange leader owns revocation and persistence. Count the
			// actual denial here, before waiting callers see the shared error.
			if e.Code == 12153 {
				h.cfg.Pool.NoteSessionLoss(login)
			}
			return false
		}
		if op == upstream.OpBalance && a.NeedsRefresh(auth.DefaultRefreshSkew) && !e.UnverifiedSession() && e.Kind != upstream.ErrSessionDead && e.Code != 12153 && !upstream.MaintenanceStopped(e) {
			return false
		}
		h.stopAuth(login, e)
		return true
	}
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

// prepareDispatch shares the exact credential and cancellation checks between
// chat and search. A failed refresh never falls through to a different login.
func (h *Handler) prepareDispatch(ctx context.Context, a *auth.Auth) (pool.LoginAttempt, *upstream.Error) {
	login := h.cfg.Pool.LoginAttempt(a)
	if ctx.Err() != nil {
		return login, cancelledDispatch()
	}
	if stop := h.BeforeSend(a, ""); stop != nil {
		return login, stop
	}
	// Even a long-lived bearer can be rotating during manual keepalive.
	// Join that exchange before building the request, including its profile check.
	if !a.NeedsRefresh(h.cfg.RefreshSkew) && !h.cfg.Upstream.RefreshInProgress(a) {
		return h.cfg.Pool.LoginAttempt(a), nil
	}
	if wait := h.OperationWait(a, upstream.OpRefresh); wait > 0 {
		return login, &upstream.Error{Status: 429, Kind: upstream.ErrSoftRate, Msg: "credential refresh is temporarily paused", RetryAfter: wait, NoRetry: true}
	}
	if stop := h.BeforeSend(a, upstream.OpRefresh); stop != nil {
		return login, stop
	}
	if ctx.Err() != nil {
		return login, cancelledDispatch()
	}
	rt := a.RefreshTokenValue()
	did, err := h.cfg.Upstream.RefreshForDispatch(ctx, a, h.cfg.RefreshSkew)
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return login, cancelledDispatch()
	}
	if upstream.IsRevokedRefresh(err) {
		h.RevokeRefresh(a, rt)
		return login, &upstream.Error{Status: 403, Kind: upstream.ErrSessionDead, NoRetry: true, Msg: "refresh credential revoked; sign in again"}
	}
	if err != nil && h.cfg.Upstream.RefreshUnavailable(a, err) {
		var detail *upstream.Error
		if !errors.As(err, &detail) || detail.Kind != upstream.ErrSessionDead && !detail.AccountRestricted() {
			h.cfg.Pool.StopRenewal(login, "unverified", true)
		}
	}
	if upstream.IsAuthRejected(err) {
		var ue *upstream.Error
		if errors.As(err, &ue) {
			return login, h.stopAuth(login, ue)
		}
	}
	if stop := h.stopOnRefusal(a, upstream.OpRefresh, err); stop != nil {
		return login, stop
	}
	if err != nil {
		// A temporary or uncertain exchange is not proof of a dead session.
		// Back off the failed operation without moving this request to another user.
		if !h.cfg.Pool.DispatchStillAllowed(a) {
			return login, credentialStop()
		}
		h.cfg.Pool.HoldOperation(a, upstream.OpRefresh, time.Minute)
		return login, &upstream.Error{Status: 503, Kind: upstream.ErrClient, NoRetry: true, RetryAfter: time.Minute, Msg: "credential refresh unavailable; check account status"}
	}
	if ctx.Err() != nil {
		return login, cancelledDispatch()
	}
	if !h.cfg.Pool.DispatchStillAllowed(a) {
		return login, credentialStop()
	}
	if did {
		if h.cfg.Pool.ClearSessionDeadForGen(a.UID, login.Gen) && a.FilePath != "" && !h.cfg.Upstream.HasSavedRefresh(a) {
			if err := a.SaveAtomic(); err != nil {
				return login, &upstream.Error{Status: 503, NoRetry: true, LocalStop: true, Msg: "could not persist refreshed credentials"}
			}
		}
	}
	// The leader may have finished between the time check and the join.
	return h.cfg.Pool.LoginAttempt(a), nil
}

func cancelledDispatch() *upstream.Error {
	return &upstream.Error{Status: 499, Kind: upstream.ErrClient, LocalStop: true, NoRetry: true, Msg: "request cancelled"}
}
func credentialStop() *upstream.Error {
	return &upstream.Error{Status: 403, Kind: upstream.ErrClient, LocalStop: true, NoRetry: true, Msg: "login changed or unavailable"}
}

// A gateway 401 is ambiguous. An explicit 12153 describes this session,
// while an account restriction survives a replacement login.
func (h *Handler) stopAuth(login pool.LoginAttempt, ue *upstream.Error) *upstream.Error {
	stop := *ue
	stop.NoRetry = true
	stop.Status = http.StatusServiceUnavailable
	if ue.Kind == upstream.ErrSessionDead || ue.Code == 12153 {
		if ue.Code == 12153 && ue.Operation != upstream.OpRefresh && upstream.IsAuthRejected(ue) {
			h.cfg.Pool.NoteSessionLoss(login)
		}
		h.cfg.Pool.DisableSession(login)
		stop.Kind = upstream.ErrSessionDead
		stop.Msg = "upstream session is no longer valid; check account status"
	} else if ue.SessionDenialHandled() || ue.UnverifiedSession() && h.cfg.Pool.CheckDeniedSession(login, "", ue.RetryAfter) {
		stop.Msg = "upstream session needs verification"
	} else {
		stop.RetryAfter = max(ue.RetryAfter, h.cfg.Pool.HoldUnauthorized(login, ue.RetryAfter))
		if upstream.IsGatewayPage401(ue) {
			h.cfg.Pool.DeferRenewalProbe(login)
		}
		stop.Msg = "upstream authentication failed; check login status before sending another request"
	}
	return &stop
}

func (h *Handler) handleFrameFailure(a *auth.Auth, login pool.LoginAttempt, incident *incidents, realm, model string, e *upstream.Error) *upstream.Error {
	h.cfg.Upstream.ObserveFrame(a, e)
	if upstream.IsAuthRejected(e) {
		return h.stopAuth(login, e)
	}
	incident.note(&h.dispatch, realm, model, e)
	h.pauseMaintenanceOnChatError(a, e)
	if e.Status != http.StatusForbidden || e.Kind != upstream.ErrClient {
		h.applyErrorPolicy(login, e.Kind, e.Msg, model, e)
	}
	if upstream.IsAccountRestriction(e.Msg) {
		h.noteAccountRestriction(a.Realm(), a.UID)
	}
	return e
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
	wait, _ := h.restrict.paused(a.Realm())
	wait = max(wait, h.wafIP.remaining(), h.cfg.Pool.SessionLossWait(a.Realm()))
	if op != "" {
		wait = max(wait, h.OperationWait(a, op))
	}
	if wait > 0 {
		return &upstream.Error{Status: 503, Kind: upstream.ErrClient, Msg: "dispatch temporarily paused", NoRetry: true, LocalStop: true, RetryAfter: wait}
	}
	if wait := h.cfg.Pool.ExplicitWait(a, ""); wait > 0 {
		return &upstream.Error{Status: 429, Kind: upstream.ErrSoftRate, Msg: "upstream wait is active", NoRetry: true, LocalStop: true, RetryAfter: wait}
	}
	if wait := h.cfg.Pool.LoginWait(a); wait > 0 {
		return &upstream.Error{Status: 503, Kind: upstream.ErrClient, Msg: "login temporarily unavailable", NoRetry: true, LocalStop: true, RetryAfter: wait}
	}
	if !h.cfg.Pool.DispatchStillAllowed(a) {
		return &upstream.Error{Status: 403, Kind: upstream.ErrClient, Msg: "account unavailable", NoRetry: true, LocalStop: true}
	}
	return nil
}

func (h *Handler) RevokeRefresh(a *auth.Auth, token string) {
	h.cfg.Pool.RevokeRefresh(a, token)
}
