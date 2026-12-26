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

func (h *Handler) MaintenanceRefused(a *auth.Auth, e *upstream.Error, restricted bool) {
	wait := e.RetryAfter
	if reset, ok := upstream.ParseRateReset(e.Msg); ok {
		wait = max(wait, time.Until(reset))
	}
	if wait <= 0 {
		// With no resumption time, skip at least the next regular poll.
		wait = max(h.softCooldown(), time.Hour)
		if e.Status == 403 || e.Code == 403 {
			wait = max(wait, 6*time.Hour)
		}
	}
	if h.cfg.Pool.StopMaintenance(a, wait, restricted) {
		h.noteAccountRestriction(a.Realm(), a.UID)
	}
}

// Keep a separate maintenance deadline. A refusal from a single endpoint
// must not turn into an account-wide ban on unrelated user conversations.
func (h *Handler) pauseMaintenanceOnChatError(a *auth.Auth, e *upstream.Error) {
	if e != nil && (e.Status == 403 || e.Status == 429 || e.Kind == upstream.ErrSoftRate || e.RetryAfter > 0) {
		h.MaintenanceRefused(a, e, false)
	}
}
