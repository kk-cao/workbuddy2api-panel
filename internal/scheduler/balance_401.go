package scheduler

// 余额接口只允许一次普通 401 的合并求证。明确拒绝、禁止重试和
// 不确定的换发结果都不能通过再次发送旧 RT 来确认。

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

const authHealBackoff = 30 * time.Minute

type authHealStamp struct {
	at  time.Time
	gen uint64
}

// PrepareBalance is shared by a balance sweep and the single-account button.
// The result is true when the caller used its one opportunity to renew.
func (s *Scheduler) PrepareBalance(ctx context.Context, a *auth.Auth) (bool, error) {
	if ctx.Err() != nil || !s.canMaintain(a) || s.operationHeld(a, upstream.OpBalance) {
		return false, upstream.ErrMaintenancePaused
	}
	if a.ActiveLogin() && !s.cfg.Upstream.RefreshInProgress(a) {
		return false, nil
	}
	if err := s.renewExpiredForBalance(ctx, a); err != nil {
		return false, err
	}
	if ctx.Err() != nil || !a.ActiveLogin() || !s.canMaintain(a) || s.operationHeld(a, upstream.OpBalance) {
		return false, upstream.ErrMaintenancePaused
	}
	return true, nil
}

// An already expired bearer cannot validate the login.
func (s *Scheduler) renewExpiredForBalance(ctx context.Context, a *auth.Auth) error {
	if a.RefreshTokenValue() == "" || ctx.Err() != nil {
		return upstream.ErrMaintenancePaused
	}
	job, leader := s.beginRenewal(ctx, a)
	if !leader {
		// A keepalive can finish while a manual balance read is waiting.
		// Continue only after confirmed success and a fresh policy check by the caller.
		if job != nil && job.renewed && ctx.Err() == nil {
			return nil
		}
		return upstream.ErrMaintenancePaused
	}
	defer s.endRenewal(a, job)
	if ctx.Err() != nil || !s.canMaintain(a) || !s.cfg.Pool.MaintenanceIdle(a) || s.operationHeld(a, upstream.OpRefresh) || s.operationHeld(a, upstream.OpBalance) {
		return upstream.ErrMaintenancePaused
	}
	if a.ActiveLogin() && !s.cfg.Upstream.RefreshInProgress(a) {
		return nil
	}
	login := s.cfg.Pool.LoginAttempt(a)
	if !s.allowAuthHeal(login.UID, login.Gen) {
		return upstream.ErrMaintenancePaused
	}
	did, err := s.cfg.Upstream.RefreshExpiredForBalance(ctx, a)
	if err != nil {
		if ctx.Err() == nil || !errors.Is(err, ctx.Err()) {
			s.renewalFailure(a, login, err, false)
		}
		return err
	}
	if did && s.cfg.Pool.ClearSessionDeadForGen(login.UID, login.Gen) {
		s.noteAuthHeal(login.UID, login.Gen)
		job.renewed = true
	}
	return nil
}

func (s *Scheduler) noteBalanceAuthFailure(ctx context.Context, a *auth.Auth, login pool.LoginAttempt, probeErr error, allowRenewal bool) {
	uid, credGen := login.UID, login.Gen
	var ue *upstream.Error
	if !errors.As(probeErr, &ue) || !upstream.IsAuthRejected(probeErr) || ue.SessionDenialHandled() {
		return
	}
	if ue.Kind == upstream.ErrSessionDead || ue.Code == 12153 {
		s.cfg.Pool.DisableSession(login)
		return
	}
	// Standalone schedulers may run without the server maintenance policy.
	if ue.UnverifiedSession() && s.cfg.Pool.CheckDeniedSession(login, "", ue.RetryAfter) {
		return
	}
	// A rejection is still evidence when the job has been cancelled or
	// already exchanged credentials. Do not trigger a second renewal.
	if !allowRenewal || ctx.Err() != nil || upstream.MaintenanceStopped(probeErr) {
		s.cfg.Pool.HoldUnauthorized(login, ue.RetryAfter)
		return
	}
	if a.RefreshTokenValue() == "" {
		return
	}
	job, leader := s.beginRenewal(ctx, a)
	if !leader {
		return
	}
	defer s.endRenewal(a, job)
	if !s.cfg.Pool.LoginCurrent(login) {
		return
	}
	if upstream.IsGatewayPage401(probeErr) && !a.NeedsRefresh(auth.DefaultRefreshSkew) {
		s.cfg.Pool.HoldUnauthorized(login, ue.RetryAfter)
		s.cfg.Pool.DeferRenewalProbe(login)
		log.Printf("balance realm=%s: gateway 401, premature renewal suppressed", a.Realm())
		return
	}
	if s.cfg.Pool.RenewalProbeDeferred(a) {
		return
	}
	label := a.Realm()
	if !s.allowAuthHeal(uid, credGen) {
		s.logAuthSkipOnce(uid, label)
		return
	}
	if ctx.Err() != nil || !s.canMaintain(a) || s.operationHeld(a, upstream.OpRefresh) {
		return
	}
	if !s.cfg.Pool.LoginCurrent(login) {
		return
	}
	rerr := s.cfg.Upstream.RefreshForBalance(ctx, a)
	if rerr != nil {
		s.renewalFailure(a, login, rerr, true)
		return
	}
	if s.cfg.Pool.ClearSessionDeadForGen(uid, credGen) {
		s.noteAuthHeal(uid, credGen)
		job.renewed = true
		log.Printf("balance realm=%s: access renewed after authentication failure", label)
	}
}

// Only the leader of a physical renewal records its outcome, while still
// holding beginRenewal. No error text or account identifier enters the log.
func (s *Scheduler) renewalFailure(a *auth.Auth, login pool.LoginAttempt, err error, accessRejected bool) {
	kind := upstream.RefreshDeadKind(err)
	log.Printf("renewal realm=%s kind=%s", a.Realm(), kind)
	if upstream.IsRevokedRefresh(err) {
		s.cfg.Pool.RevokeLogin(login)
		return
	}
	s.cfg.Upstream.ObserveRefreshError(a, err)
	var ue *upstream.Error
	if errors.As(err, &ue) && !ue.LocalStop {
		if ue.Kind == upstream.ErrSessionDead || ue.Code == 12153 && ue.Status < 500 {
			s.cfg.Pool.StopRenewal(login, kind, accessRejected)
			return
		}
		if upstream.IsAuthRejected(err) {
			s.cfg.Pool.HoldUnauthorized(login, ue.RetryAfter)
		}
	}
	if s.cfg.Upstream.RefreshUnavailable(a, err) {
		s.cfg.Pool.StopRenewal(login, "unverified", true)
	}
}

func (s *Scheduler) allowAuthHeal(uid string, gen uint64) bool {
	s.authHealMu.Lock()
	defer s.authHealMu.Unlock()
	if t, ok := s.authHealAt[uid]; ok {
		if t.gen == gen && time.Since(t.at) < authHealBackoff {
			return false
		}
		delete(s.authHealAt, uid)
		delete(s.authSkipLogged, uid)
	}
	return true
}

func (s *Scheduler) noteAuthHeal(uid string, gen uint64) {
	s.authHealMu.Lock()
	defer s.authHealMu.Unlock()
	if s.authHealAt == nil {
		s.authHealAt = make(map[string]authHealStamp)
	}
	if s.authHealAt[uid].gen > gen {
		return
	}
	s.authHealAt[uid] = authHealStamp{time.Now(), gen}
	delete(s.authSkipLogged, uid)
}

func (s *Scheduler) clearAuthHeal(uid string, gen uint64) {
	s.authHealMu.Lock()
	defer s.authHealMu.Unlock()
	if s.authHealAt[uid].gen > gen {
		return
	}
	delete(s.authHealAt, uid)
	delete(s.authSkipLogged, uid)
}

func (s *Scheduler) logAuthSkipOnce(uid, label string) {
	s.authHealMu.Lock()
	if s.authSkipLogged[uid] {
		s.authHealMu.Unlock()
		return
	}
	if s.authSkipLogged == nil {
		s.authSkipLogged = make(map[string]bool)
	}
	s.authSkipLogged[uid] = true
	s.authHealMu.Unlock()
	log.Printf("balance %s: 401（%s 内已求证过登录态，本轮跳过 refresh；本窗口内后续跳过不再重复记录）", label, authHealBackoff)
}
