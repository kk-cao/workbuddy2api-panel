package scheduler

// balance_401.go 余额探测 401 的登录态求证：通过 RefreshToken 区分会话真死（12153）与
// 降级 token（billing 401 但 refresh 可换新），仅前者的过期 AT 才喂 NoteSessionDead。

import (
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

const authHealBackoff = 30 * time.Minute

type authHealStamp struct {
	at  time.Time
	gen uint64
}

func (s *Scheduler) noteBalanceAuthFailure(a *auth.Auth, uid string, probeErr error) {
	var ue *upstream.Error
	if !errors.As(probeErr, &ue) || ue.Status != http.StatusUnauthorized {
		return
	}
	if a.RefreshTokenValue() == "" {
		return
	}
	release := s.beginRenewal(a)
	if release == nil {
		return
	}
	defer release()
	credGen := s.cfg.Pool.CredGenFor(a)
	if credGen == 0 {
		return
	}
	label := logfmt.Label(uid, a.NicknameValue())
	// 降级 token 刷新成功与「RT 失效但 AT 仍有效」均进入退避窗口，避免每 5 分钟白刷；
	// 真死号不进入退避，确保连续失败按原阈值及时禁用。
	if !s.allowAuthHeal(uid, credGen) {
		s.logAuthSkipOnce(uid, label)
		return
	}
	if !s.canMaintain(a) || upstream.MaintenanceStopped(probeErr) || s.cfg.Upstream.OperationWait(a, upstream.OpRefresh) > 0 {
		return
	}
	rt := a.RefreshTokenValue()
	rerr := s.cfg.Upstream.RefreshToken(a)
	if upstream.IsRevokedRefresh(rerr) {
		s.cfg.Pool.RevokeRefresh(a, rt)
		return
	}
	if rerr != nil {
		s.cfg.Upstream.ObserveRefreshError(a, rerr)
	}
	if rerr == nil {
		cleared := s.cfg.Pool.ClearSessionDeadForGen(uid, credGen)
		if cleared && !s.cfg.Upstream.HasSavedRefresh(a) {
			if serr := a.SaveAtomic(); serr != nil {
				log.Printf("balance %s: 401 后刷新成功但落盘失败: %v", label, serr)
			}
		}
		if cleared {
			s.noteAuthHeal(uid, credGen)
			log.Printf("balance %s: 401 经 refresh 求证为降级 token（会话仍活），已换新 token 并清 session dead 计数", label)
		}
		return
	}
	var re *upstream.Error
	if errors.As(rerr, &re) && re.Kind == upstream.ErrSessionDead {
		// SessionDeadFails>0 例外：已真打过 401 且 refresh 求证死亡，JWT exp 不代表可用（#296）。
		usable := upstream.SessionDeadButUsable(a)
		if st, ok := s.cfg.Pool.Status(uid); ok && st.SessionDeadFails > 0 {
			usable = false
		}
		kind := upstream.RefreshDeadKind(rerr)
		if usable {
			if s.cfg.Pool.MarkRenewDeadForGen(uid, credGen, kind) {
				s.noteAuthHeal(uid, credGen)
				log.Printf("balance %s: refresh token 已失效（kind=%s）但 access token 仍有效，不计 session dead", label, kind)
			}
			return
		}
		if fails, disabled := s.cfg.Pool.NoteSessionDeadForGen(uid, credGen); disabled {
			log.Printf("balance %s: 连续 %d 次 401 且 refresh 判死（kind=%s）— 禁用（需重新登录）", label, pool.SessionDeadThreshold(), kind)
			return
		} else if fails > 0 {
			log.Printf("balance %s: 401 且 refresh 判死（kind=%s，计入 session dead 计数，连续 %d 次将禁用）", label, kind, pool.SessionDeadThreshold())
		}
		return
	}
	log.Printf("balance %s: 401 但 refresh 失败（非 session dead，不计罚）: %v", label, rerr)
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
