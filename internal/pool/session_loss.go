package pool

import (
	"log"
	"time"
)

// Each region currently has one shared egress. Keep transient dispatch holds
// separate from persistent credential revocations and account restrictions.
// With a threshold of two distinct accounts we only need the latest hit.
type sessionLoss struct {
	uid       string
	at, until time.Time
}

func (p *Pool) lossLocked(realm string) *sessionLoss {
	if realm == "global" {
		return &p.globalLoss
	}
	return &p.cnLoss
}

func (p *Pool) SessionLossWait(realm string) time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return max(0, time.Until(p.lossLocked(realm).until))
}

// NoteSessionLoss accepts only a verified 12153 for the login used on the wire.
// Existing in-flight responses never extend an active pause.
func (p *Pool) NoteSessionLoss(login LoginAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[login.UID]
	if !e.matchesLogin(login) || e.disabled || e.paused || e.credentialPaused() {
		return
	}
	now := time.Now()
	realm := storedRegion(e.a)
	s := p.lossLocked(realm)
	if now.Before(s.until) || login.started.Before(s.until) {
		return
	}
	if s.uid != "" && s.uid != login.UID && now.Sub(s.at) <= time.Minute {
		*s = sessionLoss{until: now.Add(2 * time.Minute)}
		p.stopQueuedLocked(e)
		log.Printf("WARN: [pool] two separate 12153 session losses in one minute, realm=%s paused for 2m", realm)
		return
	}
	s.uid, s.at = login.UID, now
}
