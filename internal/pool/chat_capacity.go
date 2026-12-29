package pool

import (
	"context"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// Queues are independent. No polling or worker goroutine while idle.
const maxWaitingChats = 16

type chatWaiters struct {
	count   int
	changed chan struct{}
	epoch   uint64
}

func (p *Pool) waitersLocked(realm string) *chatWaiters {
	if realm == "global" {
		return &p.globalWaiters
	}
	return &p.cnWaiters
}

func (q *chatWaiters) wake() {
	if q.changed != nil {
		close(q.changed)
		q.changed = nil
	}
}

// Even a short pause followed by immediate resume invalidates outstanding work.
func (p *Pool) stopQueuedLocked(e *entry) {
	q := p.waitersLocked(e.a.Realm())
	q.epoch++
	q.wake()
}

// ChatLease belongs to the selected entry, even if its UID is later reused.
// Interrupted means that the pool changed while waiting. Do not retry the turn.
type ChatLease struct {
	Account     *auth.Auth
	Interrupted bool
	pool        *Pool
	slot        *entry
}

func (l *ChatLease) Release() {
	if l.pool == nil {
		return
	}
	p := l.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if l.slot != nil {
		p.releaseLocked(l.slot)
		l.slot = nil
	}
}

// ReserveChat reserves a specific selection on the legacy retry and fallback paths.
func (p *Pool) ReserveChat(a *auth.Auth) ChatLease {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[a.UID]
	if e == nil || e.a != a || p.inFlightFull(e) {
		return ChatLease{}
	}
	return p.leaseLocked(e)
}

func (p *Pool) leaseLocked(e *entry) ChatLease {
	e.inFlight.Add(1)
	return ChatLease{Account: e.a, slot: e, pool: p}
}

// AcquireChat atomically selects and reserves one slot for a new single-realm
// request. A local wait has no network side effects and consumes no attempt.
func (p *Pool) AcquireChat(ctx context.Context, realm, model, stickyUID string, maxWait time.Duration) ChatLease {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil || (realm != "cn" && realm != "global") {
		return ChatLease{}
	}
	reserve := func() ChatLease {
		if e := p.byUID[stickyUID]; stickyUID != "" && e != nil && e.a.Realm() == realm {
			if p.pickByUIDLocked(stickyUID, model, true) != nil {
				return p.leaseLocked(e)
			}
		}
		if a := p.pickLocked(nil, model, realm); a != nil {
			return p.leaseLocked(p.byUID[a.UID])
		}
		return ChatLease{}
	}
	if lease := reserve(); lease.Account != nil || maxWait <= 0 {
		return lease
	}
	q := p.waitersLocked(realm)
	active, full := p.capacityLocked(realm, model, time.Now())
	if active == 0 || full != active || q.count >= maxWaitingChats {
		return ChatLease{}
	}
	// Reuse the transient login checks used by responses, including in-place
	// rotation. Never persist these snapshots or include them in diagnostics.
	logins := make([]LoginAttempt, 0, active)
	for _, e := range p.byUID {
		if !e.disabled && !e.paused && e.a.Realm() == realm {
			logins = append(logins, snapshotLogin(e.a, e.credGen))
		}
	}
	epoch := q.epoch
	q.count++
	defer func() { q.count-- }()
	deadline := time.Now().Add(maxWait)
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	for {
		if q.changed == nil {
			q.changed = make(chan struct{})
		}
		wake := q.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-wake:
		}
		p.mu.Lock()
		now := time.Now()
		if ctx.Err() != nil {
			return ChatLease{}
		}
		if epoch != q.epoch {
			return ChatLease{Interrupted: true}
		}
		if !now.Before(deadline) {
			return ChatLease{}
		}
		n, busy := p.capacityLocked(realm, model, now)
		if n != active {
			return ChatLease{Interrupted: true}
		}
		if busy == n {
			continue
		}
		for _, login := range logins {
			if !p.byUID[login.UID].matchesLogin(login) {
				return ChatLease{Interrupted: true}
			}
		}
		return reserve()
	}
}
