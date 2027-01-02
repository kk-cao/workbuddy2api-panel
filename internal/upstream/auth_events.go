package upstream

import (
	"errors"
	"fmt"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// One process-local ring, independent of the general request archive. Only
// constant labels, selected numeric codes and timing data may enter a record.
// The correlation label is randomized on every start and never uses a token.
const authHistorySize = 64

var authLabelSeed = maphash.MakeSeed()

type AuthEvent struct {
	Sequence  uint64    `json:"sequence"`
	Started   time.Time `json:"started"`
	Observed  time.Time `json:"observed"`
	Region    string    `json:"region"`
	Account   string    `json:"account"`
	Operation string    `json:"operation"`
	Source    string    `json:"source"`
	Attempt   uint64    `json:"attempt"`
	InFlight  int64     `json:"in_flight"`
	HTTP      int       `json:"http"`
	Code      int       `json:"code"`
	WaitMS    int64     `json:"wait_ms"`
	Result    string    `json:"result"`
}

type authHistory struct {
	attempts atomic.Uint64
	active   atomic.Int64
	mu       sync.Mutex
	next     uint64
	count    int
	archive  *authArchive
	stopped  bool
	entries  [authHistorySize]AuthEvent
}

type authAttempt struct {
	// In-memory only. Only maintenance calls need a request-bound observer.
	guard    maintenanceAuthGuard
	started  time.Time
	number   uint64
	inFlight int64
}

// Number actual transport invocations, including successes. A zero attempt
// represents a local decision or an observation within an existing stream.
func (c *Client) beginAttempt() authAttempt {
	return authAttempt{started: time.Now().UTC(), number: c.history.attempts.Add(1), inFlight: c.history.active.Add(1)}
}

func (c *Client) endAttempt() { c.history.active.Add(-1) }

func (c *Client) AuthEvents() []AuthEvent {
	if c == nil {
		return nil
	}
	h := &c.history
	h.mu.Lock()
	defer h.mu.Unlock()
	count := uint64(h.count)
	out := make([]AuthEvent, 0, count)
	for i := h.next - count; i < h.next; i++ {
		out = append(out, h.entries[i%authHistorySize])
	}
	return out
}

func (c *Client) recordAuth(a *auth.Auth, attempt authAttempt, op, source string, status int, err error) {
	var ue *Error
	var cut *interruptedResponse
	if errors.As(err, &cut) {
		ue = cut.policy
	} else {
		errors.As(err, &ue)
	}
	identityConflict := errors.Is(err, errProfileIdentity)
	if !identityConflict && op != OpRefresh && (ue == nil || ue.LocalStop ||
		!IsAuthRejected(ue) && ue.Status != 401 && ue.Status != 403 && ue.Status != 429 && ue.Code != 403 && ue.Code != 429 && ue.Code != 6023 && !ue.AccountRestricted() && !ue.NoRetry && ue.RetryAfter <= 0) {
		return
	}
	event := AuthEvent{Started: attempt.started, Observed: time.Now().UTC(), Operation: op, Source: source, Attempt: attempt.number, InFlight: attempt.inFlight, HTTP: status}
	if event.Started.IsZero() {
		event.Started = event.Observed
	}
	if a != nil {
		event.Region = "cn"
		if a.RealmStored() == "global" || auth.ResolveRealm("", a.DomainValue()) == "global" {
			event.Region = "global"
		}
		event.Account = fmt.Sprintf("%016x", maphash.String(authLabelSeed, event.Region+"/"+a.UID))
	}
	if ue != nil {
		event.WaitMS = max(0, ue.RetryAfter.Milliseconds())
	}
	if ue != nil && !ue.LocalStop {
		if status == 0 && ue.Status >= 100 && ue.Status <= 599 {
			event.HTTP = ue.Status
		}
		switch ue.Code {
		case 401, 403, 429, 6004, 6023, 10001, 11128, 11140, 11158, 12153, 14024:
			event.Code = ue.Code
		}
	}
	switch {
	case err == nil:
		event.Result = "renewed"
	case identityConflict:
		event.Result = "identity_mismatch"
	case errors.Is(err, auth.ErrRotationUnsaved):
		event.Result = "write_failed"
	case errors.Is(err, auth.ErrRefreshBusy):
		event.Result = "busy"
	case errors.Is(err, auth.ErrRefreshSpent):
		event.Result = "replay_blocked"
	case errors.Is(err, auth.ErrCredentialChanged) || errors.Is(err, auth.ErrRetired):
		event.Result = "credential_changed"
	case ue != nil && ue.LocalStop && ue.RetryAfter > 0:
		event.Result = "deferred"
	case ue != nil && ue.LocalStop:
		event.Result = "local_stop"
	case cut != nil:
		event.Result = "incomplete"
	case ue != nil && ue.Status >= 500 && err != nil:
		event.Result = "unconfirmed"
	case ue != nil && (ue.AccountRestricted() || IsAccountRestriction(ue.Msg)):
		event.Result = "restricted"
	case ue != nil && (ue.Status == 429 || ue.Code == 429 || ue.Kind == ErrSoftRate):
		event.Result = "rate_limited"
	case op == OpRefresh && IsSafeRefreshRetry(err):
		event.Result = "not_sent"
	case op == OpRefresh:
		event.Result = RefreshDeadKind(err)
		if event.Result == "unknown" {
			event.Result = "unconfirmed"
		}
	case ue != nil && (ue.Kind == ErrSessionDead || ue.Code == 12153):
		event.Result = "session_invalid"
	case ue != nil && ue.UnverifiedSession():
		event.Result = "session_rejected"
	case IsAuthRejected(err):
		event.Result = "auth_rejected"
	default:
		event.Result = "refused"
	}
	h := &c.history
	h.mu.Lock()
	defer h.mu.Unlock()
	event.Sequence = h.next + 1
	h.entries[h.next%authHistorySize] = event
	h.next++
	h.count = min(h.count+1, authHistorySize)
	if store := h.archive; store != nil && !store.cleanupOnly {
		if h.stopped {
			store.lost.Add(1)
			return
		}
		store.pending.Add(1)
		select {
		case store.queue <- event:
		default:
			store.pending.Add(-1)
			store.lost.Add(1)
		}
	}
}

// ObserveFrame records the actual HTTP success separately from a refusal
// carried in the stream. No extra transport attempt occurred.
func (c *Client) ObserveFrame(a *auth.Auth, err *Error) {
	if c != nil && err != nil {
		c.recordAuth(a, authAttempt{}, "chat", "frame", 200, err)
	}
}
