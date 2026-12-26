package server

import (
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// MaxRotate limits account changes. This also bounds same-account retries,
// queue waits and other paths that do not consume a rotation.
const maxChatAttempts = 5
const retryWindow = 30 * time.Second
const toolReplayWindow = 2 * time.Minute
const maxDispatchEntries = 1024

type dispatchState struct {
	mu       sync.Mutex
	requests map[[32]byte]*requestEntry
	pauses   map[string]loadSignal
}
type requestEntry struct {
	active, tool bool
	attempts     int
	until        time.Time
}
type requestTicket struct {
	state *dispatchState
	key   [32]byte
	entry *requestEntry
	used  int
}
type loadSignal struct {
	first, until time.Time
	failures     int
	status       int
}
type dispatchRefusal struct {
	status        int
	code, message string
	wait          time.Duration
}

func (d dispatchRefusal) reply(w http.ResponseWriter, st *chatStat) {
	if d.wait > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(1+int64((d.wait-1)/time.Second), 10))
	}
	// Automatic retries of an ambiguous tool turn could repeat a side effect.
	w.Header().Set("X-Should-Retry", "false")
	writeOpenAIError(w, d.status, d.code, d.message)
	st.status, st.outcome = d.status, reqlog.OutcomeHTTPError
}

// Never use a guessed conversation ID or prompt similarity. An explicit
// request identity and identical bytes are both necessary for replay checks.
func requestIdentity(header http.Header, body []byte) ([32]byte, bool) {
	for _, name := range []string{"Idempotency-Key", "X-Conversation-Request-ID", "X-Request-ID"} {
		id := strings.TrimSpace(header.Get(name))
		if id == "" || len(id) > 512 {
			continue
		}
		data := sha256.Sum256(body)
		key := sha256.New()
		key.Write([]byte(name + "\x00" + id + "\x00"))
		key.Write(data[:])
		var k [32]byte
		key.Sum(k[:0])
		return k, true
	}
	return [32]byte{}, false
}

func (d *dispatchState) begin(header http.Header, body []byte, now time.Time) (requestTicket, *dispatchRefusal) {
	k, ok := requestIdentity(header, body)
	if !ok {
		return requestTicket{}, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.requests == nil {
		d.requests = make(map[[32]byte]*requestEntry)
	}
	e := d.requests[k]
	if e != nil {
		if e.active {
			return requestTicket{}, &dispatchRefusal{409, "request_in_progress", "This request is already running.", 0}
		}
		if !now.Before(e.until) {
			delete(d.requests, k)
			e = nil
		} else if e.tool {
			return requestTicket{}, &dispatchRefusal{409, "tool_replay_blocked", "Tool output was already sent. Check the previous result before starting a new turn.", 0}
		} else if e.attempts >= maxChatAttempts {
			return requestTicket{}, budgetExceeded(e.until.Sub(now))
		}
	}
	if e == nil {
		if len(d.requests) >= maxDispatchEntries {
			for k, old := range d.requests {
				if !old.active && !now.Before(old.until) {
					delete(d.requests, k)
				}
			}
		}
		if len(d.requests) >= maxDispatchEntries {
			return requestTicket{}, &dispatchRefusal{503, "request_history_busy", "Request tracking is full. Retry later.", time.Second}
		}
		e = &requestEntry{}
		d.requests[k] = e
	}
	e.active = true
	return requestTicket{d, k, e, e.attempts}, nil
}
func budgetExceeded(wait time.Duration) *dispatchRefusal {
	return &dispatchRefusal{429, "retry_budget_exhausted", "Too many attempts for this request. Retry later.", wait}
}
func (t requestTicket) finish(st *chatStat, tool bool, now time.Time) {
	if t.entry == nil {
		return
	}
	d := t.state
	d.mu.Lock()
	defer d.mu.Unlock()
	e := t.entry
	e.active = false
	if tool {
		e.tool = true
		e.until = now.Add(toolReplayWindow)
	} else if st.status >= 500 || st.status == 429 || st.status == 499 || st.outcome == reqlog.OutcomeInterrupted || st.outcome == reqlog.OutcomeStreamError {
		e.attempts += st.attempts
		if !now.Before(e.until) {
			e.until = now.Add(retryWindow)
		}
		if e.attempts == 0 {
			delete(d.requests, t.key)
		}
	} else {
		delete(d.requests, t.key)
	}
}

// Short circuit repeated overloads for the affected model and region only.
// A late success cannot erase a hold activated by simultaneous requests.
func (d *dispatchState) loadFailure(realm, model string, status int, explicit time.Duration, now time.Time) {
	if len(model) > 256 || model == "" {
		return
	}
	key := realm + ":" + strings.ToLower(model)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pauses == nil {
		d.pauses = map[string]loadSignal{}
	}
	s, exists := d.pauses[key]
	if !exists && len(d.pauses) >= maxDispatchEntries {
		for k, v := range d.pauses {
			if !now.Before(v.until) && now.Sub(v.first) >= retryWindow {
				delete(d.pauses, k)
			}
		}
		if len(d.pauses) >= maxDispatchEntries {
			return
		}
	}
	if now.Before(s.until) {
		if until := now.Add(explicit); explicit > 0 && until.After(s.until) {
			s.until = until
			s.status = status
			d.pauses[key] = s
		}
		return
	}
	if s.first.IsZero() || now.Sub(s.first) >= retryWindow || !s.until.IsZero() {
		s = loadSignal{first: now}
	}
	s.failures++
	if status == 503 && explicit > 0 || s.failures >= 3 {
		wait := explicit
		if wait <= 0 {
			wait = 20 * time.Second
		}
		s.until = now.Add(wait)
		s.status = status
	}
	d.pauses[key] = s
}
func (d *dispatchState) paused(realm, model string, now time.Time) *dispatchRefusal {
	if len(model) > 256 {
		return nil
	}
	key := realm + ":" + strings.ToLower(model)
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.pauses[key]
	if now.Before(s.until) {
		return &dispatchRefusal{s.status, "upstream_cooldown", "This model is temporarily paused after upstream overload.", s.until.Sub(now)}
	}
	return nil
}
func (d *dispatchState) success(realm, model string, now time.Time) {
	if len(model) > 256 {
		return
	}
	key := realm + ":" + strings.ToLower(model)
	d.mu.Lock()
	defer d.mu.Unlock()
	if !now.Before(d.pauses[key].until) {
		delete(d.pauses, key)
	}
}

func (d *dispatchState) noteOverload(realm, model string, ue *upstream.Error) {
	switch {
	case ue.Kind == upstream.ErrSoftRate:
		d.loadFailure(realm, model, 429, ue.RetryAfter, time.Now())
	case ue.Kind == upstream.ErrUpstreamBusy || ue.Kind == upstream.ErrServer && ue.Status == 503:
		d.loadFailure(realm, model, 503, ue.RetryAfter, time.Now())
	}
}
