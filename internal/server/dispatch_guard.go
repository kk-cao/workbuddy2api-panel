package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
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
	pool     *pool.Pool
	mu       sync.Mutex
	requests map[[32]byte]*requestEntry
	pauses   map[string]loadSignal
	failed   map[[32]byte]time.Time // short-lived, anonymous transport failures only
}
type requestEntry struct {
	deniedStatus int
	active, tool bool
	attempts     int
	until        time.Time
}
type requestTicket struct {
	deniedStatus int
	deniedWait   time.Duration
	state        *dispatchState
	key          [32]byte
	entry        *requestEntry
	used         int
}
type loadSignal struct {
	first, until time.Time
	failures     int
	status       int
	probe        *probeLease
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

// Canonicalize only explicitly identified requests. A change of transport
// (SSE vs aggregate) or JSON formatting is not a new operation. Preserve
// all messages, parameters, actual text, array order and exact numbers.
func operationDigest(body []byte) [32]byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) != nil || obj == nil {
		return sha256.Sum256(body)
	}
	if _, ok := obj["stream"].(bool); ok {
		delete(obj, "stream")
	}
	if opts, ok := obj["stream_options"].(map[string]any); ok {
		delete(opts, "include_usage")
		if len(opts) == 0 {
			delete(obj, "stream_options")
		}
	}
	// Stream to the digest, never retain the canonical text.
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(obj); err != nil {
		return sha256.Sum256(body)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Never infer identity from a guessed session ID or similar prompts.
func requestIdentity(header http.Header, body []byte) ([32]byte, bool) {
	for _, name := range []string{"Idempotency-Key", "X-Conversation-Request-ID", "X-Request-ID"} {
		id := strings.TrimSpace(header.Get(name))
		if id == "" || len(id) > 512 {
			continue
		}
		data := operationDigest(body)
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
		} else if e.deniedStatus != 0 {
			wait := time.Duration(0)
			if e.deniedStatus == 429 || e.deniedStatus == 503 {
				wait = e.until.Sub(now)
			}
			return requestTicket{}, &dispatchRefusal{e.deniedStatus, "upstream_retry_forbidden", "Upstream declined this operation. Do not automatically resubmit it.", wait}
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
	return requestTicket{state: d, key: k, entry: e, used: e.attempts}, nil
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
	} else if t.deniedStatus != 0 {
		e.deniedStatus = t.deniedStatus
		e.until = now.Add(max(retryWindow, t.deniedWait))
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

// Restore explicit deadlines only. An expired wait must not recreate a probe.
func (d *dispatchState) restore(p *pool.Pool) {
	d.pool = p
	if p == nil {
		return
	}
	for key, hold := range p.RouteHolds() {
		if d.pauses == nil {
			d.pauses = make(map[string]loadSignal)
		}
		d.pauses[key] = loadSignal{until: hold.Until, status: hold.Status}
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
			if v.probe == nil && !now.Before(v.until) && now.Sub(v.first) >= retryWindow {
				delete(d.pauses, k)
			}
		}
		if len(d.pauses) >= maxDispatchEntries {
			return
		}
	}
	if explicit > 0 && d.pool != nil {
		d.pool.HoldRoute(key, pool.RouteHold{Status: status, Until: now.Add(explicit)})
	}
	if now.Before(s.until) {
		if until := now.Add(explicit); explicit > 0 && until.After(s.until) {
			s.until = until
			s.status = status
			d.pauses[key] = s
		}
		return
	}
	probing := s.probe != nil
	if s.first.IsZero() || now.Sub(s.first) >= retryWindow || !s.until.IsZero() {
		s = loadSignal{first: now}
	}
	s.failures++
	if explicit > 0 || probing || s.failures >= 3 {
		wait := explicit
		if wait <= 0 {
			wait = 20 * time.Second
		}
		s.probe = nil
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
	if s := d.pauses[key]; s.probe == nil && !now.Before(s.until) {
		delete(d.pauses, key)
	}
}

func (d *dispatchState) noteOverload(realm, model string, ue *upstream.Error) {
	switch {
	case ue.Status == 403 && ue.RetryAfter > 0:
		d.loadFailure(realm, model, 403, ue.RetryAfter, time.Now())
	case ue.Kind == upstream.ErrSoftRate || ue.Status == 429 && ue.Kind == upstream.ErrClient && ue.RetryAfter > 0:
		d.loadFailure(realm, model, 429, ue.RetryAfter, time.Now())
	case ue.Kind == upstream.ErrUpstreamBusy || ue.Status == 503 && ue.Kind == upstream.ErrServer || ue.Status >= 500 && ue.RetryAfter > 0:
		d.loadFailure(realm, model, 503, ue.RetryAfter, time.Now())
	}
}

// Only one user-initiated call tests a model after a pause. There is no
// background probe and no new request without an actual caller.
type probeLease struct{ key string }

func (d *dispatchState) acquireProbe(realm, model string, now time.Time) (*probeLease, *dispatchRefusal) {
	if model == "" || len(model) > 256 {
		return nil, nil
	}
	key := realm + ":" + strings.ToLower(model)
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.pauses[key]
	if s.until.IsZero() {
		return nil, nil
	}
	if now.Before(s.until) || s.probe != nil {
		wait := max(s.until.Sub(now), time.Second)
		return nil, &dispatchRefusal{s.status, "upstream_cooldown", "Waiting for upstream recovery.", wait}
	}
	s.probe = &probeLease{key: key}
	d.pauses[key] = s
	return s.probe, nil
}
func (d *dispatchState) releaseProbe(p *probeLease, ok bool) {
	if p == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.pauses[p.key]
	if s.probe != p {
		return
	}
	if ok {
		delete(d.pauses, p.key)
		return
	}
	s.probe = nil
	d.pauses[p.key] = s
}

// Count one overload per inbound request and region, not every internal
// attempt. A stronger explicit deadline still applies immediately.
type incidents struct{ cn, global bool }

func (i *incidents) note(d *dispatchState, realm, model string, ue *upstream.Error) {
	seen := &i.cn
	if realm == "global" {
		seen = &i.global
	}
	if !isOverload(ue) || (*seen && ue.RetryAfter == 0) {
		return
	}
	*seen = true
	d.noteOverload(realm, model, ue)
}
func isOverload(ue *upstream.Error) bool {
	return ue.Kind == upstream.ErrSoftRate || ue.Kind == upstream.ErrUpstreamBusy || ue.Kind == upstream.ErrServer && ue.Status == 503 || ue.RetryAfter > 0 && (ue.Status == 403 || ue.Status == 429 || ue.Status >= 500)
}

func toolConflictCode(err error) string {
	switch err {
	case upstream.ErrToolUnknown:
		return "tool_result_unknown"
	case upstream.ErrToolReviewLimit:
		return "tool_review_limit"
	default:
		return "tool_replay_blocked"
	}
}

// A missing ID is never evidence of a duplicate operation. Always admit
// its first attempt. If the same payload recently failed on this route,
// avoid multiplying those failures with extra internal attempts.
func (d *dispatchState) recentFailure(realm string, body []byte, now time.Time) ([32]byte, bool) {
	h := sha256.New()
	h.Write([]byte(realm))
	h.Write([]byte{0})
	h.Write(body)
	var key [32]byte
	h.Sum(key[:0])
	d.mu.Lock()
	defer d.mu.Unlock()
	return key, now.Before(d.failed[key])
}

func (d *dispatchState) rememberFailure(key [32]byte, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failed == nil {
		d.failed = map[[32]byte]time.Time{}
	}
	if len(d.failed) >= maxDispatchEntries {
		for k, until := range d.failed {
			if !now.Before(until) {
				delete(d.failed, k)
			}
		}
		if len(d.failed) >= maxDispatchEntries {
			return
		}
	}
	if !now.Before(d.failed[key]) {
		d.failed[key] = now.Add(retryWindow)
	}
}

func (t *requestTicket) rememberRefusal(status int, ue *upstream.Error) {
	if t.entry != nil && (ue.NoRetry || status == 403 || status == 429 && ue.RetryAfter == 0) {
		t.deniedStatus, t.deniedWait = status, ue.RetryAfter
	}
}
