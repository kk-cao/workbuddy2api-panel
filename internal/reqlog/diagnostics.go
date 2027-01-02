package reqlog

import (
	"crypto/sha256"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Compact request facts only. Keep the existing archive switch independent.
// Two seven-day windows allow comparison without retaining full request logs.
const maxSamples = 16384
const maxContexts = 2048

type sample struct {
	n, creditN, cacheN              int
	credit, pricedCredit            float64
	pricedTokens                    int64
	at                              time.Time
	model, account, problem, reason string
	hits, misses                    int64
	hitGap                          int64
}

type previous struct {
	at      time.Time
	account [32]byte
}
type contextKey [32]byte
type history struct {
	aggregate  bool
	minute     int64
	index      map[minuteKey]int
	aliases    map[string]string
	generation uint64
	samples    []sample
	next       int
	lostBefore time.Time
	contexts   map[contextKey]previous
	order      []contextKey
	oldest     int
}

// Classify failures by gateway error code, never by free-form response text.
func Problem(e Event, code string) string {
	if e.OK {
		return ""
	}
	if e.Status == 499 {
		return "cancelled"
	}
	switch code {
	case "session_dead", "upstream_auth_failed", "refresh_refused", "hard_credit", "account_fault", "soft_rate", "rate_limit_exceeded":
		return "account"
	case "model_blocked", "model_unavailable", "not_found":
		return "model"
	case "bad_params", "empty_content", "tool_mismatch", "model_param_invalid", "prompt_too_long", "image_invalid", "invalid_request", "content_blocked", "client":
		return "request"
	case "session_dead_circuit_open", "pool_busy", "no_healthy_account", "invalid_api_key", "upstream_restriction_hold", "request_in_progress", "tool_replay_blocked", "tool_result_unknown", "tool_review_limit", "request_history_busy", "retry_budget_exhausted", "upstream_cooldown", "upstream_retry_forbidden":
		return "gateway"
	case "upstream_timeout", "upstream_stream_interrupted", "upstream_busy", "upstream_parse", "server", "waf_block", "channel_refused":
		return "upstream"
	}
	if e.Outcome == OutcomeInterrupted {
		return "interrupted"
	}
	if e.Outcome == OutcomeStreamError || e.Status >= 500 {
		return "upstream"
	}
	return "request"
}

func boundedLabel(s string) string {
	if len(s) > 96 {
		s = s[:96]
	}
	return strings.Clone(strings.ToValidUTF8(s, ""))
}

func (h *history) observe(e *Event, now time.Time, session, uid string, ttl time.Duration) {
	if e.Problem == "" {
		e.Problem = Problem(*e, "")
	}
	model, realm := diagnosticModel(e.Model, e.Realm)
	s := sample{n: 1, at: now, model: model, account: boundedLabel(e.Account), problem: knownProblem(e.Problem)}
	if h.aggregate {
		s.account = ""
		if uid != "" {
			digest := sha256.Sum256([]byte(realm + "\x00" + uid))
			s.account = fmt.Sprintf("%s-%x", realm, digest[:6])
			if h.aliases == nil {
				h.aliases = make(map[string]string)
			}
			if len(h.aliases) < maxContexts && e.Account != "" {
				h.aliases[s.account] = boundedLabel(e.Account)
			}
		}
	}
	if e.HasCredit && e.Credit >= 0 && !math.IsNaN(e.Credit) && !math.IsInf(e.Credit, 0) {
		s.creditN = 1
		s.credit = e.Credit
		if e.TotalTokens > 0 {
			s.pricedCredit = e.Credit
			s.pricedTokens = e.TotalTokens
		}
	}
	if e.OK && (e.CacheHitTokens > 0 || e.CacheMissTokens > 0) {
		s.hits, s.misses = max(0, e.CacheHitTokens), max(0, e.CacheMissTokens)
		s.cacheN = 1
		miss := s.hits == 0 && s.misses >= 1000
		if session == "" || uid == "" {
			if miss {
				s.reason = "no_session"
			}
		} else {
			if h.contexts == nil {
				h.contexts = make(map[contextKey]previous)
			}
			model := s.model
			k := contextKey(sha256.Sum256([]byte(model + "\x00" + session)))
			account := sha256.Sum256([]byte(uid))
			prev, ok := h.contexts[k]
			gap := now.Sub(prev.at)
			if ok && gap >= 0 && gap <= 7*24*time.Hour {
				e.CacheGapSec = int64(gap / time.Second)
				if s.hits > 0 && prev.account == account {
					s.hitGap = e.CacheGapSec
				}
				if miss {
					switch {
					case account != prev.account:
						s.reason = "account_changed"
					case ttl > 0 && gap >= ttl:
						s.reason = "long_gap"
					default:
						s.reason = "same_account"
					}
				}
			} else if miss {
				s.reason = "no_history"
			}
			if !ok {
				if len(h.order) == maxContexts {
					delete(h.contexts, h.order[h.oldest])
					h.order[h.oldest] = k
					h.oldest = (h.oldest + 1) % maxContexts
				} else {
					h.order = append(h.order, k)
				}
			}
			h.contexts[k] = previous{at: now, account: account}
		}
		e.CacheReason = s.reason
	}
	h.generation++
	if h.aggregate {
		s.at = now.Truncate(time.Minute)
		if h.minute != s.at.Unix() || h.index == nil {
			h.minute = s.at.Unix()
			h.index = map[minuteKey]int{}
		}
		k := minuteKey{s.model, s.account, s.problem, s.reason}
		if i, ok := h.index[k]; ok {
			prev := &h.samples[i]
			prev.n++
			prev.hits += s.hits
			prev.misses += s.misses
			prev.hitGap = max(prev.hitGap, s.hitGap)
			prev.creditN += s.creditN
			prev.credit += s.credit
			prev.cacheN += s.cacheN
			prev.pricedTokens += s.pricedTokens
			prev.pricedCredit += s.pricedCredit
			return
		}
		pos := len(h.samples)
		if pos == maxSamples {
			pos = h.next
			evicted := h.samples[pos]
			if evicted.at.Equal(s.at) {
				delete(h.index, minuteKey{evicted.model, evicted.account, evicted.problem, evicted.reason})
			}
		}
		h.index[k] = pos
	}
	if len(h.samples) < maxSamples {
		h.samples = append(h.samples, s)
	} else {
		h.lostBefore = h.samples[h.next].at
		h.samples[h.next] = s
		h.next = (h.next + 1) % maxSamples
	}
}

type minuteKey struct{ model, account, problem, reason string }

func validModelLabel(label string) bool {
	realm, name, ok := strings.Cut(label, ":")
	if !ok || (realm != "cn" && realm != "global") || name == "" || len(name) > 96 {
		return false
	}
	if name == "(unknown)" {
		return true
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-+:/@", c)) {
			return false
		}
	}
	return true
}
func diagnosticModel(name, realm string) (string, string) {
	if realm != "cn" && realm != "global" {
		realm = "cn"
		if strings.HasPrefix(name, "global:") {
			realm = "global"
		}
	}
	name = strings.TrimPrefix(strings.TrimPrefix(name, "cn:"), "global:")
	if !validModelLabel(realm + ":" + name) {
		name = "(unknown)"
	}
	return realm + ":" + name, realm
}

type Group struct {
	Credits          float64 `json:"credits"`
	CreditSamples    int     `json:"credit_samples"`
	CacheSamples     int     `json:"cache_samples"`
	PricedCredits    float64 `json:"priced_credits"`
	PricedTokens     int64   `json:"priced_tokens"`
	Label            string  `json:"label"`
	Requests         int     `json:"requests"`
	Failures         int     `json:"failures"`
	MissEvents       int     `json:"miss_events"`
	HitTokens        int64   `json:"hit_tokens"`
	MissTokens       int64   `json:"miss_tokens"`
	LongestHitGapSec int64   `json:"longest_hit_gap_sec"`
}

func (g *Group) add(s sample) {
	g.Requests += s.n
	g.Credits += s.credit
	g.CreditSamples += s.creditN
	g.PricedTokens += s.pricedTokens
	g.PricedCredits += s.pricedCredit
	g.CacheSamples += s.cacheN
	if s.problem != "" {
		g.Failures += s.n
	}
	if s.reason != "" {
		g.MissEvents += s.n
	}
	g.HitTokens += s.hits
	g.MissTokens += s.misses
	g.LongestHitGapSec = max(g.LongestHitGapSec, s.hitGap)
}

type Diagnostics struct {
	History         HistoryStatus    `json:"history"`
	Previous        *Group           `json:"previous,omitempty"`
	PreviousModels  map[string]Group `json:"previous_models,omitempty"`
	AvailableModels []string         `json:"available_models"`
	Compared        bool             `json:"compared"`
	From            time.Time        `json:"from"`
	Until           time.Time        `json:"until"`
	ObservedFrom    time.Time        `json:"observed_from"`
	Partial         bool             `json:"partial"`
	Totals          Group            `json:"totals"`
	Trend           []Group          `json:"trend"`
	Models          []Group          `json:"models"`
	Accounts        []Group          `json:"accounts"`
	Problems        map[string]int   `json:"problems"`
	Reasons         map[string]int   `json:"reasons"`
}

func (r *Recorder) Diagnostics(window time.Duration) Diagnostics {
	return r.ModelDiagnostics(window, "")
}

func (r *Recorder) ModelDiagnostics(window time.Duration, selected string) Diagnostics {
	r.mu.Lock()
	end := time.Now()
	oldest := r.started
	if r.history.aggregate {
		oldest = r.disk.since
		if cutoff := end.Add(-historyPeriod).Truncate(time.Minute); oldest.Before(cutoff) {
			oldest = cutoff
		}
	}
	if r.history.lostBefore.After(oldest) {
		oldest = r.history.lostBefore
	}
	rows := append([]sample(nil), r.history.samples...)
	status := r.historyStatusLocked()
	for i := range rows {
		key := rows[i].account
		if label := r.history.aliases[key]; label != "" {
			rows[i].account = label
		} else if key == "" {
			rows[i].account = "未分配账号"
		}
	}
	r.mu.Unlock()
	if window != time.Hour && window != 6*time.Hour && window != 7*24*time.Hour {
		window = 24 * time.Hour
	}

	start := end.Add(-window)
	names := map[string]bool{}
	subset := rows[:0]
	for _, s := range rows {
		if !s.at.Before(start) && !s.at.After(end) {
			names[s.model] = true
		}
		if selected == "" || selected == s.model {
			subset = append(subset, s)
		}
	}
	d := summarize(subset, oldest, end, window)
	d.History = status
	d.AvailableModels = []string{}
	for name := range names {
		d.AvailableModels = append(d.AvailableModels, name)
	}
	sort.Strings(d.AvailableModels)
	if status.GapSince.After(start) {
		d.Partial = true
	}
	if !oldest.After(start.Add(-window)) && !status.GapSince.After(start.Add(-window)) {
		prior := summarize(subset, oldest, start.Add(-time.Nanosecond), window)
		d.Compared = true
		d.Previous = &prior.Totals
		d.PreviousModels = map[string]Group{}
		for _, g := range prior.Models {
			d.PreviousModels[g.Label] = g
		}
	}
	return d
}
func summarize(rows []sample, oldest, end time.Time, window time.Duration) Diagnostics {
	slots := 12
	switch window {
	case time.Hour, 6 * time.Hour:
	case 7 * 24 * time.Hour:
		slots = 14
	default:
		window = 24 * time.Hour
		slots = 24
	}
	start := end.Add(-window)
	d := Diagnostics{From: start, Until: end, ObservedFrom: start, Trend: make([]Group, slots), Problems: map[string]int{}, Reasons: map[string]int{}}
	if oldest.After(start) {
		d.ObservedFrom = oldest
		d.Partial = true
	}
	byModel, byAccount := map[string]*Group{}, map[string]*Group{}
	add := func(m map[string]*Group, label string, s sample) {
		if m[label] == nil {
			m[label] = &Group{Label: label}
		}
		m[label].add(s)
	}
	for _, s := range rows {
		if s.at.Before(d.ObservedFrom) || s.at.After(end) {
			continue
		}
		d.Totals.add(s)
		bin := min(slots-1, int(s.at.Sub(start)/(window/time.Duration(slots))))
		d.Trend[bin].add(s)
		add(byModel, s.model, s)
		add(byAccount, s.account, s)
		if s.problem != "" {
			d.Problems[s.problem] += s.n
		}
		if s.reason != "" {
			d.Reasons[s.reason] += s.n
		}
	}
	sorted := func(m map[string]*Group) []Group {
		result := make([]Group, 0, len(m))
		for _, g := range m {
			result = append(result, *g)
		}
		sort.Slice(result, func(i, j int) bool {
			if result[i].Failures != result[j].Failures {
				return result[i].Failures > result[j].Failures
			}
			if result[i].Requests != result[j].Requests {
				return result[i].Requests > result[j].Requests
			}
			return result[i].Label < result[j].Label
		})
		return result
	}
	d.Accounts = sorted(byAccount)
	d.Models = sorted(byModel)
	return d
}
