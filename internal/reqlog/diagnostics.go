package reqlog

import (
	"crypto/sha256"
	"sort"
	"strings"
	"time"
)

// Compact request facts only. Keep the existing archive switch independent.
// Retain at most seven days and bound both high-volume and high-cardinality traffic.
const maxSamples = 16384
const maxContexts = 2048

type sample struct {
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
	case "session_dead", "hard_credit", "account_fault", "soft_rate", "rate_limit_exceeded":
		return "account"
	case "model_blocked", "model_unavailable", "not_found":
		return "model"
	case "bad_params", "empty_content", "tool_mismatch", "model_param_invalid", "prompt_too_long", "image_invalid", "invalid_request", "content_blocked", "client":
		return "request"
	case "pool_busy", "no_healthy_account", "invalid_api_key", "upstream_restriction_hold":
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
	if strings.HasPrefix(e.Model, "global:") {
		return
	}
	if e.Problem == "" {
		e.Problem = Problem(*e, "")
	}
	s := sample{at: now, account: boundedLabel(e.Account), model: boundedLabel(e.Model), problem: e.Problem}
	if s.model == "" {
		s.model = "未指定模型"
	}
	if s.account == "" {
		s.account = "未分配账号"
	}
	if e.OK && (e.CacheHitTokens > 0 || e.CacheMissTokens > 0) {
		s.hits, s.misses = max(0, e.CacheHitTokens), max(0, e.CacheMissTokens)
		miss := s.hits == 0 && s.misses >= 1000
		if session == "" || uid == "" {
			if miss {
				s.reason = "no_session"
			}
		} else {
			if h.contexts == nil {
				h.contexts = make(map[contextKey]previous)
			}
			model := strings.TrimPrefix(e.Model, "cn:")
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
	// Evict old events lazily. No raw request, user agent, client IP or session key in the ring.
	if len(h.samples) < maxSamples {
		h.samples = append(h.samples, s)
	} else {
		h.lostBefore = h.samples[h.next].at
		h.samples[h.next] = s
		h.next = (h.next + 1) % maxSamples
	}
}

type Group struct {
	Label            string `json:"label"`
	Requests         int    `json:"requests"`
	Failures         int    `json:"failures"`
	MissEvents       int    `json:"miss_events"`
	HitTokens        int64  `json:"hit_tokens"`
	MissTokens       int64  `json:"miss_tokens"`
	LongestHitGapSec int64  `json:"longest_hit_gap_sec"`
}

func (g *Group) add(s sample) {
	g.Requests++
	if s.problem != "" {
		g.Failures++
	}
	if s.reason != "" {
		g.MissEvents++
	}
	g.HitTokens += s.hits
	g.MissTokens += s.misses
	g.LongestHitGapSec = max(g.LongestHitGapSec, s.hitGap)
}

type Diagnostics struct {
	From         time.Time      `json:"from"`
	Until        time.Time      `json:"until"`
	ObservedFrom time.Time      `json:"observed_from"`
	Partial      bool           `json:"partial"`
	Totals       Group          `json:"totals"`
	Trend        []Group        `json:"trend"`
	Models       []Group        `json:"models"`
	Accounts     []Group        `json:"accounts"`
	Problems     map[string]int `json:"problems"`
	Reasons      map[string]int `json:"reasons"`
}

func (r *Recorder) Diagnostics(window time.Duration) Diagnostics {
	r.mu.Lock()
	end := time.Now()
	oldest := r.started
	if r.history.lostBefore.After(oldest) {
		oldest = r.history.lostBefore
	}
	rows := append([]sample(nil), r.history.samples...)
	r.mu.Unlock()
	return summarize(rows, oldest, end, window)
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
			d.Problems[s.problem]++
		}
		if s.reason != "" {
			d.Reasons[s.reason]++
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
