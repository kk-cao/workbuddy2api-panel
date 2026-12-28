package upstream

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Chat responses can put the policy on the envelope, data, or a nested
// error. A prohibition always wins, even over a conflicting outer policy.
// Read only these documented containers, never arbitrary message text.
func (e *Error) readChatPolicy(h http.Header, raw []byte) {
	now := time.Now()
	note := func(v string, unit time.Duration) {
		v = strings.TrimSpace(v)
		var d time.Duration
		if n, err := strconv.ParseFloat(v, 64); err == nil && n > 0 && !math.IsInf(n, 0) {
			if n >= float64(math.MaxInt64)/float64(unit) {
				e.NoRetry = true
				return
			}
			d = time.Duration(math.Ceil(n * float64(unit)))
		} else if t, err := http.ParseTime(v); err == nil {
			d = t.Sub(now)
		} else if t, err := time.Parse(time.RFC3339, v); err == nil {
			d = t.Sub(now)
		}
		if d > e.RetryAfter {
			e.RetryAfter = d
		}
	}
	if h != nil {
		if delay, ok := retryAfterAt(h, now); ok {
			e.RetryAfter = delay
		}
		// Long explicit waits still prevent a retry. Never shorten the hint
		// to the local queue budget or the account pool's cooldown cap.
		note(h.Get("Retry-After"), time.Second)
		note(h.Get("Retry-After-Ms"), time.Millisecond)
		if reset := strings.TrimSpace(h.Get("X-Ratelimit-Reset")); len(reset) >= 10 && isAllDigits(reset) {
			if delay, ok := parseRetryNumber(reset, "X-Ratelimit-Reset", now); ok && delay > e.RetryAfter {
				e.RetryAfter = delay
			}
		}
		if strings.EqualFold(strings.TrimSpace(h.Get("X-Should-Retry")), "false") {
			e.NoRetry = true
		}
	}
	if !bytes.Contains(raw, []byte("retry")) && !bytes.Contains(raw, []byte(`\u`)) {
		return
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&root) != nil {
		return
	}
	readWait := func(v any) {
		switch n := v.(type) {
		case json.Number:
			note(n.String(), time.Second)
		case string:
			note(n, time.Second)
		}
	}
	var visit func(map[string]any, int)
	visit = func(node map[string]any, depth int) {
		if node == nil || depth >= 3 {
			return
		}
		data, _ := node["data"].(map[string]any)
		for _, env := range []map[string]any{node, data} {
			policy, _ := env["retry_policy"].(map[string]any)
			alternate, _ := env["retryPolicy"].(map[string]any)
			for _, flag := range []any{env["retry"], policy["retry"], alternate["retry"]} {
				switch v := flag.(type) {
				case bool:
					if !v {
						e.NoRetry = true
					}
				case string:
					if strings.EqualFold(strings.TrimSpace(v), "false") {
						e.NoRetry = true
					}
				}
			}
			for _, where := range []map[string]any{env, policy, alternate} {
				readWait(where["retry_after"])
				readWait(where["retryAfter"])
			}
			if nested, ok := env["error"].(map[string]any); ok {
				visit(nested, depth+1)
			}
		}
	}
	visit(root, 0)
}

// A full queue is not an invitation to resubmit a job. Only the explicit
// waiting response is eligible for a single bounded wait.
func QueueWaiting(raw []byte) bool {
	return hasBusinessCode(string(raw), "6020")
}
