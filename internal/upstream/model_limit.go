package upstream

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

// A request ID, an echoed message or a tool argument is not a quota signal.
func IsMergedModelLimit(body string) bool {
	if !strings.Contains(body, "6023") && !strings.Contains(body, `\u`) {
		return false
	}
	env, failed, err := decodeMaintenanceEnvelope([]byte(body))
	return err == nil && failed && env.Code == 6023
}

// Only follow protocol containers. A reset can be repeated with different
// precision in the envelope and its extra fields. Never shorten either wait.
func structuredReset(body string) time.Time {
	if !strings.Contains(body, "reset") && !strings.Contains(body, `\u`) {
		return time.Time{}
	}
	now := time.Now()
	var latest time.Time
	var visit func([]byte, int)
	visit = func(raw []byte, depth int) {
		if depth > 3 || len(raw) == 0 {
			return
		}
		fields, ok := loginsite.ProtocolObject(raw)
		if !ok {
			return
		}
		for _, key := range []string{"reset_at", "resetat"} {
			if t := resetTimestamp(fields[key]); t.After(now) && t.After(latest) {
				latest = t
			}
		}
		for _, key := range []string{"data", "error", "extra"} {
			visit(fields[key], depth+1)
		}
	}
	visit([]byte(body), 0)
	return latest
}

func resetTimestamp(raw json.RawMessage) time.Time {
	if len(raw) == 0 {
		return time.Time{}
	}
	s := string(raw)
	if raw[0] == '"' {
		if json.Unmarshal(raw, &s) != nil {
			return time.Time{}
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil && t.UTC().Year() <= 9999 {
			return t.UTC()
		}
	}
	if !isAllDigits(s) {
		return time.Time{}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}
	}
	switch len(s) {
	case 9, 10:
		return time.Unix(n, 0).UTC()
	case 12, 13:
		return time.UnixMilli(n).UTC()
	}
	return time.Time{}
}
