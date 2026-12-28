package loginsite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ResponseError contains only safe diagnostics. Fatal takes precedence over RetryAt.
type ResponseError struct {
	Code    int
	Fatal   bool
	RetryAt time.Time
}

func (e *ResponseError) Error() string { return fmt.Sprintf("login response code=%d", e.Code) }

// DoJSON sends one OAuth exchange. Never follow redirects or expose a URL
// (which may carry the state), credentials or upstream text in diagnostics.
func DoJSON(client *http.Client, method, endpoint string, headers map[string]string, body []byte) (json.RawMessage, int, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, endpoint, reader)
	if err != nil {
		return nil, 0, errors.New("invalid login request")
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	isolated := *client
	isolated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := isolated.Do(req)
	if err != nil {
		return nil, 0, errors.New("login endpoint unavailable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		raw = nil
	}
	data, err := decodeResponse(resp.StatusCode, resp.Header, raw, time.Now().UTC())
	return validateLoginResponse(req.URL.Path, resp.StatusCode, raw, data, err)
}

type envelope struct {
	Code   json.RawMessage `json:"code"`
	Data   json.RawMessage `json:"data"`
	Error  json.RawMessage `json:"error"`
	Retry  json.RawMessage `json:"retry"`
	After  json.RawMessage `json:"retry_after"`
	Policy json.RawMessage `json:"retry_policy"`
}

func scalar(raw json.RawMessage) string {
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return strings.TrimSpace(s)
	}
	return string(raw)
}

func decodeResponse(status int, h http.Header, raw []byte, now time.Time) (json.RawMessage, error) {
	var env envelope
	invalid := json.Unmarshal(raw, &env) != nil
	e := &ResponseError{Code: status, Fatal: status >= 300 && status < 500 && status != http.StatusTooManyRequests}
	code := 0
	if !invalid && len(env.Code) > 0 && string(env.Code) != "null" {
		n, err := strconv.Atoi(scalar(env.Code))
		if err != nil {
			e.Fatal = true
		} else {
			code = n
		}
	}
	if code != 0 {
		if status < 300 {
			e.Code = code
		}
		if code != 429 && !CodePending(code) {
			e.Fatal = true
		}
	}
	e.headers(h, now, status >= 300 || code != 0)
	if !invalid {
		e.policy(env, now, 0)
	}
	if (status == 429 || code == 429) && e.RetryAt.IsZero() {
		e.Fatal = true
	}
	if e.Fatal || !e.RetryAt.IsZero() || status >= 300 || code != 0 {
		return nil, e
	}
	if invalid {
		return nil, errors.New("invalid login response")
	}
	return env.Data, nil
}

// Only inspect protocol containers, never message strings or account metadata.
func (e *ResponseError) policy(env envelope, now time.Time, depth int) {
	var data envelope
	if len(env.Data) > 0 && env.Data[0] == '{' {
		_ = json.Unmarshal(env.Data, &data)
	}
	for _, node := range []envelope{env, data} {
		var policy envelope
		if len(node.Policy) > 0 {
			_ = json.Unmarshal(node.Policy, &policy)
		}
		for _, rule := range []envelope{node, policy} {
			if strings.EqualFold(scalar(rule.Retry), "false") {
				e.Fatal = true
			}
			e.wait(scalar(rule.After), time.Second, now)
		}
		switch string(node.Error) {
		case "", "null", "false", "{}", "0", `""`, `"authorization_pending"`:
			continue
		}
		e.Fatal = true
		if depth < 2 && node.Error[0] == '{' {
			var nested envelope
			if json.Unmarshal(node.Error, &nested) == nil {
				e.policy(nested, now, depth+1)
			}
		}
	}
}

func (e *ResponseError) headers(h http.Header, now time.Time, failed bool) {
	for _, v := range h.Values("X-Should-Retry") {
		if strings.EqualFold(strings.TrimSpace(v), "false") {
			e.Fatal = true
		}
	}
	for _, v := range h.Values("Retry-After") {
		e.wait(v, time.Second, now)
	}
	for _, v := range h.Values("Retry-After-Ms") {
		e.wait(v, time.Millisecond, now)
	}
	if failed {
		reset := strings.TrimSpace(h.Get("X-Ratelimit-Reset"))
		if n, err := strconv.ParseInt(reset, 10, 64); err == nil && len(reset) <= 16 {
			at := time.Unix(n, 0)
			if len(reset) >= 12 {
				at = time.UnixMilli(n)
			}
			if d := at.Sub(now); d > 0 && d <= 2*time.Hour && at.After(e.RetryAt) {
				e.RetryAt = at.UTC()
			}
		}
	}
}

// Use the longest explicit delay. Never wrap an oversized delay to a short one.
func (e *ResponseError) wait(value string, unit time.Duration, now time.Time) {
	v := strings.TrimSpace(value)
	if v == "" {
		return
	}
	var at time.Time
	if n, err := strconv.ParseFloat(v, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		if !(n > 0) {
			return
		}
		ns := math.Ceil(n * float64(unit))
		if ns >= float64(math.MaxInt64) {
			e.Fatal = true
			return
		}
		at = now.Add(time.Duration(ns))
	} else if date, err := http.ParseTime(v); err == nil {
		at = date
	} else if date, err := time.Parse(time.RFC3339, v); err == nil {
		at = date
	}
	if at.After(now) && at.After(e.RetryAt) {
		e.RetryAt = at.UTC()
	}
}
