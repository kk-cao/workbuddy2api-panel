package upstream

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

type guardedAuxiliaryStream struct {
	io.ReadCloser
	guard maintenanceAuthGuard
}

// CheckAuxiliaryStream consumes a bounded task reply. A request ID is
// provisional until the stream ends: later frames can still refuse the task.
func (c *Client) CheckAuxiliaryStream(a *auth.Auth, r io.Reader) (string, error) {
	const limit = 1 << 20
	incomplete := &Error{Kind: ErrClient, NoRetry: true, LocalStop: true, Msg: "unconfirmed task response"}
	bounded := &io.LimitedReader{R: r, N: limit + 1}
	br := bufio.NewReader(bounded)
	var id string
	seen := false
	for {
		payload, _, readErr := readReplyLine(br)
		payload = strings.TrimSpace(payload)
		if payload == "[DONE]" {
			break
		}
		if payload != "" {
			for _, part := range SplitConcatenatedJSON(payload) {
				var obj map[string]any
				if json.Unmarshal([]byte(part), &obj) != nil || obj == nil {
					return "", incomplete
				}
				frame := replyFrameError(obj, part)
				// A task may receive a business failure with only a top-level
				// code and retry policy. It cannot authorize a follow-up report.
				if frame == nil && obj["code"] != nil {
					if _, failed, err := decodeMaintenanceEnvelope([]byte(part)); err != nil {
						return "", incomplete
					} else if failed {
						frame = FrameError(part)
					}
				}
				if frame != nil {
					if src, ok := r.(*guardedAuxiliaryStream); ok && src.guard.handle(frame) {
						c.ObserveFrame(a, frame)
						frame.Msg = "task authentication failed"
						return "", frame
					}
					return "", c.auxiliaryFrameFailure(a, frame)
				}
				seen = true
				if id == "" {
					candidate, _ := obj["id"].(string)
					if !idRegex.MatchString(candidate) {
						data, _ := obj["data"].(map[string]any)
						candidate, _ = data["id"].(string)
					}
					if idRegex.MatchString(candidate) {
						id = candidate
					}
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", incomplete
		}
	}
	if !seen || bounded.N == 0 {
		return "", incomplete
	}
	return id, nil
}

func (c *Client) auxiliaryFrameFailure(a *auth.Auth, frame *Error) error {
	if refusal := Refusal(frame); refusal != nil {
		refusal.Operation = "tasks"
		c.ObserveFrame(a, refusal)
		if c.Maintenance != nil {
			c.Maintenance.MaintenanceRefused(a, refusal, refusal.AccountRestricted())
		}
		refusal.Msg = "task refused"
		return refusal
	}
	// An unclassified error ends this task chain without applying a penalty.
	return &Error{Kind: frame.Kind, Code: frame.Code, NoRetry: true, LocalStop: true, Msg: "task failed"}
}
