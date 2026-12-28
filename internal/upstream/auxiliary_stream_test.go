package upstream

import (
	"strings"
	"testing"
	"testing/iotest"
)

func TestAuxiliaryStreamEvidence(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	const good = `{"id":"` + id + `","choices":[{"delta":{"content":"request illegal"},"finish_reason":"stop"}],"usage":{"code":11140}}`
	const denied = `{"error":{"code":11140,"message":"request illegal"}}`
	for _, tc := range []struct {
		name, body          string
		success, restricted bool
		events              int
	}{
		{"valid", "data:" + good + "\n\ndata: [DONE]\n\n", true, false, 0},
		{"nested-id", `{"data":{"id":"` + id + `"}}`, true, false, 0},
		{"later-id", "data: {\"id\":\"other\"}\n\ndata: " + good + "\n\ndata:[DONE]\n", true, false, 0},
		{"direct", good, true, false, 0},
		{"partial", "data: " + denied[:len(denied)-1], false, false, 0},
		{"business-error", `{"code":500,"msg":"failed"}`, false, false, 0},
		{"business-stop", `{"code":10001,"retry":false}`, false, false, 1},
		{"business-wait", `{"code":10001,"retry_after":60}`, false, false, 1},
		{"read-error", good, false, false, 0},
		{"oversize", "data: " + strings.Repeat(" ", 1<<20) + good, false, false, 0},
		{"unrelated", `{"error":{"message":"request illegal"},"usage":{"code":11140}}`, false, false, 0},
		{"mixed", `{"error":{"code":11140,"message":"unknown"},"metadata":"request illegal"}`, false, false, 0},
		{"nested", `{"code":10001,"data":` + denied + `}`, false, true, 1},
		{"adjacent", "data: " + good + denied + "\n\n", false, true, 1},
		{"repeated", "data: " + denied + "\n\ndata: " + denied + "\n", false, true, 1},
		{"wait", `{"error":{"message":"denied","retry_after":30}}`, false, false, 1},
		{"stop", `{"error":{"message":"denied","retry":false}}`, false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{}
			r := iotest.OneByteReader(strings.NewReader(tc.body))
			if tc.name == "read-error" {
				r = iotest.ErrReader(ErrStreamRead)
			}
			got, err := c.CheckAuxiliaryStream(nil, r)
			if (err == nil) != tc.success || tc.success && got != id || !tc.success && (got != "" || !StopFollowups(err)) {
				t.Errorf("success=%t id-valid=%t stopped=%t", err == nil, got == id, StopFollowups(err))
			}
			refusal := Refusal(err)
			if (refusal != nil && refusal.AccountRestricted()) != tc.restricted || len(c.AuthEvents()) != tc.events {
				t.Errorf("unexpected refusal evidence, events=%d", len(c.AuthEvents()))
			}
			if tc.name == "wait" && (refusal == nil || refusal.RetryAfter.Seconds() != 30) {
				t.Error("lost wait")
			}
		})
	}
}
