package server

import (
	"fmt"
	"strings"
	"testing"
)

func TestToolReplayObjectOrderStreamingAndAggregate(t *testing.T) {
	// Long enough to cross multiple preflight blocks before the arguments close.
	body := strings.Repeat("ab", 600)
	old := fmt.Sprintf(`{"value":%q,"meta":{"id":9007199254740992,"items":[1,2]}}`, body)
	next := fmt.Sprintf(`{"meta":{"items":[1,2],"id":9007199254740992},"value":%q}`, body)
	history := fmt.Sprintf(`,{"role":"assistant","tool_calls":[{"id":"call-long","type":"function","function":{"name":"write","arguments":%q}}]},{"role":"tool","tool_call_id":"call-long","content":"done"}`, old)
	for _, realm := range []string{"cn", "global"} {
		for _, stream := range []bool{false, true} {
			for _, tc := range []struct {
				name, args, history string
				block               bool
			}{
				{"reordered", next, history, true},
				{"large_integer", strings.Replace(next, "9007199254740992", "9007199254740993", 1), history, false},
				{"array_order", strings.Replace(next, "[1,2]", "[2,1]", 1), history, false},
				{"changed_string", strings.Replace(next, "abab", "baba", 1), history, false},
				{"fresh_turn", next, history + `,{"role":"user","content":"again"}`, false},
				{"not_executed", next, strings.Replace(history, `"content":"done"`, `"content":"","executed":false`, 1), false},
			} {
				t.Run(fmt.Sprintf("%s/%t/%s", realm, stream, tc.name), func(t *testing.T) {
					var wire strings.Builder
					for start := 0; start < len(tc.args); start += 96 {
						piece := tc.args[start:min(start+96, len(tc.args))]
						fmt.Fprintf(&wire, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-long","type":"function","function":{"name":"write","arguments":%q}}]}}]}`+"\n\n", piece)
					}
					wire.WriteString(`data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"total_tokens":5}}` + "\n\ndata: [DONE]\n\n")
					h, n := guardedTestHandler(t, 1, func(int) (int, string, bool) { return 200, wire.String(), true })
					rec := protectedChat(h, realm+":glm-5.2", "", stream, tc.history)
					out := rec.Body.String()
					blocked := strings.Contains(out, "tool_replay_blocked")
					issued := strings.Contains(out, "call-long") || strings.Contains(out, `"arguments"`)
					if n.Load() != 1 || tc.block != blocked || issued == tc.block || (!tc.block && rec.Code != 200) {
						t.Fatalf("dispatch count=%d status=%d blocked=%t emitted=%t", n.Load(), rec.Code, blocked, issued)
					}
				})
			}
		}
	}
}
