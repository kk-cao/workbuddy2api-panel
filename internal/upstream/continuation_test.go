package upstream

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

const repeatedSentence = "目前主路由的网络连接已经恢复正常。"

func continuationChunk(text string, finish any) string {
	b, _ := json.Marshal(map[string]any{"id": "case", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": text}, "finish_reason": finish}}})
	return "data: " + string(b) + "\n\n"
}

func continuationText(reply string) string {
	var result strings.Builder
	for _, line := range strings.Split(reply, "\n") {
		if !strings.HasPrefix(line, "data: {") {
			continue
		}
		var frame struct {
			Choices []struct{ Delta struct{ Content string } }
		}
		_ = json.Unmarshal([]byte(line[6:]), &frame)
		for _, c := range frame.Choices {
			result.WriteString(c.Delta.Content)
		}
	}
	return result.String()
}

func TestContinuationRespectsFrames(t *testing.T) {
	const phrase = repeatedSentence
	const more = "接下来继续检查。"
	const partial = "上一轮连接中断以前已经确认目录里的文件完整性没有问"
	const done = "data: [DONE]\n\n"
	const tool = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"inspect\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n"
	const failure = "data: {\"error\":{\"message\":\"temporary\"}}\n\n"
	split := []rune(phrase)
	prefix := continuationChunk(string(split[:4]), nil)
	full := prefix + continuationChunk(string(split[4:]), nil)
	for _, tc := range []struct{ name, previous, body, want string }{
		{"ordinary", "", full + continuationChunk(more, "stop") + done, phrase + more},
		{"suffix", "已完成。" + phrase, full + continuationChunk(more, "stop") + done, more},
		{"single", phrase, continuationChunk(phrase+more, "stop") + done, more},
		{"different", phrase, prefix + continuationChunk(more, "stop") + done, string(split[:4]) + more},
		{"replay_only", phrase, full + continuationChunk("", "stop") + done, phrase},
		{"end_of_file", phrase, prefix, string(split[:4])},
		{"error", phrase, prefix + failure + done, string(split[:4])},
		{"tools", phrase, prefix + tool + done, string(split[:4])},
		{"code", "print(12345678901234567890).", continuationChunk("print(12345678901234567890)."+more, "stop") + done, "print(12345678901234567890)." + more},
		{"tiny", "可以。", continuationChunk("可以。"+more, nil) + done, "可以。" + more},
		{"partial_exact", "已确认。" + partial, continuationChunk(partial+"题。", "stop") + done, "题。"},
		{"partial_changed", partial, continuationChunk("上一轮连接中断以前已经确认目录里的文件已损坏。", "stop") + done, "上一轮连接中断以前已经确认目录里的文件已损坏。"},
		{"mid_word", "正在检查主路由的网络连接是否已经恢复正常", full + continuationChunk(more, nil) + done, phrase + more},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			report := &StreamReport{ExplicitErrors: true}
			err := StreamHint(w, strings.NewReader(tc.body), nil, WithContinuationTail(tc.previous), WithStreamReport(report))
			out := w.Body.String()
			if got := continuationText(out); got != tc.want || strings.Count(out, "data: [DONE]") != 1 {
				t.Fatalf("got %q want %q err=%v body=%s", got, tc.want, err, out)
			}
			if tc.name == "tools" && (strings.Count(out, "inspect") != 1 || !strings.Contains(out, `"arguments":"{}"`)) {
				t.Fatal(out)
			}
			if tc.name == "error" && !strings.Contains(out, "temporary") {
				t.Fatal(out)
			}
			if tc.name == "end_of_file" && !report.MissingTerminal {
				t.Fatal("masked premature end")
			}
		})
	}
}

func TestContinuationNonStreaming(t *testing.T) {
	for _, term := range []string{"stop", "length", "tool_calls"} {
		msg := map[string]any{"role": "assistant", "content": repeatedSentence + "下一步。"}
		r := map[string]any{"choices": []any{map[string]any{"finish_reason": term, "message": msg}}}
		TrimContinuation(r, repeatedSentence)
		expected := repeatedSentence + "下一步。"
		if term == "stop" {
			expected = "下一步。"
		}
		if msg["content"] != expected {
			t.Fatal(term, msg)
		}
	}
}
