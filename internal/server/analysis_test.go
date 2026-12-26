package server

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
)

func TestAnalyzeRequestEquivalent(t *testing.T) {
	cases := []string{
		`{"model":"cn:a","stream":true,"messages":[{"role":"system","content":"dev"},{"role":"user","content":"hello"},{"role":"assistant","content":"response"},{"role":"user","content":"second"}]}`,
		`{"user_id":"no-stick","user":"me","messages":[{"role":"user","content":"hello"}]}`,
		`{"user":"me","messages":[{"role":"developer","content":[{"text":"dev"}]},{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"sample"}}]}]}`,
		`{"stream_options":{"include_usage":false},"metadata":{"conversationId":"c0","user_id":"me"},"conversation_id":"c1","prompt_cache_key":"p","messages":[{"role":"user","content":null}]}`,
		`{"prompt_cache_key":"s","tools":[{"function":{"name":"new"}},{"name":"extra"}],"functions":[{"name":"old"}],"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"tool"}}],"function_call":{"name":"legacy"}},{"role":"user","content":"done"}]}`,
		`{"messages":[{"role":"user","content":"one"},{"role":"user","content":[]}] }`,
	}
	for i, c := range cases {
		a, err := session.AnalyzeRequest([]byte(c))
		old := legacyChatAnalysis([]byte(c))
		if err != nil || !reflect.DeepEqual(a, old) {
			t.Fatalf("case %d: new=%+v legacy=%+v err=%v", i, a, old, err)
		}
	}
	a, err := session.AnalyzeRequest([]byte(`{"messages":[{"role":"system","content":"a"},{"role":"user","content":[{"type":"image_url","image_url":{"url":"sample"}}]}]}`))
	if err != nil || !a.HasImage {
		t.Fatal("mixed content image not detected")
	}
}

var benchmarkAnalysis session.Analysis

func BenchmarkCNAnalysis(b *testing.B) {
	for _, mib := range []int{1, 8} {
		// A long command log between the system prompt and the current user turn.
		raw := []byte(`{"model":"cn:fixture","stream":true,"messages":[{"role":"system","content":"setup"},{"role":"user","content":"first"},{"role":"tool","content":"` + strings.Repeat("longline", mib*1024*1024/8) + `"},{"role":"user","content":"next"}]}`)
		for _, legacy := range []bool{true, false} {
			label := "single"
			if legacy {
				label = "legacy"
			}
			b.Run(fmt.Sprintf("%dMiB/%s", mib, label), func(b *testing.B) {
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if legacy {
						if !json.Valid(raw) {
							b.Fatal("invalid")
						}
						benchmarkAnalysis = legacyChatAnalysis(raw)
						benchmarkAnalysis.Model = parseModelFromBody(raw)
					} else {
						var err error
						benchmarkAnalysis, err = session.AnalyzeRequest(raw)
						if err != nil {
							b.Fatal(err)
						}
					}
				}
			})
		}
	}
}
