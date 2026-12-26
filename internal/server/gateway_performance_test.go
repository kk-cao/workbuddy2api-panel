package server

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/session"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func BenchmarkGatewayEntry(b *testing.B) {
	data := []byte(`{"model":"cn:demo","stream":true,"messages":[{"role":"user","content":"first"},{"role":"tool","content":"` + strings.Repeat("payload ", 1<<17) + `"},{"role":"user","content":"next"}]}`)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := readChatBody(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			b.Fatal(err)
		}
		a, err := session.AnalyzeRequest(raw)
		if err != nil || a.Model != "cn:demo" {
			b.Fatal("request invalid")
		}
	}
}

func BenchmarkGatewayStats(b *testing.B) {
	data := strings.Repeat("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\n\n", 500) + sseOK
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader := &chatStatsReader{start: time.Now()}
		sink := httptest.NewRecorder()
		err := upstream.StreamHint(sink, strings.NewReader(data), nil, upstream.WithChunkObserver(reader.observeChunk))
		if err != nil || reader.FinishReason() != "stop" || !strings.HasSuffix(sink.Body.String(), "data: [DONE]\n\n") {
			b.Fatal("invalid stream")
		}
	}
}

type deadlineSink struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (s *deadlineSink) SetWriteDeadline(d time.Time) error {
	s.deadlines = append(s.deadlines, d)
	return nil
}
func TestGatewayWriteWaitOnlyDuringSend(t *testing.T) {
	sink := &deadlineSink{ResponseRecorder: httptest.NewRecorder()}
	w := &responseObserver{ResponseWriter: &responseObserver{ResponseWriter: sink}, writeWait: time.Minute}
	for i := 0; i < 3; i++ {
		if _, err := w.Write([]byte("data: {}\n\n")); err != nil {
			t.Fatal(err)
		}
		w.Flush()
	}
	if len(sink.deadlines) != 6 {
		t.Fatal("wrong deadline resets", sink.deadlines)
	}
	for i, d := range sink.deadlines {
		if d.IsZero() != (i%2 == 1) {
			t.Fatal("write deadline left armed", sink.deadlines)
		}
	}
}

func TestChatReadHintDoesNotTruncate(t *testing.T) {
	data := bytes.Repeat([]byte("z"), 32768)
	for _, hint := range []int64{-1, 0, 8192, 32768, 65536, 1 << 50} {
		out, err := readChatBody(bytes.NewReader(data), hint)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatal("body read mismatch", hint, err)
		}
	}
}
