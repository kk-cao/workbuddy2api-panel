package upstream

import (
	"bytes"
	"testing"
)

func BenchmarkGatewayCompression(b *testing.B) {
	data := bytes.Repeat([]byte("sample chat context and tool output\n"), 30000)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		z, err := gzipBody(data)
		if err != nil || len(z) < 10 {
			b.Fatal("invalid gzip")
		}
	}
}
