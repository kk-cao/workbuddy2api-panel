package upstream

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestDegradedWarnOnceThrottlesPerClient(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	c1 := &Client{}
	c1.degradedWarnOnce("t-once", "WARN: boom %d", 1)
	c1.degradedWarnOnce("t-once", "WARN: boom %d", 1)
	c1.degradedWarnOnce("t-other", "WARN: other %d", 2)

	// 不同 Client 实例互不干扰，保证 -count=2 与并发测试隔离。
	c2 := &Client{}
	c2.degradedWarnOnce("t-once", "WARN: boom %d", 1)

	out := buf.String()
	if n := strings.Count(out, "boom"); n != 2 {
		t.Errorf("两个独立 Client 各报一次 boom，实际 %d 次：%s", n, out)
	}
	if n := strings.Count(out, "other"); n != 1 {
		t.Errorf("other 应报 1 次，实际 %d 次：%s", n, out)
	}
}
