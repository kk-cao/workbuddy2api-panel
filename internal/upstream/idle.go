// idle.go 聊天 SSE 流中空闲监控：活跃吐数据续命不掐，静默超过阈值才断流（释放租约）。
package upstream

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// ErrStreamIdle marks a timeout inside the upstream stream, independent of client cancellation.
var ErrStreamIdle = errors.New("upstream stream idle timeout")

// Idle means time waiting for the next upstream read, not time spent
// forwarding the last chunk to a slow client. One lazy timer per active body.
type idleMonitoringBody struct {
	rc                    io.ReadCloser
	cancel                context.CancelFunc
	idle                  time.Duration
	firstLimit, remaining time.Duration
	progress, finished    bool
	tailLimit             time.Duration
	mu                    sync.Mutex
	timer                 *time.Timer
	deadline              time.Time
	timedOut, closed      bool
	closeOnce             sync.Once
	closeErr              error
}

func (b *idleMonitoringBody) watch() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.deadline.IsZero() {
		b.timer = nil
		return
	}
	if left := time.Until(b.deadline); left > 0 {
		b.timer.Reset(left)
		return
	}
	b.timedOut = true
	b.cancel()
}

// The semantic budget is consumed only while reading from the peer. A
// downstream flush never uses it up. Activity on the wire alone (a ping,
// blank lines or a role-only event) does not renew it.
func (b *idleMonitoringBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if b.timedOut || b.progress && b.remaining <= 0 {
		finished := b.finished
		b.mu.Unlock()
		if finished {
			return 0, io.EOF
		}
		return 0, ErrStreamIdle
	}
	started := time.Now()
	span := b.idle
	if b.progress {
		span = min(span, b.remaining)
	}
	if b.deadline.IsZero() {
		b.deadline = started.Add(span)
	}
	if b.timer == nil {
		b.timer = time.AfterFunc(span, b.watch)
	} else if b.progress && span < b.idle {
		b.timer.Reset(time.Until(b.deadline))
	}
	b.mu.Unlock()
	n, err := b.rc.Read(p)
	b.mu.Lock()
	if b.progress {
		b.remaining -= time.Since(started)
	}
	if n > 0 || err != nil {
		b.deadline = time.Time{}
	}
	timedOut, finished := b.timedOut, b.finished
	b.mu.Unlock()
	if timedOut {
		if finished {
			return 0, io.EOF
		}
		return n, ErrStreamIdle
	}
	return n, err
}

const defaultUsageWait = 10 * time.Second

func startProgress(r io.Reader) *idleMonitoringBody {
	b, _ := r.(*idleMonitoringBody)
	if b != nil {
		b.mu.Lock()
		b.progress = true
		b.remaining = b.idle
		if b.firstLimit > 0 {
			b.remaining = min(b.remaining, b.firstLimit)
		}
		if b.tailLimit <= 0 {
			b.tailLimit = defaultUsageWait
		}
		b.mu.Unlock()
	}
	return b
}

// Both SSE and aggregated completions use this single progress definition.
// Once generation ends, a missing usage trailer must not stall a complete reply.
func (b *idleMonitoringBody) observe(obj map[string]any) {
	if b == nil {
		return
	}
	finished := hasAnyFinishReason(obj)
	moved := false
	choices, _ := obj["choices"].([]any)
	for _, v := range choices {
		ch, _ := v.(map[string]any)
		for _, key := range []string{"delta", "message"} {
			delta, _ := ch[key].(map[string]any)
			for _, field := range []string{"content", "reasoning_content", "reasoning", "refusal"} {
				if text, _ := delta[field].(string); text != "" {
					moved = true
				}
			}
			if calls, _ := delta["tool_calls"].([]any); len(calls) > 0 {
				for _, item := range calls {
					call, _ := item.(map[string]any)
					if id, _ := call["id"].(string); id != "" {
						moved = true
					}
					if toolProgress(call["function"]) {
						moved = true
					}
				}
			}
			if toolProgress(delta["function_call"]) {
				moved = true
			}
		}
	}
	if !moved && !finished {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.finished {
		return
	}
	if finished {
		b.finished = true
		b.remaining = min(b.idle, b.tailLimit)
	} else {
		b.remaining = b.idle
	}
}
func toolProgress(value any) bool {
	fn, _ := value.(map[string]any)
	name, _ := fn["name"].(string)
	args, _ := fn["arguments"].(string)
	return name != "" || args != ""
}

func (b *idleMonitoringBody) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		if b.timer != nil {
			b.timer.Stop()
		}
		b.mu.Unlock()
		b.cancel()
		b.closeErr = b.rc.Close()
	})
	return b.closeErr
}

func monitorBody(rc io.ReadCloser, idle time.Duration, cancel context.CancelFunc) io.ReadCloser {
	if idle <= 0 {
		return rc
	}
	return &idleMonitoringBody{rc: rc, idle: idle, cancel: cancel}
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error { defer b.cancel(); return b.ReadCloser.Close() }

func readChatError(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc) ([]byte, error) {
	limit := 15 * time.Second
	if idle > 0 && idle < limit {
		limit = idle
	}
	timer := time.AfterFunc(limit, cancel)
	raw, err := io.ReadAll(io.LimitReader(body, (1<<20)+1))
	if len(raw) > 1<<20 {
		raw = nil
		err = io.ErrShortBuffer
	}
	expired := !timer.Stop()
	cancel()
	_ = body.Close()
	if expired {
		return nil, context.DeadlineExceeded
	}
	return raw, err
}
