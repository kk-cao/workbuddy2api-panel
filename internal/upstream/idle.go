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
	rc               io.ReadCloser
	cancel           context.CancelFunc
	idle             time.Duration
	mu               sync.Mutex
	timer            *time.Timer
	deadline         time.Time
	timedOut, closed bool
	closeOnce        sync.Once
	closeErr         error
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

func (b *idleMonitoringBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if b.timedOut {
		b.mu.Unlock()
		return 0, ErrStreamIdle
	}
	if b.deadline.IsZero() {
		b.deadline = time.Now().Add(b.idle)
	}
	if b.timer == nil {
		b.timer = time.AfterFunc(b.idle, b.watch)
	}
	b.mu.Unlock()
	n, err := b.rc.Read(p)
	b.mu.Lock()
	if n > 0 || err != nil {
		b.deadline = time.Time{}
	}
	timedOut := b.timedOut
	b.mu.Unlock()
	if timedOut {
		return n, ErrStreamIdle
	}
	return n, err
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
	raw, err := io.ReadAll(io.LimitReader(body, 1<<20))
	expired := !timer.Stop()
	cancel()
	_ = body.Close()
	if expired {
		return nil, context.DeadlineExceeded
	}
	return raw, err
}
