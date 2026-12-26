package upstream

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

type cancelledChatTransport struct{ closes atomic.Int32 }

func (c *cancelledChatTransport) CloseIdleConnections() { c.closes.Add(1) }
func (c *cancelledChatTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}
func TestChatCancelKeepsUnrelatedConnections(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, preCancelled := range []bool{true, false} {
			tr := new(cancelledChatTransport)
			c := &Client{HTTP: &http.Client{Transport: tr}, ChatBaseCN: "https://local.invalid", GlobalEnabled: true, HeaderTimeout: 35 * time.Millisecond}
			ctx, cancel := context.WithCancel(context.Background())
			if preCancelled {
				cancel()
			}
			a := &auth.Auth{UID: "test", AccessToken: "fixture", Domain: "www.codebuddy.cn"}
			if realm == "global" {
				a.Domain = "www.workbuddy.ai"
			}
			a.BackfillRealm()
			_, _, _, err := c.ChatStreamContext(ctx, a, []byte(`{"model":"glm-5.2","messages":[]}`), "", ChatMeta{})
			cancel()
			if err == nil || !preCancelled && !errors.Is(err, context.DeadlineExceeded) || tr.closes.Load() != 0 {
				t.Fatalf("realm %s err %v closes %d", realm, err, tr.closes.Load())
			}
		}
	}
}
func TestCompressionReuseIsolated(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := bytes.Repeat([]byte(fmt.Sprint("record-", i, " ")), 4096)
			for j := 0; j < 5; j++ {
				compressed, err := gzipBody(v)
				if err != nil {
					t.Error(err)
					return
				}
				rd, err := gzip.NewReader(bytes.NewReader(compressed))
				if err != nil {
					t.Error(err)
					return
				}
				data, err := io.ReadAll(rd)
				_ = rd.Close()
				if err != nil || !bytes.Equal(data, v) {
					t.Error("gzip cross-request corruption")
					return
				}
			}
		}()
	}
	wg.Wait()
}
