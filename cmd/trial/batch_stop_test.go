package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type batchTransport func(*http.Request) (*http.Response, error)

func (f batchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBatchRefusal(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for _, uid := range []string{"one", "two"} {
		path := filepath.Join(dir, "workbuddy-"+uid+".json")
		if err := os.WriteFile(path, []byte(`{"uid":"`+uid+`","realm":"global","accessToken":"at-`+uid+`","refreshToken":"rt-`+uid+`","expiresAt":4102444800}`), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	for _, status := range []int{401, 403, 429, 200} {
		calls := 0
		client := &http.Client{Transport: batchTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			body := "denied"
			if status == 200 {
				body = `{"code":14051,"msg":"already claimed"}`
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		const base = "http://127.0.0.1"
		up := &upstream.Client{HTTP: client, BillingBaseCN: base, BillingBaseGlobal: base, GlobalEnabled: true}
		rows := trialBatch(up, files)
		if status == 200 {
			if len(rows) != 2 || rows[0].status != trialAlready {
				t.Errorf("idempotence: %+v", rows)
			}
		} else if calls != 1 || len(rows) != 1 {
			t.Errorf("status %d: calls=%d rows=%d", status, calls, len(rows))
		}
	}
}
