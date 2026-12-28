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

func TestBatchCredentialOwnership(t *testing.T) {
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		dir := t.TempDir()
		var files []string
		for _, uid := range []string{"A", "B"} {
			path := filepath.Join(dir, "workbuddy-"+uid+".json")
			raw := `{"uid":"` + uid + `","domain":"` + domain + `","accessToken":"access-` + uid + `","refreshToken":"shared","expiresAt":1}`
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			files = append(files, path)
		}
		calls := 0
		up := &upstream.Client{ChatBaseCN: "http://127.0.0.1", ChatBaseGlobal: "http://127.0.0.1", GlobalEnabled: true, HTTP: &http.Client{Transport: batchTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 401, Header: http.Header{}, Body: http.NoBody}, nil
		})}}
		_, _, _, failed := signinBatch(up, files)
		if calls != 0 || failed == 0 {
			t.Errorf("ambiguous ownership sent %d requests", calls)
		}
	}
}

func (f batchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBatchRefusal(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for _, uid := range []string{"one", "two"} {
		path := filepath.Join(dir, "workbuddy-"+uid+".json")
		if err := os.WriteFile(path, []byte(`{"uid":"`+uid+`","realm":"cn","accessToken":"at-`+uid+`","refreshToken":"rt-`+uid+`","expiresAt":4102444800}`), 0600); err != nil {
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
				body = `{"code":14001,"msg":"已签到"}`
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		const base = "http://127.0.0.1"
		up := &upstream.Client{HTTP: client, BillingBaseCN: base, BillingBaseGlobal: base, GlobalEnabled: true}
		rows, _, _, _ := signinBatch(up, files)
		if status == 200 {
			if len(rows) != 2 || rows[0].status != "ALREADY" {
				t.Errorf("idempotence: %+v", rows)
			}
		} else if calls != 1 || len(rows) != 1 {
			t.Errorf("status %d: calls=%d rows=%d", status, calls, len(rows))
		}
	}
	calls := 0
	client := &http.Client{Transport: batchTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		status, body := 401, "denied"
		if calls == 1 {
			status, body = 200, `{"code":0,"data":{}}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	const base = "http://127.0.0.1"
	rows, _, _, _ := signinBatch(&upstream.Client{HTTP: client, BillingBaseCN: base}, files)
	if calls != 2 || len(rows) != 1 || rows[0].status != "OK" {
		t.Fatalf("balance refusal: calls=%d rows=%+v", calls, rows)
	}
}

func TestBatchRefusalDuringRefresh(t *testing.T) {
	dir := t.TempDir()
	var files []string
	initial := map[string]string{}
	const raw = `{"uid":"expired","accessToken":"fake","refreshToken":"fake","expiresAt":1}`
	for _, id := range []string{"one", "two"} {
		path := filepath.Join(dir, "workbuddy-"+id+".json")
		initial[path] = strings.ReplaceAll(strings.ReplaceAll(raw, "expired", id), "fake", "value-"+id)
		if err := os.WriteFile(path, []byte(initial[path]), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	var paths []string
	client := &http.Client{Transport: batchTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		return &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("denied"))}, nil
	})}
	rows, _, _, _ := signinBatch(&upstream.Client{HTTP: client, ChatBaseCN: "http://127.0.0.1"}, files)
	if len(rows) != 1 || len(paths) != 1 || !strings.HasSuffix(paths[0], "/refresh") {
		t.Fatalf("rows=%d paths=%v", len(rows), paths)
	}
	for _, file := range files {
		if b, err := os.ReadFile(file); err != nil || string(b) != initial[file] {
			t.Errorf("credential changed or unreadable: %v", err)
		}
	}
}
