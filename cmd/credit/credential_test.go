package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

type batchTransport func(*http.Request) (*http.Response, error)

func (f batchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCredentialGuard(t *testing.T) {
	for _, mode := range []string{"cn", "busy", "spent", "conflict", "denied", "nested", "redirect", "success", "shared"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-one.json")
			raw := `{"auth":{"accessToken":"at","refreshToken":"rt","domain":"www.codebuddy.ai","expiresAt":4102444800},"account":{"uid":"fixture"}}`
			if mode == "cn" {
				raw = `{"uid":"fixture","accessToken":"at","refreshToken":"rt","expiresAt":4102444800}`
			}
			if mode == "conflict" {
				raw = strings.Replace(raw, `"domain"`, `"realm":"cn","domain"`, 1)
			}

			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "busy" || mode == "spent" {
				lease, err := auth.BeginRefresh(&auth.Auth{FilePath: path}, "rt")
				if err != nil {
					t.Fatal(err)
				}
				if mode == "spent" {
					if err := lease.Finish(false); err != nil {
						t.Fatal(err)
					}
				} else {
					defer lease.Finish(false)
				}
			}
			calls, want := 0, 0
			switch mode {
			case "nested", "denied", "success", "redirect", "cn":
				want = 1
			}
			transport := batchTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				host, path := "www.workbuddy.ai", "/billing/meter/get-user-resource"
				if mode == "cn" {
					host, path = "www.codebuddy.cn", "/v2"+path
				}
				if r.URL.Host != host || r.URL.Path != path {
					t.Error("incorrect realm")
				}
				status, body := 401, `{"code":401,"msg":"PRIVATE"}`
				switch mode {
				case "nested":
					status, body = 200, `{"code":0,"data":{"error":{"code":"401","message":"PRIVATE"}}}`
				case "redirect":
					return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://www.codebuddy.cn/"}}, Body: http.NoBody}, nil
				case "success", "cn":
					status, body = 200, `{"code":0,"data":{"uid":"fixture","Response":{"Data":{"Accounts":[{"CapacityRemain":4,"CapacitySize":9}]}}}}`
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})

			if mode == "denied" || mode == "nested" || mode == "redirect" || mode == "shared" {
				second := filepath.Join(dir, "workbuddy-two.json")
				other := strings.NewReplacer("\"fixture\"", "\"other\"", "\"at\"", "\"at-other\"", "\"rt\"", "\"rt-other\"").Replace(raw)
				if mode == "shared" {
					other = raw
				}
				if err := os.WriteFile(second, []byte(other), 0600); err != nil {
					t.Fatal(err)
				}
			}
			old, stdout := http.DefaultTransport, os.Stdout
			out, err := os.CreateTemp(dir, "report")
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			defer func() { http.DefaultTransport, os.Stdout = old, stdout }()
			http.DefaultTransport, os.Stdout = transport, out
			t.Setenv("WB2A_AUTH_DIR", dir)
			main()
			os.Stdout = stdout
			report, err := os.ReadFile(out.Name())
			if err != nil || strings.Contains(string(report), "PRIVATE") {
				t.Error("unsafe report")
			}
			if (mode == "success" || mode == "cn") && !strings.Contains(string(report), `"remain":4`) {
				t.Error("balance missing")
			}
			if calls != want {
				t.Errorf("requests=%d want %d", calls, want)
			}
		})
	}
}
