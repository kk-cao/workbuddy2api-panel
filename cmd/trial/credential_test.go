package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestCredentialGuard(t *testing.T) {
	for _, mode := range []string{"cn", "busy", "spent", "conflict", "denied", "disabled", "masked", "success", "wait", "business", "redirect"} {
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
			case "masked", "denied", "success", "wait", "business", "redirect":
				want = 1
			}
			transport := batchTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Host != "global.test" {
					t.Error("incorrect realm")
				}
				status, body := 401, `{"code":401,"msg":"PRIVATE"}`
				switch mode {
				case "wait":
					return &http.Response{StatusCode: 200, Header: http.Header{"Retry-After": {"60"}}, Body: io.NopCloser(strings.NewReader(`{"code":14051}`))}, nil
				case "business":
					status, body = 200, `{"code":401,"msg":"code=14051 PRIVATE"}`
				case "redirect":
					return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://cn.test/"}}, Body: http.NoBody}, nil
				case "masked":
					body = `{"code":14051,"msg":"PRIVATE"}`
				case "success":
					status, body = 200, `{"code":0,"data":{"uid":"fixture"}}`
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			files := []string{path}
			if want == 1 && mode != "success" {
				second := filepath.Join(dir, "workbuddy-two.json")
				other := strings.NewReplacer("\"fixture\"", "\"other\"", "\"at\"", "\"at-other\"", "\"rt\"", "\"rt-other\"").Replace(raw)
				if err := os.WriteFile(second, []byte(other), 0600); err != nil {
					t.Fatal(err)
				}
				files = append(files, second)
			}
			up := &upstream.Client{
				HTTP:              &http.Client{Transport: transport},
				BillingBaseCN:     "https://cn.test",
				BillingBaseGlobal: "https://global.test",

				GlobalEnabled: mode != "disabled",
			}
			rows := trialBatch(up, files)
			if len(rows) != 1 || strings.Contains(rows[0].detail, "PRIVATE") {
				t.Error("unsafe report or batch continued")
			}
			expected := trialFailed
			if mode == "cn" {
				expected = trialNotApp
			} else if mode == "success" {
				expected = trialOK
			}
			if len(rows) != 1 || rows[0].status != expected {
				t.Error("unexpected trial status")
			}
			if calls != want {
				t.Errorf("requests=%d want %d", calls, want)
			}
		})
	}
}
