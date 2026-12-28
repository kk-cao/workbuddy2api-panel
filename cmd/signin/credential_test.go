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
	for _, mode := range []string{"busy", "spent", "conflict", "denied", "disabled", "changed", "backup", "summary", "redirect", "quotaChanged"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-one.json")
			raw := `{"auth":{"accessToken":"at","refreshToken":"rt","domain":"www.codebuddy.ai","expiresAt":4102444800},"account":{"uid":"fixture"}}`
			if mode == "conflict" {
				raw = strings.Replace(raw, `"domain"`, `"realm":"cn","domain"`, 1)
			}
			if mode == "quotaChanged" {
				raw = strings.Replace(raw, "www.codebuddy.ai", "www.codebuddy.cn", 1)
			}
			if mode == "backup" {
				raw = `{"accessToken":"at","refreshToken":"rt","uid":"fixture","expiresAt":1}`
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
			case "summary":
				want = 3
			case "changed", "denied", "redirect", "quotaChanged":
				want = 1
			case "backup":
				want = 4
			}
			transport := batchTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				host := "global.test"
				if mode == "backup" || mode == "quotaChanged" {
					host = "cn.test"
				}
				if r.URL.Host != host {
					t.Error("incorrect realm")
				}
				status, body := 401, `{"code":401,"msg":"PRIVATE"}`
				switch mode {
				case "summary":
					if calls < 3 {
						status, body = 200, `{"code":0,"data":{"active":true}}`
					}
				case "redirect":
					return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://cn.test/"}}, Body: http.NoBody}, nil
				case "changed", "quotaChanged":
					if err := os.WriteFile(path, []byte(raw+" "), 0600); err != nil {
						t.Fatal(err)
					}
					status, body = 200, `{"code":0,"data":{"active":true}}`
				case "backup":
					status, body = 200, `{"code":0,"data":{"uid":"fixture"}}`
					if strings.HasSuffix(r.URL.Path, "/refresh") {
						body = `{"code":0,"data":{"accessToken":"new","refreshToken":"rotated","expiresIn":86400}}`
					}
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			files := []string{path}
			if mode == "denied" || mode == "summary" || mode == "redirect" || mode == "quotaChanged" {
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
				ChatBaseCN:        "https://cn.test", WebBaseCN: "https://cn.test",
				GlobalEnabled: mode != "disabled",
			}
			rows, _, _, _ := signinBatch(up, files)
			if len(rows) != 1 || strings.Contains(rows[0].detail, "PRIVATE") {
				t.Error("unsafe report or batch continued")
			}
			if mode == "backup" {
				bak, err := os.ReadFile(path + ".bak")
				if err != nil || string(bak) != raw {
					t.Error("original backup lost")
				}
			}
			if calls != want {
				t.Errorf("requests=%d want %d", calls, want)
			}
		})
	}
}
