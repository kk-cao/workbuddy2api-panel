package upstream

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

const (
	refreshProcessRole = "WB_TEST_REFRESH_PROCESS"
	refreshSent        = "exchange\n"
	refreshCrash       = 73
)

func readProcessAuth(t *testing.T, path string) *auth.Auth {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read fixture")
	}
	a, err := auth.Parse(raw)
	if err != nil {
		t.Fatal("cannot parse fixture")
	}
	a.FilePath = path
	return a
}

// Each invocation starts with a fresh Client and reads only the shared fixture.
// The parent holds the first response until the competing process exits.
func TestRefreshProcessChild(t *testing.T) {
	role := os.Getenv(refreshProcessRole)
	if role == "" {
		t.Skip("subprocess only")
	}
	a := readProcessAuth(t, "credential.json")
	want := "initial"
	if role == "replacement" {
		want = "replacement-rt"
	}
	if a.RefreshToken != want || !a.NeedsRefresh(time.Minute) {
		t.Fatal("wrong starting credential")
	}
	c := testClient(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/console/account":
			return jsonResp(200, `{"code":0,"data":{"uid":"fixture"}}`), nil
		case "/v2/plugin/auth/token/refresh":
			if r.Header.Get("X-Refresh-Token") != want {
				t.Fatal("unexpected refresh credential")
			}
		default:
			t.Fatal("unexpected request")
		}
		if _, err := io.WriteString(os.Stdout, refreshSent); err != nil {
			t.Fatal("cannot signal exchange")
		}
		switch role {
		case "crash":
			os.Exit(refreshCrash) // no deferred lease cleanup
		case "hold":
			var release [1]byte
			if _, err := io.ReadFull(os.Stdin, release[:]); err != nil {
				t.Fatal("missing release")
			}
		case "unknown", "contender":
			return jsonResp(502, `{"code":502}`), nil
		case "replacement":
		default:
			t.Fatal("unexpected role")
		}
		return jsonResp(200, `{"code":0,"data":{"accessToken":"next-at","refreshToken":"next-rt","expiresIn":3600}}`), nil
	})
	c.GlobalEnabled = true
	c.ChatBaseGlobal = c.ChatBaseCN
	err := c.RefreshToken(a)
	if role == "unknown" || role == "contender" {
		if err == nil {
			t.Fatal("unexpected success")
		}
		return
	}
	if err != nil || a.RefreshToken != "next-rt" || a.AccessToken != "next-at" {
		t.Fatal("rotation failed")
	}
}

func TestRefreshProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"www.codebuddy.cn", "www.workbuddy.ai"} {
		for _, mode := range []string{"hold", "crash", "unknown"} {
			t.Run(domain+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "credential.json")
				save := func(at, rt string) {
					a := &auth.Auth{FilePath: path, UID: "fixture", Domain: domain,
						AccessToken: at, RefreshToken: rt, ExpiresAt: time.Now().Add(30 * time.Second).Unix()}
					a.BackfillRealm()
					if rt == "replacement-rt" {
						if err := readProcessAuth(t, path).ReplaceWith(a); err != nil {
							t.Fatal("cannot replace fixture")
						}
						return
					}
					if err := a.SaveAtomic(); err != nil {
						t.Fatal("cannot save fixture")
					}
				}
				save("initial-at", "initial")
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				child := func(role string) *exec.Cmd {
					cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRefreshProcessChild$")
					cmd.Dir = dir
					cmd.Env = append(os.Environ(), refreshProcessRole+"="+role)
					return cmd
				}
				run := func(role string, want int) {
					t.Helper()
					out, err := child(role).Output()
					if err != nil {
						t.Fatalf("%s child failed: %v", role, err)
					}
					if got := bytes.Count(out, []byte(refreshSent)); got != want {
						t.Errorf("%s exchanges = %d, want %d", role, got, want)
					}
				}
				first := child(mode)
				in, err := first.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				out, err := first.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := first.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if first.ProcessState == nil {
						cancel()
						first.Wait()
					}
				}()
				reader := bufio.NewReader(out)
				if line, err := reader.ReadString('\n'); err != nil || line != refreshSent {
					t.Fatal("first process did not signal exchange")
				}
				if mode == "hold" {
					run("contender", 0)
					if _, err := in.Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
				}
				rest, err := io.ReadAll(reader)
				if err != nil || bytes.Contains(rest, []byte(refreshSent)) {
					t.Fatal("incomplete output or duplicate first exchange")
				}
				err = first.Wait()
				if mode == "crash" {
					if first.ProcessState.ExitCode() != refreshCrash {
						t.Fatal("did not exit at simulated send")
					}
				} else if err != nil {
					t.Fatalf("first child failed: %v", err)
				}
				if mode != "hold" {
					run("contender", 0)
					save("replacement-at", "replacement-rt")
					run("replacement", 1)
				}
				a := readProcessAuth(t, path)
				if a.RefreshToken != "next-rt" || a.AccessToken != "next-at" || a.NeedsRefresh(time.Minute) {
					t.Fatal("rotation not persisted")
				}
			})
		}
	}
}
