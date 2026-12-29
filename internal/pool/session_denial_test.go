package pool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestSessionDenialLifetime(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				fresh := func(at, rt string) *auth.Auth {
					a := &auth.Auth{UID: "fixture-one", Domain: domain, AccessToken: at, RefreshToken: rt, ExpiresAt: time.Now().Add(27 * 24 * time.Hour).Unix()}
					a.BackfillRealm()
					return a
				}
				p := New(path)
				defer p.Close()
				a := fresh("private-access", "private-refresh")
				p.Add(a)
				first := p.LoginAttempt(a)
				if p.CheckDeniedSession(first, "Bearer wrong", 0) {
					t.Fatal("wrong bearer matched")
				}
				if !p.CheckDeniedSession(first, "Bearer private-access", 90*time.Second) {
					t.Fatal("denial not recorded")
				}
				if p.CanMaintain(a) || p.DispatchStillAllowed(a) || p.NoteLoginSuccess(first) {
					t.Fatal("late success allowed")
				}
				st, _ := p.Status(a.UID)
				if !st.LoginVerificationRequired || !st.Paused || st.Disabled || st.RenewDead || st.UpstreamRestricted {
					t.Fatal("quarantine classification")
				}
				raw, err := os.ReadFile(path)
				if err != nil || strings.Contains(string(raw), "private-") || !strings.Contains(string(raw), stopKey("private-access")) {
					t.Fatal("credential in state or missing disk state")
				}
				p.Close()
				q := New(path)
				defer q.Close()
				same := fresh("private-access", "private-refresh")
				q.SyncToDir([]*auth.Auth{same})
				if q.CanMaintain(same) || q.DispatchStillAllowed(same) || q.ExplicitWait(same, "") < 89*time.Second {
					t.Fatal("restart lost stop or shorter wait")
				}
				oldLogin := q.LoginAttempt(same)
				newer := fresh("replacement-access", "replacement-refresh")
				q.AddLogin(newer)
				if q.CheckDeniedSession(oldLogin, "", 0) || q.CanMaintain(newer) {
					t.Fatal("stale response or explicit server wait lost")
				}
				time.Sleep(91 * time.Second)
				if !q.CanMaintain(newer) || !q.DispatchStillAllowed(newer) {
					t.Fatal("fresh login did not recover")
				}
				previous := q.LoginAttempt(newer)
				newer.Lock()
				newer.AccessToken = "rotated-access"
				newer.RefreshToken = "rotated-refresh"
				newer.Unlock()
				if q.CheckDeniedSession(previous, "", 0) || q.CheckDeniedSession(q.LoginAttempt(newer), "Bearer replacement-access", 0) {
					t.Fatal("old response paused rotated login")
				}
				newer.Lock()
				newer.ExpiresAt = time.Now().Add(time.Minute).Unix()
				newer.Unlock()
				if !q.CanMaintain(newer) {
					t.Fatal("normal expiry alone stopped login")
				}
				if !q.CheckDeniedSession(q.LoginAttempt(newer), "", 0) || q.CanMaintain(newer) {
					t.Fatal("explicit session denial lost just before expiry")
				}
			})
		})
	}
}

func TestSessionDenialStorage(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		for _, mode := range []string{"missing-once", "write-retry", "fresh-then-old"} {
			t.Run(domain+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					parent := filepath.Join(t.TempDir(), "state-base")
					if mode == "write-retry" {
						if err := os.WriteFile(parent, []byte("fixture"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					path := filepath.Join(parent, "state.json")
					fresh := func(value string) *auth.Auth {
						a := &auth.Auth{UID: "fixture", Domain: domain, AccessToken: "access-" + value, RefreshToken: "refresh-" + value, ExpiresAt: time.Now().Add(27 * 24 * time.Hour).Unix()}
						a.BackfillRealm()
						return a
					}
					p := New(path)
					defer p.Close()
					first := fresh("one")
					p.Add(first)
					if !p.CheckDeniedSession(p.LoginAttempt(first), "", 0) || p.DispatchStillAllowed(first) {
						t.Fatal("no initial hold")
					}
					if mode == "write-retry" {
						if !p.dirty.Load() || p.persistFails == 0 {
							t.Fatal("failed write did not schedule retry")
						}
						if err := os.Remove(parent); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(parent, 0700); err != nil {
							t.Fatal(err)
						}
						p.Flush()
					}
					p.Close()
					q := New(path)
					if mode == "missing-once" {
						q.SyncToDir(nil)
					} else if mode == "fresh-then-old" {
						second := fresh("two")
						q.AddLogin(second)
						if !q.DispatchStillAllowed(second) || !q.CheckDeniedSession(q.LoginAttempt(second), "", 0) {
							t.Error("second credential treated as the first")
						}
					}
					q.Close()
					r := New(path)
					defer r.Close()
					same := fresh("one")
					r.SyncToDir([]*auth.Auth{same})
					st, _ := r.Status(same.UID)
					if r.DispatchStillAllowed(same) || r.CanMaintain(same) || !st.LoginVerificationRequired || st.UpstreamRestricted || st.RenewDead {
						t.Fatal("old login lost its check after reload")
					}
					healthy := fresh("never-rejected")
					r.AddLogin(healthy)
					if !r.CanMaintain(healthy) || !r.DispatchStillAllowed(healthy) {
						t.Fatal("independent credential blocked")
					}
				})
			})
		}
	}
}
