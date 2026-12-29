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

func TestCredentialTrialRetainsUpstreamWait(t *testing.T) {
	for _, kind := range []string{"remove", "scan", "explicit", "late"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				p := New(path)
				defer p.Close()
				a := &auth.Auth{UID: "one", AccessToken: "fixture-a", RefreshToken: "rt-a", ExpiresAt: 9999999999}
				p.Add(a)
				login := p.LoginAttempt(a)
				if kind == "explicit" {
					p.CheckDeniedSession(login, "", 10*time.Minute)
				} else {
					p.HoldUnauthorized(login, 10*time.Minute)
					if kind == "late" {
						p.HoldUnauthorized(login, time.Minute)
					}
				}
				if kind == "scan" {
					p.SyncToDir(nil)
				} else {
					p.Remove(a.UID)
				}
				p.Close()
				q := New(path)
				defer q.Close()
				q.AddLogin(a)
				time.Sleep(61 * time.Second)
				if q.ExplicitWait(a, "") < 538*time.Second || q.PickByUID(a.UID) != nil || q.CanMaintain(a) {
					t.Fatal("upstream deadline lost on re-import")
				}
				fresh := &auth.Auth{UID: "one", AccessToken: "fixture-b", RefreshToken: "rt-b", ExpiresAt: 9999999999}
				q.AddLogin(fresh)
				if q.ExplicitWait(fresh, "") < 538*time.Second || q.PickByUID(fresh.UID) != nil || q.CanMaintain(fresh) {
					t.Fatal("new login cleared account deadline")
				}
				time.Sleep(9 * time.Minute)
				if q.PickByUID(fresh.UID) == nil || !q.CanMaintain(fresh) {
					t.Fatal("wait continued after deadline")
				}
			})
		})
	}
}

func TestCredentialTrialImmediateRecoverySnapshot(t *testing.T) {
	for _, op := range []string{"chat", "search"} {
		t.Run(op, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				p := New(path)
				defer p.Close()
				a := &auth.Auth{UID: "test", AccessToken: "access-old", RefreshToken: "rt-old", ExpiresAt: 9999999999}
				p.Add(a)
				p.NoteGateway401(p.LoginAttempt(a))
				time.Sleep(61 * time.Second)
				if op == "chat" {
					if !p.NoteLoginSuccess(p.LoginAttempt(a)) {
						t.Fatal("success wasn't accepted")
					}
				} else {
					p.NoteSearchSuccess(p.LoginAttempt(a))
				}
				// Snapshot before the periodic flusher can run or Close can intervene.
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				copyPath := filepath.Join(t.TempDir(), "recovered.json")
				if err = os.WriteFile(copyPath, data, 0600); err != nil {
					t.Fatal(err)
				}
				q := New(copyPath)
				defer q.Close()
				q.Add(a)
				if !q.CanMaintain(a) {
					t.Fatal("recovered login inherited old first strike")
				}
				q.NoteGateway401(q.LoginAttempt(a))
				if st, _ := q.Status(a.UID); st.Paused || st.ConsecutiveFails != 1 {
					t.Fatal("crash turned first refusal into second")
				}
			})
		})
	}
}

func TestCredentialTrialRestart(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	defer auth.SetGlobalEnabled(old)
	for _, realm := range []string{"cn", "global"} {
		t.Run(realm, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				makeAuth := func(token string) *auth.Auth {
					domain := "www.workbuddy.cn"
					if realm == "global" {
						domain = "www.workbuddy.ai"
					}
					a := &auth.Auth{UID: "one", AccessToken: "private-access-" + token, RefreshToken: "private-refresh-" + token, ExpiresAt: time.Now().Add(28 * 24 * time.Hour).Unix(), Domain: domain}
					a.BackfillRealm()
					return a
				}
				restore := func() (*Pool, *auth.Auth) {
					p := New(path)
					t.Cleanup(p.Close)
					p.SetMaxInFlight(3)
					a := makeAuth("old")
					p.SyncToDir([]*auth.Auth{a})
					return p, a
				}
				p, a := restore()
				p.HoldUnauthorized(p.LoginAttempt(a), 2*time.Minute)
				state, err := os.ReadFile(path)
				if err != nil || strings.Contains(string(state), "private-") || !strings.Contains(string(state), "first_denials") {
					t.Fatal("first refusal missing or leaked")
				}
				p.Close()
				p, a = restore()
				if p.LoginWait(a) <= 0 || p.CanMaintain(a) || p.DispatchStillAllowed(a) {
					t.Fatal("lost initial hold on restart")
				}
				time.Sleep(61 * time.Second)
				if p.PickByUID(a.UID) != nil || p.ExplicitWait(a, "") <= 0 {
					t.Fatal("server deadline shortened")
				}
				time.Sleep(time.Minute)
				p.Close()
				p, a = restore()
				if p.CanMaintain(a) || !p.DispatchStillAllowed(a) {
					t.Fatal("wrong foreground/background gates after restart")
				}
				if !p.Acquire(a.UID) || p.Acquire(a.UID) {
					t.Fatal("expected exactly one free slot")
				}
				p.Release(a.UID)
				login := p.LoginAttempt(a)
				if p.NoteLoginResult(login, false) {
					t.Fatal("cancelled stream authorized recovery")
				}
				p.HoldUnauthorized(login, 0)
				p.Close()
				time.Sleep(48 * time.Hour)
				p, a = restore()
				check := func() {
					st, _ := p.Status(a.UID)
					if st.Disabled || st.RenewDead || st.UpstreamRestricted || !st.LoginVerificationRequired || !st.Paused || p.CanMaintain(a) || p.DispatchStillAllowed(a) || p.PickByUID(a.UID) != nil || p.Revive(a.UID) {
						t.Fatal("timer, reload or local reset bypassed isolation")
					}
				}
				check()
				p.Remove(a.UID)
				a = makeAuth("old")
				p.AddLogin(a)
				check()
				b := makeAuth("new")
				p.AddLogin(b)
				p.HoldUnauthorized(login, time.Hour)
				if !p.DispatchStillAllowed(b) || !p.CanMaintain(b) || p.ExplicitWait(b, "") > 0 {
					t.Fatal("old refusal followed new login")
				}
				p.AddLogin(makeAuth("old"))
				check()
			})
		})
	}
}

func TestCredentialTrialReimportAndLateReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := New("")
		defer p.Close()
		p.SetMaxInFlight(3)
		a := &auth.Auth{UID: "one", AccessToken: "first", RefreshToken: "first-rt", ExpiresAt: 9999999999}
		b := &auth.Auth{UID: "unrelated", AccessToken: "another", RefreshToken: "another-rt", ExpiresAt: 9999999999}
		p.Add(a)
		p.Add(b)
		slow := p.LoginAttempt(a)
		p.NoteGateway401(slow)
		p.Remove(a.UID)
		p.AddLogin(a)
		if p.LoginWait(a) <= 0 || p.PickByUID(a.UID) != nil || p.CanMaintain(a) {
			t.Fatal("remove and re-import reset first denial")
		}
		if p.PickByUID(b.UID) == nil || !p.CanMaintain(b) {
			t.Fatal("different credential affected")
		}
		time.Sleep(61 * time.Second)
		p.HoldUnauthorized(slow, time.Hour)
		if p.ExplicitWait(a, "") > 0 || p.NoteLoginSuccess(slow) {
			t.Fatal("removed login affected re-import")
		}
		first := p.LoginAttempt(a)
		p.NoteSearchSuccess(first)
		if st, _ := p.Status(a.UID); st.ConsecutiveFails != 0 {
			t.Fatal("search did not clear auth failure count")
		}
		if !p.CanMaintain(a) {
			t.Fatal("fresh authenticated search did not recover")
		}
		old := p.LoginAttempt(a)
		p.NoteGateway401(old)
		if p.CanMaintain(a) {
			t.Fatal("first denial did not protect")
		}
		if err := a.CommitRotation("first", "first-rt", auth.Rotation{Access: "new", Refresh: "new-rt", ExpiresAt: 9999999999}); err != nil {
			t.Fatal(err)
		}
		if !p.DispatchStillAllowed(a) || !p.CanMaintain(a) || p.LoginWait(a) > 0 {
			t.Fatal("replacement inherited old hold")
		}
		p.NoteGateway401(p.LoginAttempt(a))
		if p.LoginWait(a) <= 0 {
			t.Fatal("new refusal merged with previous credential")
		}
		time.Sleep(61 * time.Second)
		if !p.NoteLoginSuccess(p.LoginAttempt(a)) {
			t.Fatal("new chat failed to restore")
		}
		p.NoteGateway401(old)
		st, _ := p.Status(a.UID)
		if st.ConsecutiveFails != 0 || st.Paused || st.Cooling || st.InFlightMax != 3 || !p.CanMaintain(a) {
			t.Fatal("late refusal contaminated recovery")
		}
	})
}
