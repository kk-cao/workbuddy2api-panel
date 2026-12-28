package pool

import (
	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestGateway401ResponsesStraddlePause(t *testing.T) {
	for _, domain := range []string{"www.workbuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := New("")
				defer p.Close()
				a := &auth.Auth{UID: "one", AccessToken: "at", RefreshToken: "rt", Domain: domain, ExpiresAt: 9999999999}
				p.Add(a)
				// All three attempts were picked before the earliest refusal.
				first, slow, last := p.LoginAttempt(a), p.LoginAttempt(a), p.LoginAttempt(a)
				p.NoteGateway401(first)
				if p.NoteLoginSuccess(last) {
					t.Error("a late success cleared newer evidence")
				}
				time.Sleep(7 * time.Second)
				p.NoteGateway401(slow)
				if st, _ := p.Status(a.UID); st.ConsecutiveFails != 1 {
					t.Error("late response counted twice")
				}
				time.Sleep(time.Minute)
				p.NoteGateway401(last)
				if st, _ := p.Status(a.UID); st.ConsecutiveFails != 1 || st.Cooling || !p.DispatchStillAllowed(a) {
					t.Error("late response started another pause")
				}
				next := p.LoginAttempt(a)
				p.NoteGateway401(next)
				if st, _ := p.Status(a.UID); st.ConsecutiveFails != 2 || !st.Cooling {
					t.Error("missed independent denial")
				}
				p.HoldUnauthorized(first, 2*time.Hour)
				if wait := p.ExplicitWait(a, ""); wait < 119*time.Minute {
					t.Error("dropped server deadline")
				}
			})
		})
	}
}

func TestLoginResultAppliesOnlyToTheSendingCredential(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "a", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999}
	p.Add(a)
	if !p.CredentialConflict(&auth.Auth{UID: "b", AccessToken: "other", RefreshToken: "rt"}) ||
		!p.CredentialConflict(&auth.Auth{UID: "b", AccessToken: "at", RefreshToken: "other"}) ||
		p.CredentialConflict(&auth.Auth{UID: "b", AccessToken: "at2", RefreshToken: "rt2"}) {
		t.Fatal("conflicting account identity")
	}
	prior := p.LoginAttempt(a)
	a.Lock()
	a.AccessToken = "rotated"
	a.RefreshToken = "changed"
	a.Unlock()
	if p.NoteLoginCheckin(prior) || p.RecordBalance(prior, CreditsSnapshot{Remain: 99}, true) {
		t.Fatal("accepted stale account result")
	}
	current := p.LoginAttempt(a)
	if !p.NoteLoginCheckin(current) || !p.RecordBalance(current, CreditsSnapshot{Remain: 123}, false) {
		t.Fatal("ignored current result")
	}
	p.AddLogin(&auth.Auth{UID: "a", AccessToken: "replacement", RefreshToken: "replacement-rt", ExpiresAt: 9999999999})
	if p.RecordBalance(current, CreditsSnapshot{Remain: 1}, false) || p.NoteLoginCheckin(current) {
		t.Fatal("accepted old generation")
	}
}

func TestLoginHoldSurvivesRestart(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	a := &auth.Auth{UID: "one", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999}
	p := New(state)
	p.Add(a)
	p.HoldUnauthorized(p.LoginAttempt(a), time.Hour)
	p.Flush()
	p.Close()
	p = New(state)
	defer p.Close()
	p.Add(a)
	if p.CanMaintain(a) || p.DispatchStillAllowed(a) || p.LoginWait(a) <= 0 || p.ExplicitWait(a, "") < 59*time.Minute {
		t.Fatal("restart cleared denial")
	}
	fresh := &auth.Auth{UID: a.UID, AccessToken: "new", RefreshToken: "new", ExpiresAt: 9999999999}
	p.AddLogin(fresh)
	if p.LoginWait(fresh) > 0 || p.ExplicitWait(fresh, "") < 59*time.Minute || p.CanMaintain(fresh) {
		t.Fatal("re-login altered explicit wait")
	}
}
