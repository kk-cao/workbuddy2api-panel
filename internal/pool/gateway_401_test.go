package pool

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestGateway401FixedWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := New("")
		defer p.Close()
		a := &auth.Auth{UID: "test", AccessToken: "a", RefreshToken: "r"}
		p.Add(a)
		login := p.LoginAttempt(a)
		p.NoteGateway401(login)
		for i := 0; i < 12; i++ {
			time.Sleep(4999 * time.Millisecond)
			p.NoteGateway401(login)
			// Repeated observers during the *same* hold are not evidence
			// of a second independently dispatched request.
			p.NoteGateway401(p.LoginAttempt(a))
			if st, _ := p.Status(a.UID); st.ConsecutiveFails != 1 || st.Paused || st.DegradeUntil.After(time.Now()) {
				t.Fatalf("duplicate strike during hold %d", i)
			}
			time.Sleep(time.Millisecond)
		}
		p.NoteGateway401(p.LoginAttempt(a))
		if st, _ := p.Status(a.UID); st.ConsecutiveFails != 2 || !st.LoginVerificationRequired || !st.Paused || st.Disabled {
			t.Fatal("second independent refusal did not isolate this login")
		}
	})
}

func TestLoginGenerationNotReused(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "test", AccessToken: "old", RefreshToken: "old-rt"})
	old := p.CredGen("test")
	p.Remove("test")
	p.AddLogin(&auth.Auth{UID: "test", AccessToken: "new", RefreshToken: "new-rt"})
	if p.MarkRenewDeadForGen("test", old, "revoked") || p.DisableForGen("test", old, sessionDeadReason) {
		t.Fatal("old response applied after remove and re-add")
	}
}

func TestLoginIgnoresStaleBalanceAndPreservesPause(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "test", AccessToken: "old", RefreshToken: "old-rt"}
	p.Add(a)
	p.Pause(a.UID)
	p.DisableForGen(a.UID, p.CredGenFor(a), sessionDeadReason)
	next := &auth.Auth{UID: a.UID, AccessToken: "new", RefreshToken: "new-rt"}
	p.AddLogin(next)
	if st, _ := p.Status(a.UID); st.Disabled || !st.Paused {
		t.Fatal("late session death followed by re-login undid manual pause")
	}
	p.Resume(a.UID)
	p.Cooldown(a.UID, CoolHard, time.Hour, "credit")
	if p.ApplyBalance(a, CreditsSnapshot{Remain: 999}) {
		t.Fatal("accepted old balance")
	}
	if st, _ := p.Status(a.UID); !st.Cooling || st.Credits != 0 {
		t.Fatal("old token cleared credit hold")
	}
	if !p.ApplyBalance(next, CreditsSnapshot{Remain: 100}) {
		t.Fatal("current balance refused")
	}
	if st, _ := p.Status(a.UID); st.Cooling || st.Credits != 100 {
		t.Fatal("current token did not clear credit hold")
	}
}

func TestReloginClearsOnlyLocalLoginFailures(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "test", AccessToken: "old", RefreshToken: "old-rt"}
	p.Add(a)
	for range defaultDegradeThreshold + 1 {
		p.NoteFailures(a.UID)
	}
	p.AddLogin(&auth.Auth{UID: a.UID, AccessToken: "old", RefreshToken: "old-rt"})
	if st, _ := p.Status(a.UID); st.ConsecutiveFails != 1 || !st.DegradeUntil.After(time.Now()) {
		t.Fatal("re-importing same credential cleared the hold")
	}
	p.AddLogin(&auth.Auth{UID: a.UID, AccessToken: "new", RefreshToken: "new-rt"})
	if st, _ := p.Status(a.UID); st.ConsecutiveFails != 0 || !st.DegradeUntil.IsZero() {
		t.Fatal("replacement login inherited previous failure streak or quarantine")
	}
}

func TestLateSessionFailurePreservesPauseAndRevocation(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "test", AccessToken: "old", RefreshToken: "old-rt"}
	p.Add(a)
	p.Pause(a.UID)
	p.RevokeRefresh(a, "old-rt")
	p.DisableForGen(a.UID, p.CredGen(a.UID), sessionDeadReason)
	if st, _ := p.Status(a.UID); !st.Paused || !st.Disabled || st.DisabledReason != revokedReason {
		t.Fatalf("late response overwrote pause or revocation: paused=%t disabled=%t reason=%s", st.Paused, st.Disabled, st.DisabledReason)
	}
}
