package pool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestDurableAccountStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p := New(path)
	account := func(id, rt string) *auth.Auth {
		return &auth.Auth{UID: id, AccessToken: "access-fixture", RefreshToken: rt, ExpiresAt: 9999999999}
	}
	for _, id := range []string{"manual", "restricted", "revoked", "expired", "paused"} {
		p.Add(account(id, "old-credential"))
	}
	p.Disable("manual", manualReason)
	p.Pause("paused")
	p.Disable("expired", sessionDeadReason)
	p.Disable("restricted", restrictedReason+"; appeal in WorkBuddy")
	p.Disable("restricted", manualReason)
	p.Cooldown("restricted", CoolSoft, time.Minute, "late")
	p.RevokeRefresh(p.AuthByUID("revoked"), "old-credential")
	p.Close()
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "old-credential") || strings.Contains(string(raw), "access-fixture") {
		t.Fatal("missing or unsafe state")
	}
	p = New(path)
	defer p.Close()
	for _, id := range []string{"manual", "restricted", "revoked", "expired", "paused"} {
		p.Add(account(id, "old-credential"))
	}
	if p.Revive("restricted") || p.Revive("revoked") {
		t.Fatal("generic revive lifted a stop")
	}
	for _, id := range []string{"manual", "restricted", "expired", "paused"} {
		p.AddLogin(account(id, "new-credential"))
	}
	for _, id := range []string{"manual", "restricted", "paused"} {
		if p.CanMaintain(p.AuthByUID(id)) {
			t.Fatalf("login reactivated %q", id)
		}
	}
	if !p.CanMaintain(p.AuthByUID("expired")) {
		t.Fatal("replacement login did not clear credential failure")
	}
	stale := p.AuthByUID("revoked")
	same := account("revoked", "old-credential")
	same.AccessToken = "different"
	p.AddLogin(same)
	if p.CanMaintain(same) {
		t.Fatal("new access token cleared revocation")
	}
	fresh := account("revoked", "new-credential")
	p.AddLogin(fresh)
	p.RevokeRefresh(stale, "old-credential")
	if !p.CanMaintain(fresh) {
		t.Fatal("stale refusal blocked new credentials")
	}
	p.Remove("restricted")
	p.Remove("revoked")
	p.Close()
	p2 := New(path)
	defer p2.Close()
	p2.AddLogin(account("restricted", "replacement"))
	p2.AddLogin(account("revoked", "old-credential"))
	for _, id := range []string{"restricted", "revoked"} {
		st, ok := p2.Status(id)
		if !ok || !st.Disabled || p2.DispatchStillAllowed(p2.AuthByUID(id)) {
			t.Fatalf("re-import cleared stop for %s: %+v", id, st)
		}
	}
}

func TestExplicitWaitSurvivesLocalActionsAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p := New(path)
	a := &auth.Auth{UID: "test"}
	p.Add(a)
	p.SetSoftRateMax(time.Minute)
	until := time.Now().Add(4 * time.Hour)
	p.CooldownSoftForModel(a.UID, time.Second, until.Add(time.Hour), "model", "6004")
	p.CooldownSoftForModel(a.UID, time.Second, until, "model", "6004")
	p.CooldownSoftRate(a.UID, time.Second, until, "429")
	p.CooldownSoftRate(a.UID, time.Second, until.Add(-time.Hour), "late")
	p.BlockModelBackoff(a.UID, "model", "11102")
	p.BlockModelClear(a.UID, "model")
	p.NoteSuccess(a.UID)
	p.Disable(a.UID, manualReason)
	p.Revive(a.UID)
	p.Cooldown(a.UID, CoolHard, 8*time.Hour, "credit")
	p.ReenableIfCredits(a.UID, 1000, 1000)
	p.Close()
	p = New(path)
	defer p.Close()
	p.Add(a)
	if got := p.RetryAfter("cn", "model"); got < 299*time.Minute {
		t.Errorf("model wait=%s", got)
	}
	if got := p.RetryAfter("cn", "other"); got < 239*time.Minute || got > 4*time.Hour {
		t.Errorf("account wait=%s", got)
	}
	if p.CanMaintain(a) || p.Pick() != nil {
		t.Fatal("account cooling but dispatchable")
	}
}

func TestLegacyRestrictionAndCappedWait(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	until := time.Now().Add(4 * time.Hour).UTC().Format(time.RFC3339)
	data := `{"accounts":{"restricted":{"disabled":true,"reason":"account restricted by upstream (11140); appeal in WorkBuddy"},"limited":{"model_cooldowns":{"model":{"until":"2020-01-01T00:00:00Z","reset_at":"` + until + `","reason":"6004"}}}}}`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	p := New(file)
	defer p.Close()
	p.AddLogin(&auth.Auth{UID: "restricted", RefreshToken: "replacement"})
	p.Add(&auth.Auth{UID: "limited"})
	if p.Revive("restricted") || p.RetryAfter("cn", "model") < 239*time.Minute {
		t.Fatal("legacy state not protected")
	}
}

func TestMixedWaitSources(t *testing.T) {
	for _, domain := range []string{"www.codebuddy.cn", "www.workbuddy.ai"} {
		t.Run(domain, func(t *testing.T) {
			a := &auth.Auth{UID: "test", Domain: domain}
			path := filepath.Join(t.TempDir(), "state.json")
			p := New(path)
			p.Add(a)
			until := time.Now().Add(4 * time.Hour)
			p.CooldownSoftRate(a.UID, time.Minute, until, "explicit")
			p.Cooldown(a.UID, CoolHard, 8*time.Hour, "credit")
			if p.CanMaintain(a) {
				t.Fatal("balance hold masked explicit deadline")
			}
			p.CooldownSoftRate(a.UID, time.Minute, time.Time{}, "estimate")
			if p.RetryAfter(a.Realm(), "") < 239*time.Minute {
				t.Fatal("short estimate erased explicit deadline")
			}
			p.Disable(a.UID, manualReason)
			p.CooldownSoftRate(a.UID, time.Minute, until.Add(time.Hour), "late")
			p.CooldownSoftForModel(a.UID, time.Minute, until.Add(3*time.Hour), "other", "6004")
			if st, _ := p.Status(a.UID); !st.Disabled || st.DisabledReason != manualReason {
				t.Fatalf("lost disable reason: %+v", st)
			}
			p.Revive(a.UID)
			if p.RetryAfter(a.Realm(), "") < 299*time.Minute || p.RetryAfter(a.Realm(), "other") < 419*time.Minute {
				t.Fatal("late refusal ignored while disabled")
			}
			p.BlockModelBackoff(a.UID, "A", "11102")
			p.CooldownSoftForModel(a.UID, time.Minute, until, "A", "6004")
			p.CooldownSoftForModel(a.UID, time.Minute, until, "B", "6004")
			p.BlockModelBackoff(a.UID, "B", "11102")
			p.Close()
			p = New(path)
			defer p.Close()
			p.Add(a)
			for _, m := range []string{"A", "B"} {
				if p.RetryAfter(a.Realm(), m) < 359*time.Minute {
					t.Fatal("longer local block lost")
				}
				p.BlockModelClear(a.UID, m)
				if got := p.ExplicitWait(a, m); got < 299*time.Minute {
					t.Fatalf("account wait lost %v", got)
				}
				mc := p.byUID[a.UID].modelCooldowns[m]
				if !mc.Until.Equal(until) || mc.Reason != "6004" {
					t.Fatalf("model %s lost reset after late success: %+v", m, mc)
				}
			}
		})
	}
}

func TestStopsAndWaitsMirrorSnapshot(t *testing.T) {
	p := New(filepath.Join(t.TempDir(), "first.json"))
	store := &memStore{}
	p.SetStore(store)
	a := &auth.Auth{UID: "test", RefreshToken: "old"}
	p.Add(a)
	p.RevokeRefresh(a, "old")
	p.HoldRoute("global:sample", RouteHold{Status: 503, Until: time.Now().Add(4 * time.Hour)})
	p.Close()
	q := New(filepath.Join(t.TempDir(), "second.json"))
	defer q.Close()
	q.SetStore(&memStore{loadOK: true, loadData: store.saved})
	q.RestoreFromSnapshot()
	q.Add(a)
	if st, _ := q.Status(a.UID); !st.Disabled || st.RenewDeadKind != "revoked" || time.Until(q.RouteHolds()["global:sample"].Until) < 239*time.Minute {
		t.Fatal("lost stop or wait after loading mirror")
	}
}
