package pool

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestStatusExposesRenewDeadAndDomain(t *testing.T) {
	p := New("")
	exp := time.Now().Add(15 * 24 * time.Hour).Truncate(time.Second)
	p.Add(&auth.Auth{UID: "u1", Domain: "www.codebuddy.cn", ExpiresAt: exp.Unix()})
	p.Add(&auth.Auth{UID: "u2", Domain: "www.workbuddy.cn"})
	if st, _ := p.Status("u1"); st.RenewDead || st.Domain != "www.codebuddy.cn" {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	// 零值 AccessExpires 序列化应省略（omitzero），避免前端收到 "0001-01-01T00:00:00Z"。
	stZero, _ := p.Status("u2")
	bz, _ := json.Marshal(stZero)
	var wz map[string]any
	if err := json.Unmarshal(bz, &wz); err != nil {
		t.Fatal(err)
	}
	if _, exists := wz["access_expires"]; exists {
		t.Fatalf("zero AccessExpires should be omitted in JSON: %s", bz)
	}

	p.MarkRenewDead("u1", "revoked")
	st, ok := p.Status("u1")
	if !ok || !st.RenewDead || st.RenewDeadKind != "revoked" || !st.AccessExpires.Equal(exp) {
		t.Fatalf("MarkRenewDead status mismatch: ok=%v st=%+v", ok, st)
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["renew_dead"] != true || wire["renew_dead_kind"] != "revoked" || wire["domain"] != "www.codebuddy.cn" || wire["access_expires"] == nil {
		t.Fatalf("JSON fields missing: %s", b)
	}
	// 重复标记允许更新 renewDeadKind。
	p.MarkRenewDead("u1", "expired")
	if st, _ := p.Status("u1"); !st.RenewDead || st.RenewDeadKind != "expired" {
		t.Fatalf("MarkRenewDead should update kind, got %+v", st)
	}
	// NoteSuccess 不清 renewDead/renewDeadKind（RT 死但 chat 仍 200）；ClearSessionDead 才清。
	p.NoteSuccess("u1")
	if st, _ := p.Status("u1"); !st.RenewDead || st.RenewDeadKind != "expired" {
		t.Error("NoteSuccess should not clear RenewDead/RenewDeadKind")
	}
	p.ClearSessionDead("u1")
	if st, _ := p.Status("u1"); st.RenewDead || st.RenewDeadKind != "" {
		t.Error("ClearSessionDead should clear RenewDead and RenewDeadKind")
	}
	bz2, _ := json.Marshal(func() Status { s, _ := p.Status("u1"); return s }())
	var w2 map[string]any
	_ = json.Unmarshal(bz2, &w2)
	if _, exists := w2["renew_dead_kind"]; exists {
		t.Fatalf("empty renew_dead_kind should be omitted in JSON: %s", bz2)
	}
}

func TestRenewDeadClearOnReviveAndCredentialChangeOnly(t *testing.T) {
	p := New("")
	oldAuth := &auth.Auth{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-1", ExpiresAt: 9999999999}
	p.Add(oldAuth)

	// Neither form of manual intervention may reactivate a revoked credential.
	p.MarkRenewDead("u1", "revoked")
	p.ReviveDisabled("u1")
	if p.Revive("u1") {
		t.Fatal("revoked token revived")
	}
	if st, _ := p.Status("u1"); !st.Disabled || !st.RenewDead || st.RenewDeadKind != "revoked" {
		t.Fatalf("lost revocation: %+v", st)
	}
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-other", ExpiresAt: 9999999999})

	// Revive 清 renewDead + renewDeadKind。
	p.MarkRenewDead("u1", "expired")
	if !p.Revive("u1") {
		t.Fatal("Revive returned false")
	}
	if st, _ := p.Status("u1"); st.RenewDead || st.RenewDeadKind != "" {
		t.Fatalf("Revive should clear renewDead/kind, got %+v", st)
	}

	p.Add(oldAuth)
	// 凭证未变：Add 与 SyncToDir 绝不能清 renewDead / renewDeadKind / sessionDeadFails。
	p.MarkRenewDead("u1", "revoked")
	p.NoteSessionDead("u1")
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-1", Nickname: "renamed", ExpiresAt: 9999999999})
	if st, _ := p.Status("u1"); !st.RenewDead || st.RenewDeadKind != "revoked" || st.SessionDeadFails != 1 {
		t.Fatalf("unchanged credentials via Add must not clear flags: %+v", st)
	}
	p.SyncToDir([]*auth.Auth{{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-1", ExpiresAt: 9999999999}})
	if st, _ := p.Status("u1"); !st.RenewDead || st.RenewDeadKind != "revoked" || st.SessionDeadFails != 1 {
		t.Fatalf("unchanged credentials via SyncToDir must not clear flags: %+v", st)
	}

	// 更换 RefreshToken：清除三标。
	p.SyncToDir([]*auth.Auth{{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-2", ExpiresAt: 9999999999}})
	if st, _ := p.Status("u1"); st.RenewDead || st.RenewDeadKind != "" || st.SessionDeadFails != 0 {
		t.Fatalf("changed RefreshToken should clear flags: %+v", st)
	}

	// 更换 AccessToken：清除三标。
	p.MarkRenewDead("u1", "expired")
	p.NoteSessionDead("u1")
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at-2", RefreshToken: "rt-2", ExpiresAt: 9999999999})
	if st, _ := p.Status("u1"); st.RenewDead || st.RenewDeadKind != "" || st.SessionDeadFails != 0 {
		t.Fatalf("changed AccessToken should clear flags: %+v", st)
	}
}

func TestCredGenGuardsStaleRefreshMutations(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-1", ExpiresAt: 9999999999})
	g1 := p.CredGen("u1")
	if g1 == 0 {
		t.Fatal("initial CredGen should be non-zero")
	}
	// 凭证未变，代次不变。
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at-1", RefreshToken: "rt-1", Nickname: "rename", ExpiresAt: 9999999999})
	if got := p.CredGen("u1"); got != g1 {
		t.Fatalf("CredGen changed without credential change: got=%d want=%d", got, g1)
	}
	// 更换凭证后代次递增。
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at-2", RefreshToken: "rt-2", ExpiresAt: 9999999999})
	g2 := p.CredGen("u1")
	if g2 <= g1 {
		t.Fatalf("CredGen did not increment: g1=%d g2=%d", g1, g2)
	}

	// 旧代次操作一律被拒绝且不污染新凭证状态。
	if p.MarkRenewDeadForGen("u1", g1, "revoked") {
		t.Fatal("stale MarkRenewDeadForGen should return false")
	}
	if fails, disabled := p.NoteSessionDeadForGen("u1", g1); fails != 0 || disabled {
		t.Fatalf("stale NoteSessionDeadForGen=(%d,%v) want (0,false)", fails, disabled)
	}
	if p.DisableForGen("u1", g1, "old dead") {
		t.Fatal("stale DisableForGen should return false")
	}
	if st, _ := p.Status("u1"); st.RenewDead || st.SessionDeadFails != 0 || st.Disabled {
		t.Fatalf("stale gen polluted status: %+v", st)
	}

	// 当前代次操作正常生效。
	if !p.MarkRenewDeadForGen("u1", g2, "expired") {
		t.Fatal("current MarkRenewDeadForGen should return true")
	}
	if fails, disabled := p.NoteSessionDeadForGen("u1", g2); fails != 1 || disabled {
		t.Fatalf("current NoteSessionDeadForGen=(%d,%v) want (1,false)", fails, disabled)
	}
	// 旧代次 ClearSessionDeadForGen 不得误清新代次标记。
	if p.ClearSessionDeadForGen("u1", g1) {
		t.Fatal("stale ClearSessionDeadForGen should return false")
	}
	if st, _ := p.Status("u1"); !st.RenewDead || st.RenewDeadKind != "expired" || st.SessionDeadFails != 1 {
		t.Fatalf("stale ClearSessionDeadForGen cleared current flags: %+v", st)
	}
	if !p.ClearSessionDeadForGen("u1", g2) {
		t.Fatal("current ClearSessionDeadForGen should return true")
	}
	if st, _ := p.Status("u1"); st.RenewDead || st.RenewDeadKind != "" || st.SessionDeadFails != 0 {
		t.Fatalf("current ClearSessionDeadForGen failed: %+v", st)
	}
	if !p.DisableForGen("u1", g2, "current dead") {
		t.Fatal("current DisableForGen should return true")
	}
	if st, _ := p.Status("u1"); !st.Disabled {
		t.Fatalf("expected disabled after current DisableForGen: %+v", st)
	}
}

func TestStatusConcurrentWithAuthUpdates(t *testing.T) {
	p := New("")
	a := &auth.Auth{UID: "u1", Domain: "www.codebuddy.cn", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	p.Add(a)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			a.Lock()
			if i%2 == 0 {
				a.Domain = "www.workbuddy.cn"
				a.Nickname = "one"
			} else {
				a.Domain = "www.codebuddy.cn"
				a.Nickname = "two"
			}
			a.ExpiresAt = time.Now().Add(time.Duration(i+1) * time.Minute).Unix()
			a.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = p.Status("u1")
			_ = p.List()
		}
	}()
	wg.Wait()
}
