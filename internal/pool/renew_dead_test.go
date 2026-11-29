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

	p.MarkRenewDead("u1")
	st, ok := p.Status("u1")
	if !ok || !st.RenewDead || !st.AccessExpires.Equal(exp) {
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
	if wire["renew_dead"] != true || wire["domain"] != "www.codebuddy.cn" || wire["access_expires"] == nil {
		t.Fatalf("JSON fields missing: %s", b)
	}
	// NoteSuccess 不清 renewDead（RT 死但 chat 仍 200）；ClearSessionDead 才清。
	p.NoteSuccess("u1")
	if st, _ := p.Status("u1"); !st.RenewDead {
		t.Error("NoteSuccess should not clear RenewDead")
	}
	p.ClearSessionDead("u1")
	if st, _ := p.Status("u1"); st.RenewDead {
		t.Error("ClearSessionDead should clear RenewDead")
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
			} else {
				a.Domain = "www.codebuddy.cn"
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
