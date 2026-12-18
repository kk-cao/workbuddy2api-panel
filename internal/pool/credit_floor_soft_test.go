package pool

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestCreditFloorSoftAllowsStickyBlocksNewPick(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	p.SetCostExploreInterval(0)
	p.SetCreditFloor(50)
	p.SetCreditFloorSoft(100)
	if p.CreditFloorSoft() != 100 {
		t.Fatalf("CreditFloorSoft=%d want 100", p.CreditFloorSoft())
	}
	// 负值不覆盖原值。
	p.SetCreditFloorSoft(-10)
	if p.CreditFloorSoft() != 100 {
		t.Fatalf("negative SetCreditFloorSoft overwrote value: %d", p.CreditFloorSoft())
	}

	p.Add(&auth.Auth{UID: "mid"})
	p.NoteModelCost("mid", "paid", 2.0, 1000)
	p.SetCredits("mid", 70, 0) // 50 <= 70 < 100：软线区间

	// 非粘性新会话拦截收费模型。
	if a := p.PickExcludingForRealm(nil, "paid", ""); a != nil {
		t.Fatalf("new pick should be blocked in [floor, soft), got %v", a.UID)
	}
	// 粘性续写放行收费模型，保住前缀缓存。
	if a := p.PickByUIDForModel("mid", "paid"); a == nil || a.UID != "mid" {
		t.Fatalf("sticky pick should be allowed in [floor, soft), got %v", a)
	}
	// 软线区间仍放行免费模型。
	p.NoteModelCost("mid", "free", 0, 1000)
	if a := p.PickExcludingForRealm(nil, "free", ""); a == nil || a.UID != "mid" {
		t.Fatalf("free model should remain allowed in [floor, soft), got %v", a)
	}

	// 低于硬线（< 50）：新会话与粘性均拦截收费模型。
	p.SetCredits("mid", 40, 0)
	if a := p.PickExcludingForRealm(nil, "paid", ""); a != nil {
		t.Fatalf("new pick should be blocked below hard floor, got %v", a.UID)
	}
	if a := p.PickByUIDForModel("mid", "paid"); a != nil {
		t.Fatalf("sticky pick should be blocked below hard floor, got %v", a.UID)
	}

	// 达到软线（>= 100）：新会话恢复。
	p.SetCredits("mid", 100, 0)
	if a := p.PickExcludingForRealm(nil, "paid", ""); a == nil || a.UID != "mid" {
		t.Fatalf("new pick should recover at soft floor, got %v", a)
	}

	// 软线小于等于硬线时退化为仅硬线语义。
	p.SetCreditFloorSoft(30)
	p.SetCredits("mid", 50, 0)
	if a := p.PickExcludingForRealm(nil, "paid", ""); a == nil || a.UID != "mid" {
		t.Fatalf("soft<=floor should follow hard floor, got %v", a)
	}
}

func TestCreditFloorSoftOnlyWithZeroHardFloor(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	p.SetCostExploreInterval(0)
	p.SetCreditFloor(0)
	p.SetCreditFloorSoft(100)
	p.Add(&auth.Auth{UID: "u1"})
	p.NoteModelCost("u1", "paid", 2.0, 1000)
	p.SetCredits("u1", 50, 0)

	if a := p.PickExcludingForRealm(nil, "paid", ""); a != nil {
		t.Fatalf("new pick should respect soft floor even when hard floor=0, got %v", a.UID)
	}
	if a := p.PickByUIDForModel("u1", "paid"); a == nil || a.UID != "u1" {
		t.Fatalf("sticky pick should pass when hard floor=0, got %v", a)
	}
}

func TestCreditFloorStickyLogDedupWindow(t *testing.T) {
	p := New("")
	p.SetCreditFloor(100)
	p.Add(&auth.Auth{UID: "u1", Nickname: "低额号"})
	p.NoteModelCost("u1", "paid", 2.0, 1000)
	p.SetCredits("u1", 30, 0)

	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	countLogs := func() int {
		return strings.Count(buf.String(), "credit floor: sticky")
	}

	// 首次命中立即记录。
	p.PickByUIDForModel("u1", "paid")
	if got := countLogs(); got != 1 {
		t.Fatalf("first hit logs=%d want 1:\n%s", got, buf.String())
	}
	// 10 分钟窗口内同余额重复命中不再刷屏。
	p.PickByUIDForModel("u1", "paid")
	p.PickByUIDForModel("u1", "paid")
	if got := countLogs(); got != 1 {
		t.Fatalf("repeated same-credits hits should dedup, logs=%d want 1:\n%s", got, buf.String())
	}
	// 余额变化立即再次记录。
	p.SetCredits("u1", 20, 0)
	p.PickByUIDForModel("u1", "paid")
	if got := countLogs(); got != 2 {
		t.Fatalf("changed credits should log again, logs=%d want 2:\n%s", got, buf.String())
	}
	// 超过 10 分钟窗口再次记录。
	p.mu.Lock()
	e := p.byUID["u1"]
	key := stickyFloorLogKey{model: "paid", credits: 20}
	e.stickyFloorLogs[key] = time.Now().Add(-stickyFloorLogWindow - time.Second)
	// 填入 >= stickyFloorLogPrune 个过期项，验证会触发过期清理。
	for i := 0; i < stickyFloorLogPrune; i++ {
		e.stickyFloorLogs[stickyFloorLogKey{model: "old", credits: int64(i)}] = time.Now().Add(-stickyFloorLogWindow - time.Second)
	}
	p.mu.Unlock()

	p.PickByUIDForModel("u1", "paid")
	if got := countLogs(); got != 3 {
		t.Fatalf("hit after 10m window should log again, logs=%d want 3:\n%s", got, buf.String())
	}
	p.mu.RLock()
	remaining := len(p.byUID["u1"].stickyFloorLogs)
	p.mu.RUnlock()
	if remaining != 2 {
		t.Fatalf("expired stickyFloorLogs should be pruned, remaining=%d want 2", remaining)
	}
}

func TestSetCreditFloorsAtomicAndPickModeAndIsPureInFlightFull(t *testing.T) {
	p := New("")
	p.SetCreditFloors(50, 120)
	if p.CreditFloor() != 50 || p.CreditFloorSoft() != 120 {
		t.Fatalf("SetCreditFloors got hard=%d soft=%d want 50,120", p.CreditFloor(), p.CreditFloorSoft())
	}
	p.SetCreditFloors(-1, -5)
	if p.CreditFloor() != 50 || p.CreditFloorSoft() != 120 {
		t.Fatalf("negative SetCreditFloors should keep previous values: %d,%d", p.CreditFloor(), p.CreditFloorSoft())
	}

	p.Add(&auth.Auth{UID: "u1"})
	p.NoteModelCost("u1", "paid", 2.0, 1000)
	p.SetCredits("u1", 80, 0) // 50 <= 80 < 120
	if a := p.PickByUIDForModelMode("u1", "paid", true); a == nil {
		t.Fatal("sticky mode should allow account in [hard, soft)")
	}
	if a := p.PickByUIDForModelMode("u1", "paid", false); a != nil {
		t.Fatalf("non-sticky mode should block account in [hard, soft), got %v", a.UID)
	}

	// 积分软线挡住时不算纯在途占满。
	p.SetMaxInFlight(1)
	p.Acquire("u1")
	defer p.Release("u1")
	if busy, n := p.IsPureInFlightFull("cn", "paid", time.Now()); busy || n != 0 {
		t.Fatalf("soft-floor blocked pool must not report pure in-flight full: busy=%v n=%d", busy, n)
	}
	// 回血越过软线后，全部活跃号满载 → 返回 true, 1。
	p.SetCredits("u1", 200, 0)
	if busy, n := p.IsPureInFlightFull("cn", "paid", time.Now()); !busy || n != 1 {
		t.Fatalf("expected pure in-flight full (true,1), got (%v,%d)", busy, n)
	}
}
