package pool

import (
	"context"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func capacityFixture(t *testing.T, realm string) (*Pool, *auth.Auth, *auth.Auth) {
	t.Helper()
	p := New("")
	t.Cleanup(p.Close)
	p.SetMaxInFlight(1)
	domain := "www.codebuddy.cn"
	if realm == "global" {
		domain = "www.workbuddy.ai"
	}
	add := func(uid string) *auth.Auth {
		a := &auth.Auth{Domain: domain, UID: uid, AccessToken: "fixture", ExpiresAt: 9999999999}
		a.BackfillRealm()
		p.Add(a)
		p.SetCredits(uid, 1000, 0)
		if !p.Acquire(uid) {
			t.Fatal("failed to fill slot")
		}
		return a
	}
	return p, add("first"), add("second")
}

func waitForChatCount(t *testing.T, p *Pool, realm string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.mu.RLock()
		count := p.waitersLocked(realm).count
		p.mu.RUnlock()
		if count == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting=%d want=%d", count, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestLocalChatQueueStops(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, reason := range []string{"free", "cancel", "pause", "pause_resume", "rotate", "disable", "401", "new_login", "cooldown", "timeout"} {
			t.Run(realm+"/"+reason, func(t *testing.T) {
				p, a, b := capacityFixture(t, realm)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if reason == "timeout" {
					if p.AcquireChat(ctx, realm, "m", "", 10*time.Millisecond).Account != nil {
						t.Fatal("acquired while full")
					}
					waitForChatCount(t, p, realm, 0)
					return
				}
				result := make(chan ChatLease, 1)
				go func() { result <- p.AcquireChat(ctx, realm, "m", "", 5*time.Second) }()
				waitForChatCount(t, p, realm, 1)
				switch reason {
				case "pause":
					p.Pause(a.UID)
				case "pause_resume":
					p.Pause(a.UID)
					p.Resume(a.UID)
				case "rotate":
					if err := a.CommitRotation("fixture", "", auth.Rotation{Access: "fixture2", Refresh: "next", ExpiresAt: 9999999999}); err != nil {
						t.Fatal(err)
					}
				case "disable":
					p.Disable(a.UID, "test")
				case "401":
					p.HoldUnauthorized(p.LoginAttempt(a), 0)
				case "cancel":
					cancel()
				case "new_login":
					p.Add(&auth.Auth{UID: a.UID, AccessToken: "replacement", ExpiresAt: 9999999999, Domain: a.Domain})
				case "cooldown":
					p.Cooldown(a.UID, CoolHard, time.Hour, "test")
				}
				if reason != "cancel" {
					p.Release(b.UID)
				}
				select {
				case got := <-result:
					if reason == "free" {
						if got.Account != b || p.Acquire(b.UID) {
							t.Fatal("wrong or unreserved slot")
						}
						got.Release()
					} else if got.Account != nil || reason != "cancel" && !got.Interrupted {
						t.Fatal("queued work ran after a stop")
					}
				case <-time.After(time.Second):
					t.Fatal("did not finish on wake or cancel")
				}
				waitForChatCount(t, p, realm, 0)
			})
		}
	}
}

func TestLocalChatPriorLeaseCannotReleaseReplacement(t *testing.T) {
	p, a, _ := capacityFixture(t, "cn")
	p.Release(a.UID)
	old := p.AcquireChat(t.Context(), "cn", "m", a.UID, time.Second)
	if old.Account != a {
		t.Fatal("missing lease")
	}
	p.Remove(a.UID)
	fresh := &auth.Auth{UID: a.UID, AccessToken: "new", ExpiresAt: 9999999999, Domain: a.Domain}
	p.Add(fresh)
	if !p.Acquire(fresh.UID) {
		t.Fatal("new slot unavailable")
	}
	old.Release()
	if p.Acquire(fresh.UID) {
		t.Fatal("old release freed a replacement slot")
	}
	p.Release(fresh.UID)
}

func TestLocalChatQueueBoundAndIsolation(t *testing.T) {
	p, a, b := capacityFixture(t, "cn")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan ChatLease, maxWaitingChats)
	for range maxWaitingChats {
		go func() { done <- p.AcquireChat(ctx, "cn", "m", "", 5*time.Second) }()
	}
	waitForChatCount(t, p, "cn", maxWaitingChats)
	extra, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if p.AcquireChat(extra, "cn", "m", "", 4*time.Second).Account != nil || extra.Err() != nil {
		t.Fatal("queue overflow should fail immediately")
	}
	global := &auth.Auth{UID: "global", Domain: "www.workbuddy.ai", AccessToken: "fixture", ExpiresAt: 9999999999}
	global.BackfillRealm()
	p.Add(global)
	if got := p.AcquireChat(ctx, "global", "m", a.UID, time.Second); got.Account != global {
		t.Fatal("other realm blocked or sticky crossed realm")
	}
	p.Release(global.UID)
	cancel()
	for range maxWaitingChats {
		if (<-done).Account != nil {
			t.Fatal("cancelled waiter took slot")
		}
	}
	waitForChatCount(t, p, "cn", 0)
	p.Release(a.UID)
	p.Release(b.UID)
	if got := p.AcquireChat(t.Context(), "cn", "m", b.UID, time.Second); got.Account != b || p.Acquire(b.UID) {
		t.Fatal("sticky slot not reserved")
	}
	p.Release(b.UID)
}
