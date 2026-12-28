package pool

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestMaintenanceWaitSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	a := &auth.Auth{UID: "sample"}
	p := New(path)
	p.Add(a)
	start := time.Now()
	p.StopMaintenance(a, 5*time.Hour, false)
	p.HoldOperation(a, "balance", 8*time.Hour)
	p.HoldOperation(a, "balance", time.Second)
	p.StopMaintenance(a, time.Second, false)
	p.NoteSuccess(a.UID)
	p.Pause(a.UID)
	p.Resume(a.UID)
	p.Flush()
	p.Close()
	q := New(path)
	defer q.Close()
	q.Add(a)
	if q.OperationWait(a, "balance") < 7*time.Hour || q.OperationWait(a, "refresh") > 0 {
		t.Fatal("a scoped wait was lost or applied to an unrelated operation")
	}
	if q.CanMaintain(a) || q.byUID[a.UID].maintenanceUntil.Before(start.Add(5*time.Hour)) {
		t.Fatal("lost server wait on success, reload or restart")
	}
	if q.PickByUID(a.UID) == nil {
		t.Fatal("temporary maintenance hold disabled a foreground account")
	}
}

func TestMaintenanceOldCredentialsAndSnapshotAge(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "sample", AccessToken: "one"}
	p.Add(a)
	p.SetCreditsSnapshot(a.UID, CreditsSnapshot{Remain: 1000, Total: 2000})
	if p.NeedsBalancePoll(a, time.Minute) {
		t.Fatal("recent snapshot discarded")
	}
	p.NoteSuccess(a.UID)
	if !p.NeedsBalancePoll(a, time.Minute) {
		t.Fatal("chat activity must invalidate reuse")
	}
	p.SetCreditsSnapshot(a.UID, CreditsSnapshot{Remain: 900, Total: 2000})
	newLogin := &auth.Auth{UID: a.UID, AccessToken: "two"}
	p.Add(newLogin)
	// A temporary wait and an account-level restriction have different scopes.
	if p.CanMaintain(a) || p.StopMaintenance(a, time.Hour, false) || !p.CanMaintain(newLogin) || !p.NeedsBalancePoll(newLogin, time.Minute) {
		t.Fatal("stale maintenance affected new login")
	}
	otherRegion := &auth.Auth{UID: a.UID, Domain: "www.workbuddy.ai", AccessToken: "another-region"}
	if p.StopMaintenance(otherRegion, 0, true) || !p.CanMaintain(newLogin) {
		t.Fatal("restriction crossed regions")
	}
	if !p.StopMaintenance(a, 0, true) || p.CanMaintain(newLogin) || p.DispatchStillAllowed(newLogin) {
		t.Fatal("replacement login lost confirmed account restriction")
	}
	p.Remove(a.UID)
	if p.CanMaintain(newLogin) {
		t.Fatal("removed account allowed")
	}
}
