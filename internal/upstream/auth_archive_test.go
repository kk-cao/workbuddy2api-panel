package upstream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func archiveClient(t *testing.T, dir string) *Client {
	t.Helper()
	c := new(Client)
	if err := c.StartAuthArchive(dir); err != nil {
		t.Fatal(err)
	}
	return c
}

func archiveEvent(n uint64, now time.Time) AuthEvent {
	return AuthEvent{Sequence: n, Started: now, Observed: now, Region: "cn", Account: "1234567890abcdef", Operation: "chat", Source: "http", HTTP: 401, Result: "auth_rejected"}
}

func TestAuthArchiveBatchAndRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "auth-events")
		c := archiveClient(t, dir)
		defer c.CloseAuthArchive()
		rival := new(Client)
		err := rival.StartAuthArchive(dir)
		if err == nil {
			rival.CloseAuthArchive()
			t.Fatal("second writer acquired lock")
		}
		rival.CloseAuthArchive()
		time.Sleep(2 * time.Minute)
		if s := c.AuthArchiveStatus(); !s.Enabled || s.Failed || s.Bytes != 0 || s.Files != 0 || s.Days != 14 || s.MaxBytes != 10000000 {
			t.Fatal("idle writer")
		}
		for _, region := range []string{"cn", "global"} {
			a := &auth.Auth{UID: "SECRET-user", Nickname: "SECRET-name", AccessToken: "SECRET-access", RefreshToken: "SECRET-refresh"}
			if _, err := auth.BackfillRealmFor(a, region); err != nil {
				t.Fatal(err)
			}
			c.recordAuth(a, c.beginAttempt(), "chat", "http", 200, nil)
			c.endAttempt()
			c.recordAuth(a, c.beginAttempt(), "chat", "http", 401, &Error{Status: 401, Code: 401, Msg: "SECRET-body"})
			c.endAttempt()
			c.recordAuth(a, c.beginAttempt(), OpRefresh, "balance", 200, nil)
			c.endAttempt()
		}
		if s := c.AuthArchiveStatus(); s.Pending != 4 || s.Files != 0 {
			t.Fatal("expected four pending events")
		}
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if c.AuthArchiveStatus().Bytes != 0 {
			t.Fatal("early disk write")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s := c.AuthArchiveStatus(); s.Pending != 0 || s.Dropped != 0 || s.Files != 1 || s.Bytes == 0 {
			t.Fatalf("flush failed: %+v", s)
		}
		paths, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
		info, _ := os.Stat(paths[0])
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Error("event file is not private")
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		same, _ := os.Stat(paths[0])
		if !same.ModTime().Equal(info.ModTime()) || same.Size() != info.Size() {
			t.Error("idle writer touched the log")
		}
		c.ObserveFrame(nil, &Error{Status: 401, Code: 401, Msg: "SECRET-frame"})
		c.CloseAuthArchive()
		c.CloseAuthArchive()
		raw, err := os.ReadFile(paths[0])
		if err != nil || bytes.Contains(raw, []byte("SECRET")) || bytes.Count(raw, []byte{'\n'}) != 5 {
			t.Fatal("redaction or shutdown flush")
		}
		next := archiveClient(t, dir)
		defer next.CloseAuthArchive()
		if len(next.AuthEvents()) != 0 {
			t.Error("live ring inherited previous session")
		}
		rows, more, err := next.ReadAuthArchive(2, 0)
		if err != nil || !more || len(rows) != 2 || rows[0].Source != "frame" || rows[1].Region != "global" || rows[1].Result != "renewed" {
			t.Fatal("newest page")
		}
		older, more, err := next.ReadAuthArchive(10, rows[1].Sequence)
		if err != nil || more || len(older) != 3 || older[0].Region != "global" || older[2].Region != "cn" || older[2].Sequence != 1 || older[2].Account == older[0].Account {
			t.Fatal("archive pagination")
		}
		next.ObserveFrame(nil, &Error{Status: 401})
		if recent := next.AuthEvents(); len(recent) != 1 || recent[0].Sequence != 6 {
			t.Error("sequence reset or stale ring")
		}
	})
}

func TestAuthArchiveRetention(t *testing.T) {
	dir := t.TempDir()
	c := archiveClient(t, dir)
	defer c.CloseAuthArchive()
	a := c.archiveRef()
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-authRetention)
	a.flush([]AuthEvent{archiveEvent(1, old), archiveEvent(2, old.Add(40*time.Second))}, old.Add(time.Minute))
	a.flush([]AuthEvent{archiveEvent(3, now)}, now)
	rows, more, err := c.ReadAuthArchive(10, 0)
	if err != nil || more || len(rows) != 2 || rows[0].Sequence != 3 || rows[1].Sequence != 2 {
		t.Fatal("expired boundary or live tail lost")
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
	var lines int
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		lines += bytes.Count(b, []byte{'\n'})
	}
	if lines != 2 {
		t.Fatal("expired bytes still on disk")
	}
	a.flush(nil, now.Add(authRetention))
	if st := c.AuthArchiveStatus(); st.Files != 0 || st.Bytes != 0 {
		t.Fatal("idle expiry")
	}
}

func TestAuthArchiveCapacity(t *testing.T) {
	if testing.Short() {
		t.Skip("writes one full 10 MB synthetic history")
	}
	dir := t.TempDir()
	c := archiveClient(t, dir)
	defer c.CloseAuthArchive()
	a := c.archiveRef()
	now := time.Now().UTC()
	var n uint64
	for i := 0; i < 800; i++ {
		group := make([]AuthEvent, authBatchSize)
		for k := range group {
			n++
			group[k] = archiveEvent(n, now)
		}
		a.flush(group, now)
		if s := c.AuthArchiveStatus(); s.Bytes > 10_000_000 || s.Dropped != 0 || s.Failed {
			t.Fatalf("oversize or lost writes: %+v", s)
		}
	}
	var size, blocks int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		stat, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		size += stat.Size()
		blocks += ((stat.Size() + 4095) / 4096) * 4096
	}
	if blocks+authSegmentBytes > 10_000_000 || blocks != c.AuthArchiveStatus().BudgetBytes || size > 10_000_000 || size < 9_500_000 || size != c.AuthArchiveStatus().Bytes {
		t.Fatalf("size mismatch %d", size)
	}
	c.CloseAuthArchive()
	c2 := archiveClient(t, dir)
	defer c2.CloseAuthArchive()
	if c2.AuthArchiveStatus().Bytes != size {
		t.Fatal("restart size")
	}
	var before uint64
	last := n + 1
	for {
		page, more, err := c2.ReadAuthArchive(200, before)
		if err != nil || len(page) == 0 {
			t.Fatal("incomplete page")
		}
		for _, e := range page {
			if e.Sequence != last-1 {
				t.Fatalf("sequence gap %d %d", last, e.Sequence)
			}
			last = e.Sequence
		}
		if !more {
			break
		}
		before = last
	}
	if last <= 1 {
		t.Fatal("oldest events never pruned")
	}
	t.Logf("CAPACITY bytes=%d charged=%d limit=10000000 generated=%d oldestKept=%d", size, blocks, n, last)
}

func TestAuthArchiveCorruptAndUnsafe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, segmentName(1))
	now := time.Now().UTC()
	e := archiveEvent(1, now)
	good, _ := json.Marshal(e)
	e.Operation = "SECRET-path"
	bad, _ := json.Marshal(e)
	data := fmt.Sprintf("%s\n%s\n%s", good, bad, `{"sequence":2,"account":"SECRET`)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	c := archiveClient(t, dir)
	c.ObserveFrame(nil, &Error{Status: 401, Code: 401})
	c.CloseAuthArchive()
	c2 := archiveClient(t, dir)
	defer c2.CloseAuthArchive()
	rows, more, err := c2.ReadAuthArchive(10, 0)
	if err != nil || more || len(rows) != 2 || rows[0].Sequence != 2 || rows[1].Sequence != 1 {
		t.Fatal("partial line leaked or lost newer records")
	}
	b, _ := json.Marshal(rows)
	if strings.Contains(string(b), "SECRET") {
		t.Fatal("unexpected fields in response")
	}
	c2.CloseAuthArchive()
	if err := os.Mkdir(filepath.Join(dir, segmentName(8)), 0700); err != nil {
		t.Fatal(err)
	}
	invalid := new(Client)
	if err := invalid.StartAuthArchive(dir); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatal("untrusted non-file")
	}
	invalid.ObserveFrame(nil, &Error{Status: 401})
	if !invalid.AuthArchiveStatus().Failed || len(invalid.AuthEvents()) != 1 {
		t.Fatal("broken disk disabled memory ring")
	}
	invalid.CloseAuthArchive()
}

func TestAuthArchiveIOFailure(t *testing.T) {
	dir := t.TempDir()
	c := archiveClient(t, dir)
	defer c.CloseAuthArchive()
	a := c.archiveRef()
	now := time.Now().UTC()
	blocker := filepath.Join(dir, segmentName(1))
	if err := os.Mkdir(blocker, 0700); err != nil {
		t.Fatal(err)
	}
	a.flush([]AuthEvent{archiveEvent(1, now)}, now)
	if s := c.AuthArchiveStatus(); !s.Failed || s.Dropped != 1 || s.Bytes != 0 {
		t.Fatal("write failure not accounted")
	}
	a.flush([]AuthEvent{archiveEvent(2, now)}, now)
	if s := c.AuthArchiveStatus(); s.Failed || s.Dropped != 1 || s.Bytes == 0 {
		t.Fatal("later batch did not recover")
	}
	bad := archiveEvent(3, now)
	bad.Source = "SENSITIVE"
	a.flush([]AuthEvent{bad}, now)
	if s := c.AuthArchiveStatus(); s.Dropped != 2 {
		t.Fatal("invalid source reached disk")
	}
}

func TestAuthArchiveSmallSparseSegments(t *testing.T) {
	dir := t.TempDir()
	c := archiveClient(t, dir)
	defer c.CloseAuthArchive()
	a := c.archiveRef()
	a.mu.Lock()
	a.limit = authSegmentBytes + 4*4096
	a.mu.Unlock()
	now := time.Now().UTC()
	for i := 1; i <= 12; i++ {
		stamp := now.Add(time.Duration(i-12) * time.Hour)
		a.flush([]AuthEvent{archiveEvent(uint64(i), stamp)}, stamp)
	}
	st := c.AuthArchiveStatus()
	if st.BudgetBytes != 4*4096 || st.Files != 4 || st.Bytes >= st.BudgetBytes {
		t.Fatalf("block allowance %+v", st)
	}
	records, more, err := c.ReadAuthArchive(10, 0)
	if err != nil || more || len(records) != 4 || records[3].Sequence != 9 {
		t.Fatal("incorrect segment order")
	}
}

func TestAuthArchiveIsolatedRegularFile(t *testing.T) {
	dir := t.TempDir()
	c := archiveClient(t, dir)
	defer c.CloseAuthArchive()
	a := c.archiveRef()
	now := time.Now().UTC()
	a.flush([]AuthEvent{archiveEvent(1, now)}, now)
	// Emulate a read error where Lstat still reports the original size.
	a.mu.Lock()
	err := a.reconcile(0)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	a.flush([]AuthEvent{archiveEvent(2, now)}, now)
	st := c.AuthArchiveStatus()
	rows, _, err := c.ReadAuthArchive(10, 0)
	if err != nil || len(rows) != 1 || rows[0].Sequence != 2 || st.Files != 2 || st.Repairs != 1 || st.BudgetBytes != 8192 || st.Failed {
		t.Fatalf("unreadable segment blocked writer: %+v", st)
	}
	a.flush(nil, now.Add(15*24*time.Hour))
	if st := c.AuthArchiveStatus(); st.Files != 0 || st.BudgetBytes != 0 || st.Bytes != 0 {
		t.Fatal("isolated segment not retired")
	}
}

func TestAuthArchiveRecovery(t *testing.T) {
	for _, mode := range []string{"missing", "truncated", "zero-write", "missing-on-read"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			c := archiveClient(t, dir)
			defer c.CloseAuthArchive()
			a := c.archiveRef()
			now := time.Now().UTC()
			old := now.Add(-authRetention - time.Second)
			path := filepath.Join(dir, segmentName(1))
			if mode == "zero-write" {
				a.mu.Lock()
				for range 20 {
					if err := os.WriteFile(path, nil, 0600); err != nil {
						a.mu.Unlock()
						t.Fatal(err)
					}
					a.segments = append(a.segments, authSegment{name: segmentName(1), oldest: old})
					if a.finishAppend(&a.segments[0], 0, io.ErrShortWrite) == nil || len(a.segments) != 0 {
						a.mu.Unlock()
						t.Fatal("failed write left segment")
					}
				}
				a.mu.Unlock()
			} else {
				a.flush([]AuthEvent{archiveEvent(1, old)}, old)
				if mode == "truncated" {
					if err := os.Truncate(path, 9); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if mode == "missing-on-read" {
					if rows, _, err := c.ReadAuthArchive(5, 0); err != nil || len(rows) != 0 {
						t.Fatal("missing segment broke reader")
					}
				}
			}
			a.flush([]AuthEvent{archiveEvent(2, now)}, now)
			rows, _, err := c.ReadAuthArchive(10, 0)
			st := c.AuthArchiveStatus()
			if err != nil || len(rows) != 1 || rows[0].Sequence != 2 || st.Files != 1 || st.Failed || st.Dropped != 0 || st.BudgetBytes != 4096 {
				t.Fatalf("did not recover: %+v", st)
			}
			if mode != "zero-write" && st.Repairs == 0 {
				t.Fatal("missing repair signal")
			}
		})
	}
}

func TestAuthArchiveOffStillExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		c := archiveClient(t, dir)
		a := c.archiveRef()
		now := time.Now().UTC()
		prior := now.Add(-authRetention + time.Minute)
		a.flush([]AuthEvent{archiveEvent(1, prior)}, prior)
		c.CloseAuthArchive()
		off := new(Client)
		if err := off.ConfigureAuthArchive(dir, false); err != nil {
			t.Fatal(err)
		}
		defer off.CloseAuthArchive()
		off.ObserveFrame(nil, &Error{Status: 401})
		rows, _, err := off.ReadAuthArchive(10, 0)
		if err != nil || len(rows) != 0 || off.AuthArchiveStatus().Enabled {
			t.Fatal("disabled archive exposed contents")
		}
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if s := off.AuthArchiveStatus(); s.Files != 0 || s.Pending != 0 || s.Dropped != 0 {
			t.Fatal("disabled archive did not expire")
		}
	})
}

func TestAuthArchiveSessionReason(t *testing.T) {
	c := new(Client)
	cause := rpcFailure(&http.Response{StatusCode: 401, Header: http.Header{}}, []byte(`{"error":"invalid_token","error_description":"Session expired or invalid"}`), nil, apiEnvelope{})
	c.recordAuth(nil, authAttempt{}, "chat", "http", 401, cause)
	c.recordAuth(nil, authAttempt{}, "chat", "http", 401, &Error{Status: 401, Kind: ErrClient})
	events := c.AuthEvents()
	if len(events) != 2 || events[0].Result != "session_rejected" || events[1].Result != "auth_rejected" || !validAuthEvent(events[0]) {
		t.Fatal("lost refusal distinction")
	}
}

func TestAuthArchiveConcurrent(t *testing.T) {
	c := archiveClient(t, t.TempDir())
	defer c.CloseAuthArchive()
	a := c.archiveRef()
	a.mu.Lock() // simulate slow disk and a blocked writer
	var g sync.WaitGroup
	for range 12 {
		g.Go(func() {
			for range 150 {
				c.ObserveFrame(nil, &Error{Status: http.StatusUnauthorized})
				_ = c.AuthEvents()
				_ = c.AuthArchiveStatus()
			}
		})
	}
	done := make(chan struct{})
	go func() { g.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		a.mu.Unlock()
		t.Fatal("request blocked by disk")
	}
	a.mu.Unlock()
	if a.lost.Load() == 0 || len(c.AuthEvents()) != 64 {
		t.Fatal("missing bounded overload handling")
	}
	for range 5 {
		g.Go(func() {
			c.ObserveFrame(nil, &Error{Status: 401})
			_, _, _ = c.ReadAuthArchive(10, 0)
			c.CloseAuthArchive()
		})
	}
	g.Wait()
	if a.pending.Load() != 0 {
		t.Fatal("shutdown left pending records")
	}
}
