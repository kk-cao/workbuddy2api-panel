package usage

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFailedFlushRetriesAndKeepsBackup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(dir, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "usage.json")
	r := New(path)
	now := time.Now()
	r.Add(now, "cn", "u", "m", Delta{}, true)
	r.flush(false)
	if !r.dirty {
		t.Fatal("failed flush cleared dirty flag")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	r.flush(false)
	if r.dirty || len(New(path).buckets) != 1 {
		t.Fatal("retry did not persist the pending change")
	}
	r.Add(now, "cn", "u", "m2", Delta{}, true)
	r.Save()
	if len(New(path).buckets) != 2 {
		t.Fatal("bad new snapshot")
	}
	if err := os.WriteFile(path, []byte("{bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := len(New(path).buckets); got != 1 {
		t.Fatalf("backup not used: %d", got)
	}
}

func TestConcurrentManualAndPeriodicFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	r := New(path)
	now := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(force bool) {
			defer wg.Done()
			for j := 0; j < 6; j++ {
				r.Add(now, "cn", "u", "m", Delta{}, true)
				r.flush(force)
			}
		}(i%2 == 0)
	}
	wg.Wait()
	if r.dirty {
		t.Fatal("flush pending after all writers finished")
	}
	restored := New(path)
	if len(restored.buckets) != 1 {
		t.Fatal("missing bucket")
	}
	for _, b := range restored.buckets {
		if b.Req != 24 {
			t.Fatalf("stale snapshot: requests=%d", b.Req)
		}
	}
}
