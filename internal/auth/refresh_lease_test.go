package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRefreshLeaseProcess(t *testing.T) {
	const rt = "synthetic-private-refresh-example"
	if dir := os.Getenv("WB_LEASE_CHILD_DIR"); dir != "" {
		a := &Auth{FilePath: filepath.Join(dir, "copy.json")}
		l, err := BeginRefresh(a, rt)
		if os.Getenv("WB_LEASE_CRASH") == "yes" {
			if err != nil || l == nil {
				t.Fatalf("child begin: %v", err)
			}
			os.Exit(23)
		}
		if !errors.Is(err, ErrRefreshBusy) {
			t.Fatalf("child conflict: %v", err)
		}
		return
	}
	dir := leaseTempDir(t)
	a := &Auth{FilePath: filepath.Join(dir, "original.json")}
	child := func(crash string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRefreshLeaseProcess$")
		c.Env = append(os.Environ(), "WB_LEASE_CHILD_DIR="+dir, "WB_LEASE_CRASH="+crash)
		out, err := c.CombinedOutput()
		if crash == "yes" && c.ProcessState != nil && c.ProcessState.ExitCode() == 23 {
			return
		}
		if err != nil || crash == "yes" {
			t.Fatalf("child: %v %s", err, out)
		}
	}
	if blocked, err := RefreshBlocked(a, rt); blocked || err != nil {
		t.Fatal(blocked, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("lookup wrote state", err)
	}
	l, err := BeginRefresh(a, rt)
	if err != nil {
		t.Fatal(err)
	}
	if blocked, err := RefreshBlocked(a, rt); !blocked || err != nil {
		t.Fatal(blocked, err)
	}
	child("no")
	if err = l.Finish(true); err != nil {
		t.Fatal(err)
	}
	child("yes")
	if err = l.Finish(true); err != nil {
		t.Fatal(err)
	}
	if _, err = BeginRefresh(a, rt); !errors.Is(err, ErrRefreshSpent) {
		t.Fatal(err)
	}
	if blocked, err := RefreshBlocked(a, rt); !blocked || err != nil {
		t.Fatal(blocked, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	path := filepath.Join(dir, entries[0].Name())
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(rt)) || bytes.Contains([]byte(path), []byte(rt)) {
		t.Fatal("unsafe storage", err)
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = RefreshBlocked(a, rt); err == nil {
		t.Fatal("accepted damaged state")
	}
	if _, err = BeginRefresh(a, rt); err == nil {
		t.Fatal("sent with damaged state")
	}
}

func TestRefreshLeaseFinish(t *testing.T) {
	a := &Auth{}
	if l, err := BeginRefresh(a, "old"); l != nil || err != nil {
		t.Fatal(l, err)
	}
	a.FilePath = filepath.Join(leaseTempDir(t), "auth.json")
	for _, rt := range []string{"old", "new"} {
		l, err := BeginRefresh(a, rt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = BeginRefresh(a, rt); !errors.Is(err, ErrRefreshBusy) {
			t.Fatal(err)
		}
		if err = l.Finish(false); err != nil {
			t.Fatal(err)
		}
		if err = l.Finish(true); err != nil {
			t.Fatal(err)
		}
		if _, err = BeginRefresh(a, rt); !errors.Is(err, ErrRefreshSpent) {
			t.Fatal(err)
		}
	}
}
func TestRefreshLeaseSharedShard(t *testing.T) {
	a := &Auth{FilePath: filepath.Join(leaseTempDir(t), "auth.json")}
	const old = "synthetic-old"
	oldKey := sha256.Sum256([]byte(old))
	var next string
	for i := 0; ; i++ {
		next = fmt.Sprintf("synthetic-new-%d", i)
		if sha256.Sum256([]byte(next))[0] == oldKey[0] {
			break
		}
	}
	for i, rt := range []string{old, next, next} {
		l, err := BeginRefresh(a, rt)
		if err != nil {
			t.Fatal(err)
		}
		if err = l.Finish(i == 1); err != nil {
			t.Fatal(err)
		}
		if _, err = BeginRefresh(a, old); !errors.Is(err, ErrRefreshSpent) {
			t.Fatal("lost previous digest", err)
		}
	}
	if _, err := BeginRefresh(a, next); !errors.Is(err, ErrRefreshSpent) {
		t.Fatal(err)
	}
}

func TestRefreshLeaseUnsafePaths(t *testing.T) {
	dir := leaseTempDir(t)
	a := &Auth{FilePath: filepath.Join(dir, "auth.json")}
	const rt = "synthetic-path"
	path, _, err := refreshPath(a, rt)
	if err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		if blocked, err := RefreshBlocked(a, rt); !blocked || err == nil {
			t.Fatal("unsafe read", blocked, err)
		}
		if l, err := BeginRefresh(a, rt); l != nil || err == nil {
			t.Fatal("unsafe write", err)
		}
	}
	if err = os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	refused()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	refused()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	l, err := BeginRefresh(a, rt)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Finish(true); err != nil {
		t.Fatal(err)
	}
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "target")
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skip(err)
		}
		if blocked, err := RefreshBlocked(a, rt); !blocked || err == nil {
			t.Fatal("followed symlink")
		}
		if l, err := BeginRefresh(a, rt); l != nil || err == nil {
			t.Fatal("wrote through symlink")
		}
	})
}

func TestRefreshLeaseRollbackDamage(t *testing.T) {
	a := &Auth{FilePath: filepath.Join(leaseTempDir(t), "auth.json")}
	l, err := BeginRefresh(a, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.file.WriteAt([]byte{1}, 2*sha256.Size); err != nil {
		t.Fatal(err)
	}
	if err = l.Finish(true); err == nil {
		t.Fatal("cleared an unexpected record")
	}
	if _, err = BeginRefresh(a, "synthetic"); err == nil || errors.Is(err, ErrRefreshBusy) {
		t.Fatal("must release lock but refuse corrupted state", err)
	}
}
func leaseTempDir(t *testing.T) string {
	t.Helper()
	// macOS normally places temporary files below the /var symlink.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
