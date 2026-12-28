package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDirLiteralConflicts(t *testing.T) {
	root := leaseTempDir(t)
	dir := filepath.Join(root, "login[xy]")
	other := filepath.Join(root, "loginx")
	for _, d := range []string{dir, other} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	put := func(d, name, uid, at, rt, domain string) {
		raw := mustCredentialJSON(t, map[string]string{"uid": uid, "accessToken": at, "refreshToken": rt, "domain": domain})
		if err := os.WriteFile(filepath.Join(d, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(other, "workbuddy-side.json", "side", "side", "side", "")
	put(dir, "Workbuddy-upper.json", "ignore", "ignore", "ignore", "")
	put(dir, "workbuddy-ignore.JSON", "ignore2", "ignore2", "ignore2", "")
	put(dir, "workbuddy-z.json", "global", "AT", "RT", "www.workbuddy.ai")
	put(dir, "workbuddy.json", "cn", "at", "rt", "")
	list, err := LoadDir(dir)
	if err != nil || len(list) != 2 || list[0].UID != "global" || list[1].UID != "cn" || list[0].LoginBlocked() || list[1].LoginBlocked() {
		t.Errorf("literal directory or order: %d %v", len(list), err)
	}
	if _, err := os.Stat(filepath.Join(other, "workbuddy-side.json.bak")); !os.IsNotExist(err) {
		t.Error("modified sibling")
	}
	plain := leaseTempDir(t)
	for i, row := range [][3]string{
		{"a", "first", "shared"}, {"b", "bridge", "shared"}, {"c", " bridge\t", "third"},
		{"d", "fourth", " wrapped\n"}, {"e", "fifth", "wrapped"},
		{"f", "pair", "sixth"}, {"g", "pair", "seventh"},
		{"h", "eighth", "eight"}, {"h", "ninth", "nine"}, {"i", "ninth", "ten"},
		{"j", "independent", "clean"},
	} {
		put(plain, fmt.Sprintf("workbuddy-%02d.json", i), row[0], row[1], row[2], "")
	}
	list, err = LoadDir(plain)
	if err != nil || len(list) != 11 {
		t.Fatal(len(list), err)
	}
	for i, a := range list {
		if i == 10 {
			if a.LoginBlocked() {
				t.Error("isolated independent login")
			}
		} else if !a.LoginBlocked() || a.AccessToken != "" || a.RefreshToken != "" || a.RealmStored() != "" {
			t.Errorf("conflict %d escaped quarantine", i)
		}
	}
}

func TestLoadDirBackfillLogPrivate(t *testing.T) {
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "private-refresh")
	a.UID = "private-uid"
	a.realm = ""
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(a.FilePath+".bak", 0700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)
	list, err := LoadDir(dir)
	if err != nil || len(list) != 1 || !list[0].LoginBlocked() {
		t.Fatal("unsafe backup", err)
	}
	for _, s := range []string{"private", filepath.Base(a.FilePath), dir} {
		if strings.Contains(buf.String(), s) {
			t.Fatal("sensitive backfill warning")
		}
	}
}

func TestCredentialWriteProcessGuard(t *testing.T) {
	if action := os.Getenv("WB_AUTH_WRITE_TEST_ACTION"); action != "" {
		var dir string
		if _, err := fmt.Fscanf(os.Stdin, "%q", &dir); err != nil {
			t.Fatal(err)
		}
		a := credentialFixture(dir, "old")
		unlock, err := a.lockCredentialWrite()
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		fmt.Println("locked")
		time.Sleep(100 * time.Millisecond)
		switch action {
		case "spent":
			lease, beginErr := BeginRefresh(a, "incoming")
			if beginErr != nil {
				t.Fatal(beginErr)
			}
			err = lease.Finish(false)
		case "delete":
			err = os.Remove(a.FilePath)
		case "replace":
			err = os.WriteFile(a.FilePath, []byte("newer"), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, action := range []string{"rotate", "delete", "replace", "spent"} {
		t.Run(action, func(t *testing.T) {
			dir := leaseTempDir(t)
			a := credentialFixture(dir, "old")
			if err := a.SaveAtomic(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCredentialWriteProcessGuard$")
			cmd.Stdin = strings.NewReader(fmt.Sprintf("%q", dir))
			cmd.Env = append(os.Environ(), "WB_AUTH_WRITE_TEST_ACTION="+action)
			pipe, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var ready string
			if _, err = fmt.Fscanln(pipe, &ready); err != nil || ready != "locked" {
				t.Fatal("child lock", err)
			}
			if action == "spent" {
				err = a.ReplaceWith(credentialFixture(dir, "incoming"))
			} else {
				err = a.CommitRotation("at-old", "old", Rotation{Access: "fresh-at", Refresh: "fresh-rt", ExpiresAt: time.Now().Add(time.Hour).Unix()})
			}
			if childErr := cmd.Wait(); childErr != nil {
				t.Fatal(childErr)
			}
			raw, readErr := os.ReadFile(a.FilePath)
			if action == "spent" {
				if !errors.Is(err, ErrSuperseded) || loadCredentialFixture(t, dir).RefreshToken != "old" {
					t.Fatal("spent replacement published", err)
				}
			} else if action == "rotate" {
				if err != nil || readErr != nil || loadCredentialFixture(t, dir).RefreshToken != "fresh-rt" {
					t.Fatal("rotation lost", err)
				}
			} else if !errors.Is(err, ErrCredentialChanged) || !a.LoginBlocked() || action == "delete" && !os.IsNotExist(readErr) || action == "replace" && string(raw) != "newer" {
				t.Fatal("stale writer", err)
			}
		})
	}
}

func TestCredentialWriteLockScope(t *testing.T) {
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "one")
	bad := credentialFixture(a.FilePath, "bad")
	if err := bad.SaveAtomic(); err == nil {
		t.Fatal("missing parent accepted")
	}
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	if err := bad.SaveAtomic(); err == nil {
		t.Fatal("non-directory parent accepted")
	}
	unlock, err := a.lockCredentialWrite()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	other := credentialFixture(dir, "other")
	other.FilePath = filepath.Join(dir, "workbuddy-two.json")
	other.UID = "two"
	done := make(chan error, 1)
	go func() { done <- other.SaveAtomic() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("unrelated file blocked")
	}
}

func TestCredentialWriteCaseContention(t *testing.T) {
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "one")
	unlock, err := a.lockCredentialWrite()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	peer := credentialFixture(dir, "two")
	peer.FilePath = filepath.Join(dir, "WorkBuddy-ONE.json")
	if err = peer.SaveAtomic(); !errors.Is(err, ErrRefreshBusy) {
		t.Fatal("case alias did not share lock", err)
	}
}
