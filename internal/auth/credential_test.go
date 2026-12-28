package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func credentialFixture(dir, rt string) *Auth {
	return &Auth{FilePath: filepath.Join(dir, "workbuddy-one.json"), UID: "one", realm: "cn", AccessToken: "at-" + rt, RefreshToken: rt, ExpiresAt: time.Now().Add(time.Hour).Unix(), DeviceToken: "synthetic-device"}
}

func loadCredentialFixture(t *testing.T, dir string) *Auth {
	t.Helper()
	list, err := LoadDir(dir)
	if err != nil || len(list) != 1 {
		t.Fatal("load", err, len(list))
	}
	return list[0]
}

func TestCredentialIsolation(t *testing.T) {
	for _, mode := range []string{"fallback", "pending", "spent", "realm", "missingRT"} {
		t.Run(mode, func(t *testing.T) {
			dir := leaseTempDir(t)
			a := credentialFixture(dir, "old")
			if mode == "realm" {
				a.Domain = "www.workbuddy.ai"
			}
			if mode == "missingRT" {
				a.RefreshToken = ""
			}
			if err := a.SaveAtomic(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "fallback":
				if err := os.Rename(a.FilePath, a.FilePath+".bak"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(a.FilePath, []byte("bad"), 0600); err != nil {
					t.Fatal(err)
				}
			case "pending", "spent":
				lease, err := BeginRefresh(a, "old")
				if err != nil {
					t.Fatal(err)
				}
				defer lease.Finish(false)
				if mode == "spent" {
					if err = lease.Finish(false); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, _ := os.ReadFile(a.FilePath)
			old := loadCredentialFixture(t, dir)
			if !old.LoginBlocked() || old.ActiveLogin() || old.AccessToken != "" || old.RefreshToken != "" || old.SaveAtomic() == nil {
				t.Fatal("unsafe credential exposed")
			}
			after, _ := os.ReadFile(a.FilePath)
			if !bytes.Equal(before, after) {
				t.Fatal("rewrote quarantined file")
			}
			if old.ReplaceWith(credentialFixture(dir, a.RefreshToken)) == nil {
				t.Fatal("restored old token")
			}
			fresh := credentialFixture(dir, "new")
			fresh.DeviceToken = ""
			if err := old.ReplaceWith(fresh); err != nil {
				t.Fatal(err)
			}
			if fresh.LoginBlocked() || !old.LoginBlocked() || loadCredentialFixture(t, dir).DeviceToken != a.DeviceToken {
				t.Fatal("failed recovery")
			}
		})
	}
}

func TestCredentialVersion(t *testing.T) {
	if dir := os.Getenv("WB_CREDENTIAL_CHILD"); dir != "" {
		old := loadCredentialFixture(t, dir)
		if err := old.ReplaceWith(credentialFixture(dir, "replacement")); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "old")
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	stale := loadCredentialFixture(t, dir)
	lease, err := BeginRefresh(a, "old")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Finish(false)
	c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCredentialVersion$")
	c.Env = append(os.Environ(), "WB_CREDENTIAL_CHILD="+dir)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
	stale.RefreshToken = "late"
	if stale.SaveAtomic() == nil || stale.RemoveFile() == nil || stale.ReplaceWith(credentialFixture(dir, "late")) == nil {
		t.Fatal("stale writer won")
	}
	current := loadCredentialFixture(t, dir)
	if current.RefreshToken != "replacement" {
		t.Fatal("lost replacement")
	}
	if err := current.RemoveFile(); err != nil {
		t.Fatal(err)
	}
	if a.SaveAtomic() == nil || a.ReplaceWith(credentialFixture(dir, "late")) == nil {
		t.Fatal("resurrected deletion")
	}
}

func TestCredentialRotation(t *testing.T) {
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "old")
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	lease, err := BeginRefresh(a, "old")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Finish(false)
	if !errors.Is(a.ReplaceWith(credentialFixture(dir, "old")), ErrSameCredential) {
		t.Fatal("did not reuse")
	}
	a.RefreshToken = "rotated"
	if err = a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	current := loadCredentialFixture(t, dir)
	if current.LoginBlocked() || !errors.Is(current.ReplaceWith(credentialFixture(dir, "old")), ErrSuperseded) {
		t.Fatal("replayed spent RT")
	}
}

func TestCredentialDuplicates(t *testing.T) {
	dir := leaseTempDir(t)
	for _, name := range []string{"workbuddy-a.json", "workbuddy-b.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"uid":"one","accessToken":"at","refreshToken":"rt"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := LoadDir(dir)
	if err != nil || len(list) != 2 {
		t.Fatal(err)
	}
	for _, a := range list {
		if !a.LoginBlocked() || a.RemoveFile() == nil || a.ReplaceWith(credentialFixture(dir, "replacement")) == nil {
			t.Fatal("ambiguous UID")
		}
		if _, err = os.Stat(a.FilePath + ".bak"); !os.IsNotExist(err) {
			t.Fatal("auto-migrated duplicate")
		}
	}
}
func TestCredentialCheckSource(t *testing.T) {
	dir := leaseTempDir(t)
	original := credentialFixture(dir, "old")
	if err := original.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(original.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsed.FilePath = original.FilePath
	manual := credentialFixture(dir, "old")
	wrong := credentialFixture(dir, "wrong")
	if wrong.CheckRefreshSource() == nil {
		t.Fatal("accepted different token")
	}
	for _, a := range []*Auth{parsed, manual} {
		if err = a.CheckRefreshSource(); err != nil {
			t.Fatal(err)
		}
	}
	lease, err := BeginRefresh(original, "old")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Finish(false)
	if err = original.CheckRefreshSource(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(original.FilePath, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*Auth{original, parsed, manual} {
		if a.CheckRefreshSource() == nil {
			t.Fatal("accepted changed version")
		}
	}
	if err = os.Remove(original.FilePath); err != nil {
		t.Fatal(err)
	}
	if parsed.CheckRefreshSource() == nil || manual.CheckRefreshSource() == nil {
		t.Fatal("accepted deleted source")
	}
	if err = credentialFixture(dir, "new").CheckRefreshSource(); err != nil {
		t.Fatal(err)
	}
	if err = (&Auth{}).CheckRefreshSource(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialEncryptedFallback(t *testing.T) {
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "new")
	raw := mustCredentialJSON(t, map[string]any{"auth": map[string]any{"accessToken": mustSeal(t, "old-at"), "refreshToken": mustSeal(t, "old-rt")}, "account": map[string]any{"uid": "one"}, "device_token": "device", "unmanaged": "kept"})
	if err := os.WriteFile(a.FilePath+".bak", raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.FilePath, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	old := loadCredentialFixture(t, dir)
	if old.CheckRefreshSource() == nil {
		t.Fatal("allowed backup")
	}
	a.DeviceToken = ""
	if err := old.ReplaceWith(a); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(a.FilePath)
	if err != nil || bytes.Contains(saved, []byte("at-new")) || !bytes.Contains(saved, []byte("$wbEncrypted")) {
		t.Fatal("lost envelope", err)
	}
	current := loadCredentialFixture(t, dir)
	if current.LoginBlocked() || current.DeviceToken != "device" || current.wbDoc["unmanaged"] != "kept" {
		t.Fatal("lost fields")
	}
}

func mustCredentialJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCredentialParallelWriters(t *testing.T) {
	dir := leaseTempDir(t)
	const count = 12
	start := make(chan struct{})
	done := make(chan error, count)
	for i := range count {
		a := credentialFixture(dir, fmt.Sprintf("first-%d", i))
		a.UID = fmt.Sprintf("user%d", i)
		a.FilePath = filepath.Join(dir, "workbuddy-"+a.UID+".json")
		go func() {
			<-start
			if err := a.SaveAtomic(); err != nil {
				done <- err
				return
			}
			a.RefreshToken = "second-" + a.UID
			done <- a.SaveAtomic()
		}()
	}
	close(start)
	for range count {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	list, err := LoadDir(dir)
	if err != nil || len(list) != count {
		t.Fatal(err, len(list))
	}
	for _, a := range list {
		if a.RefreshToken != "second-"+a.UID {
			t.Fatal("lost rotation")
		}
	}
}

func TestCredentialManualSource(t *testing.T) {
	dir := leaseTempDir(t)
	seed := credentialFixture(dir, "rt")
	seed.realm = "global"
	seed.Domain = "workbuddy.ai"
	if err := seed.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"uid", "enterprise", "access", "refresh", "realm"} {
		a := credentialFixture(dir, "rt")
		a.realm = seed.realm
		switch field {
		case "uid":
			a.UID = "another"
		case "enterprise":
			a.EnterpriseID = "another"
		case "access":
			a.AccessToken = "another"
		case "refresh":
			a.RefreshToken = "another"
		case "realm":
			a.realm = "cn"
		}
		if a.CheckRefreshSource() == nil {
			t.Fatal("missed mismatch", field)
		}
	}
	manual := credentialFixture(dir, "rt")
	manual.Domain = seed.Domain
	manual.realm = ""
	manual.DeviceToken = ""
	if err := manual.CheckRefreshSource(); err != nil {
		t.Fatal(err)
	}
	manual.RefreshToken = "next"
	if err := manual.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	if err := manual.CheckRefreshSource(); err != nil {
		t.Fatal(err)
	}
	if got := loadCredentialFixture(t, dir); got.DeviceToken != seed.DeviceToken || got.RefreshToken != "next" || got.LoginBlocked() {
		t.Fatal("lost manual binding")
	}
}

func TestCredentialBackupChanged(t *testing.T) {
	dir := leaseTempDir(t)
	a := credentialFixture(dir, "first")
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(a.FilePath, a.FilePath+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.FilePath, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	old := loadCredentialFixture(t, dir)
	if err := os.WriteFile(a.FilePath+".bak", []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if old.ReplaceWith(credentialFixture(dir, "fresh")) == nil || old.RemoveFile() == nil {
		t.Fatal("stale backup accepted")
	}
}
func TestCredentialEncryptedDeleted(t *testing.T) {
	dir := leaseTempDir(t)
	raw := mustCredentialJSON(t, map[string]any{"auth": map[string]any{"accessToken": mustSeal(t, "old-at"), "refreshToken": mustSeal(t, "old-rt")}, "account": map[string]any{"uid": "one"}})
	a, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = filepath.Join(dir, "workbuddy-one.json")
	a.RefreshToken = "rotated"
	if a.SaveAtomic() == nil || a.RemoveFile() == nil || a.ReplaceWith(credentialFixture(dir, "next")) == nil {
		t.Fatal("allowed deleted source")
	}
	if _, err := os.Stat(a.FilePath); !os.IsNotExist(err) {
		t.Fatal("recreated file")
	}
}
