package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
	"github.com/linguo2625469/workbuddy2api-panel/internal/safefile"
)

const stateTTL = 15 * time.Minute

type loginState struct {
	State     string    `json:"state"`
	Realm     string    `json:"realm"`
	Site      string    `json:"site"`
	CreatedAt time.Time `json:"created_at"`
	RetryAt   string    `json:"retry_at,omitempty"`
}

func (s loginState) validAt(now time.Time) bool {
	return !s.CreatedAt.IsZero() && !s.CreatedAt.After(now) && now.Before(s.CreatedAt.Add(stateTTL))
}

func statePath() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "workbuddy-login")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || !private(info) {
		return "", errors.New("unsafe login directory")
	}
	return filepath.Join(dir, "state.json"), nil
}

// Windows uses the ACL inherited from the per-user cache directory.
func private(info os.FileInfo) bool { return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0 }

// Keep the lock on a separate inode: the state itself is atomically replaced
// or removed. The OS releases the lock even if the process exits mid-exchange.
func lockState(path string) (*os.File, error) {
	name := path + ".lock"
	if info, err := os.Lstat(name); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("invalid lock")
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = tryLock(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func saveState(path string, s loginState) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("invalid state file")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return safefile.Write(path, raw, 0600)
}

// Consume before sending. Only a confirmed token-stage wait can put back
// this same state. An interrupted response cannot prove it was unused.
func takeState(path string, site loginsite.Site) (loginState, error) {
	var ls loginState
	invalid := errors.New("invalid or expired login state, run login url")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !private(info) || info.Size() > 64<<10 {
		return ls, invalid
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &ls) != nil || strings.TrimSpace(ls.State) == "" {
		return ls, invalid
	}
	if ls.Realm != site.Realm || ls.Site != site.ID {
		return ls, errors.New("login site or realm mismatch")
	}
	now := time.Now()
	if !ls.validAt(now) {
		_ = os.Remove(path)
		return ls, invalid
	}
	if ls.RetryAt != "" {
		at, err := time.Parse(time.RFC3339Nano, ls.RetryAt)
		if err != nil {
			return ls, invalid
		}
		if now.Before(at) {
			return ls, errors.New("login paused: retry_at=" + at.UTC().Format(time.RFC3339Nano))
		}
	}
	if os.Remove(path) != nil {
		return ls, errors.New("cannot consume login state")
	}
	ls.RetryAt = ""
	return ls, nil
}
