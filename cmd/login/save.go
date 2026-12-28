package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// Parse only credential files, without LoadDir's migrations, logging or
// backup recovery. Never create a second file for a nonstandard filename.
func saveLogin(dir string, a *auth.Auth, ls loginState) error {
	if a.AccessToken == "" || a.RefreshToken == "" || strings.TrimSpace(a.AccessToken) != a.AccessToken || strings.TrimSpace(a.RefreshToken) != a.RefreshToken {
		return auth.ErrCredentialChanged
	}
	if !loginUID.MatchString(a.UID) || !ls.validAt(time.Now()) || !a.ActiveLogin() || auth.ResolveRealm("", a.Domain) != ls.Realm {
		return auth.ErrCredentialChanged
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	a.FilePath = filepath.Join(dir, "workbuddy-"+a.UID+".json")
	if blocked, err := auth.RefreshBlocked(a, a.RefreshToken); err != nil || blocked {
		return auth.ErrSuperseded
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var current *auth.Auth
	for _, entry := range entries {
		name := entry.Name()
		match := name
		if runtime.GOOS == "windows" {
			match = strings.ToLower(name)
		}
		if !strings.HasPrefix(match, "workbuddy") || !strings.HasSuffix(match, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		// An unrelated unreadable file is not a candidate for replacement.
		// Never ignore an ambiguous destination, including case aliases on Windows.
		target := path == a.FilePath || runtime.GOOS == "windows" && strings.EqualFold(path, a.FilePath)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			if target {
				return auth.ErrCredentialChanged
			}
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			if target {
				return err
			}
			continue
		}
		// Bind the publication time to the file actually read. A concurrent
		// replacement between the first stat and read is not an older login.
		after, statErr := os.Lstat(path)
		if statErr != nil || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
			return auth.ErrCredentialChanged
		}
		old, err := auth.Parse(raw)
		if err != nil {
			if target || partialConflict(raw, a) {
				return auth.ErrCredentialChanged
			}
			continue
		}
		if old.UID != a.UID {
			if target || strings.TrimSpace(old.AccessToken) == a.AccessToken || strings.TrimSpace(old.RefreshToken) == a.RefreshToken {
				return auth.ErrCredentialChanged
			}
			continue
		}
		// ReplaceWith rechecks the file digest under its write lock. This check
		// additionally rejects a file already newer when the scan began.
		same := a.AccessToken == old.AccessToken && a.RefreshToken == old.RefreshToken
		if current != nil || (!same && !after.ModTime().Before(ls.CreatedAt)) {
			return auth.ErrCredentialChanged
		}
		old.FilePath = path
		current = old
	}
	if !ls.validAt(time.Now()) || !a.ActiveLogin() {
		return auth.ErrCredentialChanged
	}
	if current != nil {
		if err := current.CheckRefreshSource(); err != nil {
			return err
		}
		err := current.ReplaceWith(a)
		if errors.Is(err, auth.ErrSameCredential) {
			return nil
		}
		return err
	}
	if err := a.CheckRefreshSource(); err != nil {
		return err
	}
	return a.SaveAtomic()
}

// Parse requires an access token. Even an incomplete plain credential may
// still identify this UID or contain the refresh token about to be saved.
func partialConflict(raw []byte, next *auth.Auth) bool {
	type fields struct {
		UID     string `json:"uid"`
		Access  string `json:"accessToken"`
		Refresh string `json:"refreshToken"`
	}
	var doc struct {
		fields
		Account fields `json:"account"`
		Auth    fields `json:"auth"`
	}
	if !json.Valid(raw) {
		return false
	}
	_ = json.Unmarshal(raw, &doc)
	for _, v := range []fields{doc.fields, doc.Account, doc.Auth} {
		if v.UID == next.UID || strings.TrimSpace(v.Access) == next.AccessToken || strings.TrimSpace(v.Refresh) == next.RefreshToken {
			return true
		}
	}
	return false
}
