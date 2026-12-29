package auth

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
	"time"
)

// BatchAccountFile keeps the original selection scope after scanning the
// full directory for conflicting credentials.
func BatchAccountFile(path string) bool {
	return strings.HasPrefix(filepath.Base(path), "workbuddy-") && strings.HasSuffix(path, ".json")
}

// MatchesAccess checks the credential used to build an outgoing request
// under the same lock as rotation. This is separate from refresh, which can
// legitimately use an expired access token to obtain a fresh one.
func (a *Auth) MatchesAccess(bearer string, requireExpiry bool) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.LoginBlocked() || a.AccessToken == "" || strings.TrimSpace(a.AccessToken) != a.AccessToken || bearer != "Bearer "+a.AccessToken {
		return false
	}
	// Standalone callers can supply an in-memory token without a lifetime.
	// Managed logins and credentials backed by a file always need a known expiry.
	return a.ExpiresAt > time.Now().Unix() || (a.ExpiresAt == 0 && !requireExpiry && a.FilePath == "")
}

// CheckDispatchSource is only for access-token requests. Refresh operations
// own a pending marker and use CheckRefreshSource before and after acquiring it.
// For known files compare the exact bytes without decrypting them on every call.
func (a *Auth) CheckDispatchSource() error {
	if a.LoginBlocked() {
		return ErrRetired
	}
	if a.FilePath == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.LoginBlocked() {
		return ErrRetired
	}
	if a.version.bound && a.version.digest != [sha256.Size]byte{} {
		raw, err := regularCredential(a.FilePath)
		if err != nil || sha256.Sum256(raw) != a.version.digest {
			return ErrCredentialChanged
		}
	} else if err := a.verifyCredentialLocked(true); err != nil {
		return err
	}
	if blocked, err := RefreshBlocked(a, a.RefreshToken); err != nil {
		return err
	} else if blocked {
		return ErrRefreshSpent
	}
	return nil
}

// Retiring a login protects its RT even when it was never exchanged. This
// path can only write a tombstone. It never grants permission to send.
func (a *Auth) reserveRetirementLocked() (*RefreshLease, error) {
	if a.FilePath == "" || a.RefreshToken == "" {
		return nil, nil
	}
	lease, err := beginRefresh(a, a.RefreshToken, false)
	if errors.Is(err, ErrRefreshSpent) {
		return nil, nil
	}
	if errors.Is(err, ErrRefreshBusy) {
		if blocked, check := RefreshBlocked(a, a.RefreshToken); blocked && check == nil {
			return nil, nil
		}
	}
	return lease, err
}

// QuarantineIdentity prevents a mismatched profile from becoming an active
// credential. Ignore a late response if another login is already current.
func (a *Auth) QuarantineIdentity(access, refresh string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.retired || a.AccessToken != access || a.RefreshToken != refresh {
		return ErrCredentialChanged
	}
	a.blocked.Store(true)
	marker, err := a.reserveRetirementLocked()
	if err != nil {
		return err
	}
	return marker.Finish(false)
}
