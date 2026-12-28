package auth

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/safefile"
)

var ErrCredentialChanged = errors.New("credential file changed or identity ambiguous")

type credentialVersion struct {
	digest [sha256.Size]byte
	backup [sha256.Size]byte
	bound  bool
	device string
}

// SetIssuedAt only changes pre-refresh scheduling, never the expiration.
func (a *Auth) SetIssuedAt(at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.issuedAt = at.Unix()
}

type Rotation struct {
	Access, Refresh, Domain string
	IssuedAt, ExpiresAt     int64
}

var ErrRotationUnsaved = errors.New("rotated credential could not be saved")

// CommitRotation publishes only after durable storage. No readers can see
// a half-updated pair. A concurrent file replacement remains authoritative.
func (a *Auth) CommitRotation(prevAccess, prevRefresh string, next Rotation) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.LoginBlocked() || a.AccessToken != prevAccess || a.RefreshToken != prevRefresh {
		return ErrCredentialChanged
	}
	if next.ExpiresAt <= time.Now().Unix() || next.Access == "" || next.Refresh == "" {
		return ErrCredentialChanged
	}
	if next.Refresh != prevRefresh {
		if _, seen := a.seenRT[sha256.Sum256([]byte(next.Refresh))]; seen {
			return ErrRefreshSpent
		}
		if blocked, err := RefreshBlocked(a, next.Refresh); err != nil {
			return err
		} else if blocked {
			return ErrRefreshSpent
		}
	}
	domain, expiry, issued := a.Domain, a.ExpiresAt, a.issuedAt
	a.rememberRefreshLocked()
	a.AccessToken, a.RefreshToken, a.ExpiresAt, a.issuedAt = next.Access, next.Refresh, next.ExpiresAt, next.IssuedAt
	if next.Domain != "" {
		a.Domain = next.Domain
	}
	if a.FilePath != "" {
		if err := a.saveCredentialLocked(a); err != nil {
			a.AccessToken, a.RefreshToken, a.ExpiresAt, a.Domain, a.issuedAt = prevAccess, prevRefresh, expiry, domain, issued
			a.blocked.Store(true)
			return errors.Join(ErrRotationUnsaved, err)
		}
	}
	return nil
}

// LoginBlocked 不访问磁盘、不取锁，已持 a.mu 时也可调用。
func (a *Auth) LoginBlocked() bool { return a == nil || a.blocked.Load() }

func (a *Auth) retireLocked() {
	a.retired = true
	a.blocked.Store(true)
}

// 仅限发布前。保留 seenRT 和加密底稿，以便使用全新登录替换。
func (a *Auth) quarantine() {
	a.blocked.Store(true)
	a.AccessToken, a.RefreshToken, a.ExpiresAt = "", "", 0
}

func (a *Auth) savedDeviceLocked() string {
	if a.DeviceToken != "" {
		return a.DeviceToken
	}
	return a.version.device
}

func (a *Auth) validCredentialRealm() bool {
	realm := ResolveRealm(a.realm, a.Domain)
	return realm == "global" || realm == "cn" && !isGlobalDomain(a.Domain)
}

func regularCredential(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrCredentialChanged
	}
	return os.ReadFile(path)
}

func loadCredential(path string) *Auth {
	raw, err := regularCredential(path)
	if err != nil {
		return nil
	}
	a, err := Parse(raw)
	if err != nil {
		bak, err := regularCredential(safefile.Bak(path))
		if err != nil {
			return nil
		}
		a, err = Parse(bak)
		if err != nil {
			return nil
		}
		a.version.backup = a.version.digest
		a.version.digest = sha256.Sum256(raw)
		a.quarantine()
	}
	a.FilePath = path
	a.version.bound = true
	if !a.LoginBlocked() {
		blocked, err := RefreshBlocked(a, a.RefreshToken)
		if blocked || err != nil || strings.TrimSpace(a.UID) == "" || !a.validCredentialRealm() {
			a.quarantine()
		}
	}
	return a
}

// CheckRefreshSource 自行获取 a.mu，不可持锁调用。仅校验磁盘来源，
// 不查询账本，因此在 BeginRefresh 前后都能调用。
func (a *Auth) CheckRefreshSource() error {
	if a == nil {
		return ErrRetired
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.LoginBlocked() {
		return ErrRetired
	}
	if a.FilePath == "" {
		return nil
	}
	if !a.validCredentialRealm() {
		return ErrCredentialChanged
	}
	if _, _, err := refreshPath(a, "source"); err != nil {
		return err
	}
	if a.version.digest != [sha256.Size]byte{} {
		a.version.bound = true
	}
	return a.verifyCredentialLocked(true)
}

// 调用者持 a.mu。手工构造对象首次校验可以绑定现有同一登录或空路径。
// 已绑定空路径后只允许首次创建，已绑定文件后不能恢复已删除的文件。
func (a *Auth) verifyCredentialLocked(source bool) error {
	raw, err := regularCredential(a.FilePath)
	zero := [sha256.Size]byte{}
	if errors.Is(err, fs.ErrNotExist) {
		if a.version.digest != zero {
			return ErrCredentialChanged
		}
		a.version.bound = true
		return nil
	}
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if source {
		if a.version.bound && a.version.digest == zero {
			return ErrCredentialChanged
		}
		if a.version.digest != zero && a.version.digest != digest {
			return ErrCredentialChanged
		}
		disk, err := Parse(raw)
		if err != nil || strings.TrimSpace(a.UID) == "" || disk.UID != a.UID || disk.EnterpriseID != a.EnterpriseID ||
			disk.AccessToken != a.AccessToken || disk.RefreshToken != a.RefreshToken || strings.TrimSpace(a.RefreshToken) == "" ||
			!disk.validCredentialRealm() || ResolveRealm(disk.realm, disk.Domain) != ResolveRealm(a.realm, a.Domain) {
			return ErrCredentialChanged
		}
		if !a.version.bound {
			a.version.digest = digest
			a.wbDoc, a.wbSealed, a.expiresAtMillis = disk.wbDoc, disk.wbSealed, disk.expiresAtMillis
			a.version.device = disk.DeviceToken
		}
	}
	if digest != a.version.digest {
		return ErrCredentialChanged
	}
	if a.version.backup != zero {
		bak, err := regularCredential(safefile.Bak(a.FilePath))
		if err != nil || sha256.Sum256(bak) != a.version.backup {
			return ErrCredentialChanged
		}
	}
	a.version.bound = true
	return nil
}

// 锁随目标文件名固定，不随 UID、令牌或原子替换改变。锁文件不可删除。
func (a *Auth) lockCredentialWrite() (func(), error) {
	if _, _, err := refreshPath(a, "write"); err != nil {
		return nil, err
	}
	if a.FilePath == "" {
		return nil, ErrCredentialChanged
	}
	key := sha256.Sum256([]byte(strings.ToLower(filepath.Base(a.FilePath))))
	path := filepath.Join(filepath.Dir(a.FilePath), fmt.Sprintf(".wb-credential-%x.lock", key[:16]))
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return nil, ErrCredentialChanged
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	unlock := func() { f.Close() }
	// 仅重试同一目标的短暂写盘冲突。拿锁后再核对锁文件和凭据版本。
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		err = lockRefreshFile(f)
		if !errors.Is(err, ErrRefreshBusy) || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == nil {
		err = checkRefreshFile(f)
	}
	if err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func (a *Auth) writeCredentialLocked(owner *Auth, raw []byte) error {
	unlock, err := a.lockCredentialWrite()
	if err != nil {
		return err
	}
	defer unlock()
	if owner.FilePath != "" {
		if err = owner.verifyCredentialLocked(false); err != nil {
			// 兼容从加密文档首次导出未改动的登录。已绑定对象、替换、删除和换发均不适用。
			if owner != a || !errors.Is(err, ErrCredentialChanged) || a.version.bound || len(a.wbSealed) == 0 {
				return err
			}
			if _, statErr := os.Lstat(a.FilePath); !errors.Is(statErr, fs.ErrNotExist) {
				return err
			}
			doc := a.wbDoc
			if nested, ok := doc["auth"].(map[string]any); ok {
				doc = nested
			}
			if doc["accessToken"] != a.AccessToken || doc["refreshToken"] != a.RefreshToken {
				return err
			}
		}
	} else if _, err = os.Lstat(a.FilePath); !errors.Is(err, fs.ErrNotExist) {
		return ErrCredentialChanged
	}
	if info, err := os.Lstat(safefile.Bak(a.FilePath)); err == nil {
		if !info.Mode().IsRegular() {
			return ErrCredentialChanged
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if owner != a {
		// 仅检查传入的替换凭据。正常续期写盘时旧 RT 的账本已被自己占用。
		if blocked, err := RefreshBlocked(a, a.RefreshToken); err != nil {
			return err
		} else if blocked {
			a.retireLocked()
			return ErrSuperseded
		}
	}
	if err = safefile.WriteKeep(a.FilePath, raw, 0600); err != nil {
		return err
	}
	a.version = credentialVersion{digest: sha256.Sum256(raw), bound: true, device: a.version.device}
	return nil
}
