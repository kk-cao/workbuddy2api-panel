package auth

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/safefile"
)

var (
	ErrRefreshBusy  = errors.New("refresh shard busy")
	ErrRefreshSpent = errors.New("refresh token already used or pending")
	errRefreshState = errors.New("unsafe or damaged refresh state")
)

// RefreshLease owns one of 256 stable files per credential directory.
// Different tokens in the same shard may briefly conflict. Never unlink
// a lock file: a waiter could otherwise acquire a different inode.
type RefreshLease struct {
	file     *os.File
	waitPath string
	offset   int64
	previous [sha256.Size]byte
	current  [sha256.Size]byte
	once     sync.Once
	err      error
}

// FilePath is fixed before publishing Auth. Callers may already hold a.mu.
func refreshPath(a *Auth, rt string) (string, [sha256.Size]byte, error) {
	var key [sha256.Size]byte
	if a == nil {
		return "", key, errRefreshState
	}
	if a.FilePath == "" {
		return "", key, nil
	}
	if strings.TrimSpace(rt) == "" || strings.TrimSpace(rt) != rt {
		return "", key, errRefreshState
	}
	path, err := filepath.Abs(a.FilePath)
	if err != nil {
		return "", key, err
	}
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			if p != path || !os.IsNotExist(err) {
				return "", key, err
			}
		} else if info.Mode()&os.ModeSymlink != 0 || (p == path && !info.Mode().IsRegular()) || (p != path && !info.IsDir()) {
			return "", key, errRefreshState
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	key = sha256.Sum256([]byte(rt))
	return filepath.Join(filepath.Dir(path), fmt.Sprintf(".wb-refresh-%02x", key[0])), key, nil
}

func checkRefreshFile(f *os.File) error {
	info, err := os.Lstat(f.Name())
	if err != nil {
		return err
	}
	actual, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, actual) {
		return errRefreshState
	}
	return nil
}

func openRefreshFile(path string, write bool) (*os.File, bool, error) {
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, false, err
	}
	if info != nil && !info.Mode().IsRegular() {
		return nil, false, errRefreshState
	}
	if !write && info == nil {
		return nil, false, nil
	}
	// O_EXCL publishes an empty file just before its creator locks it.
	// Do not steal the first lock. A crash in that window fails closed.
	if write && info != nil && info.Size() == 0 {
		return nil, false, errors.Join(ErrRefreshBusy, errRefreshState)
	}
	flags := os.O_RDONLY
	if write {
		flags = os.O_RDWR
	}
	created := write && info == nil
	if created {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0600)
	if created && os.IsExist(err) {
		return nil, false, ErrRefreshBusy
	}
	if err != nil {
		return nil, false, err
	}
	if err = checkRefreshFile(f); err != nil {
		f.Close()
		return nil, false, err
	}
	return f, created, nil
}

// A trailing checksum covers the entire digest list. A torn write or
// truncation must never turn a pending token into an allowed retry.
const maxRefreshBytes = 32 << 20

func readRefreshState(f *os.File) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, maxRefreshBytes+1))
	if err != nil {
		return nil, err
	}
	n := len(b) - sha256.Size
	if len(b) > maxRefreshBytes || n < 0 || n%sha256.Size != 0 || sha256.Sum256(b[:n]) != [sha256.Size]byte(b[n:]) {
		return nil, errRefreshState
	}
	return b[:n], nil
}

func refreshContains(b []byte, key [sha256.Size]byte) bool {
	for i := 0; i < len(b); i += sha256.Size {
		if [sha256.Size]byte(b[i:]) == key {
			return true
		}
	}
	return false
}

// RefreshBlocked checks pending and spent digests without creating state.
// Treat any error as a refusal, including a concurrent incomplete write.
func RefreshBlocked(a *Auth, rt string) (bool, error) {
	path, key, err := refreshPath(a, rt)
	if err != nil || path == "" {
		return err != nil, err
	}
	f, _, err := openRefreshFile(path, false)
	if f == nil {
		return err != nil, err
	}
	defer f.Close()
	data, err := readRefreshState(f)
	return err != nil || refreshContains(data, key), err
}

// RefreshWait is a server deadline, distinct from a spent credential.
type RefreshWait struct{ Until time.Time }

func (w *RefreshWait) Error() string { return "refresh wait active" }

func checkRefreshWait(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 64 {
		return errRefreshState
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	until, err := time.Parse(time.RFC3339Nano, string(raw))
	if err != nil {
		return errRefreshState
	}
	if time.Now().Before(until) {
		return &RefreshWait{until}
	}
	return nil
}

// Write and sync the wait before rolling back the pending record. If this
// fails, the caller must leave the original pending record intact.
func (l *RefreshLease) SaveWait(until time.Time) error {
	if l == nil {
		return nil
	}
	if err := safefile.Write(l.waitPath, []byte(until.UTC().Format(time.RFC3339Nano)), 0600); err != nil {
		return err
	}
	return syncRefreshDir(filepath.Dir(l.waitPath))
}

// BeginRefresh durably records expectedRT before allowing a send.
// Call Finish(false) unless reuse is explicitly known to be safe.
func BeginRefresh(a *Auth, expectedRT string) (*RefreshLease, error) {
	return beginRefresh(a, expectedRT, true)
}

func beginRefresh(a *Auth, expectedRT string, exchange bool) (*RefreshLease, error) {
	path, key, err := refreshPath(a, expectedRT)
	if err != nil || path == "" {
		return nil, err
	}
	f, created, err := openRefreshFile(path, true)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	if err = lockRefreshFile(f); err != nil {
		return nil, err
	}
	var data []byte
	if !created {
		data, err = readRefreshState(f)
		if err != nil {
			return nil, err
		}
		if refreshContains(data, key) {
			return nil, ErrRefreshSpent
		}
	}
	if len(data)+2*sha256.Size > maxRefreshBytes {
		return nil, errRefreshState
	}
	waitPath := fmt.Sprintf("%s-%x.wait", path, key[1:])
	if exchange {
		if err := checkRefreshWait(waitPath); err != nil {
			return nil, err
		}
	}
	l := &RefreshLease{file: f, waitPath: waitPath, offset: int64(len(data)), previous: sha256.Sum256(data)}
	l.current = sha256.Sum256(append(data, key[:]...))
	if _, err = f.WriteAt(append(key[:], l.current[:]...), l.offset); err != nil {
		return nil, err
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	if err = syncRefreshDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err = checkRefreshFile(f); err != nil {
		return nil, err
	}
	keep = true
	return l, nil
}

func (l *RefreshLease) rollback() error {
	f := l.file
	if err := checkRefreshFile(f); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := readRefreshState(f)
	if err != nil {
		return err
	}
	if int64(len(data)) != l.offset+sha256.Size || sha256.Sum256(data) != l.current {
		return errRefreshState
	}
	if _, err := f.WriteAt(l.previous[:], l.offset); err != nil {
		return err
	}
	if err := f.Truncate(l.offset + sha256.Size); err != nil {
		return err
	}
	return f.Sync()
}

// Finish releases the OS lock on close. Only the first decision applies.
func (l *RefreshLease) Finish(reusable bool) error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		if reusable {
			l.err = l.rollback()
		}
		l.err = errors.Join(l.err, l.file.Close())
	})
	return l.err
}
