package auth

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func lockRefreshFile(f *os.File) error {
	// Lock beyond EOF so read-only checks can inspect pending digests.
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{OffsetHigh: 0x40000000})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return ErrRefreshBusy
	}
	return err
}

// File.Sync flushes the Windows file handle. There is no portable
// directory fsync on Windows.
func syncRefreshDir(string) error { return nil }
