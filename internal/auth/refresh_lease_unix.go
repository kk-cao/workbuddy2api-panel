//go:build linux || darwin

package auth

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockRefreshFile(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrRefreshBusy
	}
	return err
}

func syncRefreshDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
