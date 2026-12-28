//go:build linux || darwin

package upstream

import (
	"golang.org/x/sys/unix"
	"os"
)

func lockAuthArchive(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
