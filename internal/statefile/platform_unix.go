//go:build linux || darwin

package statefile

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func TryLock(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func Replace(from, to string) error { return os.Rename(from, to) }
