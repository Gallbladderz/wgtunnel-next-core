package fakeip

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func lockError(err error) error {
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrStateLocked
	}
	return ErrStateStorage
}
