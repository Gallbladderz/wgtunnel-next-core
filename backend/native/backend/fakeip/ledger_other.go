//go:build !linux

package fakeip

import (
	"errors"
	"os"
)

func lockFile(*os.File) error {
	return errors.ErrUnsupported
}

func lockError(error) error { return ErrStateStorage }
