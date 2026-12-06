//go:build android || linux || darwin

package georuntime

import (
	"os"

	"golang.org/x/sys/unix"
)

func openRegularDAT(root *os.Root, name string) (*os.File, error) {
	// Nonblocking open keeps a concurrently substituted FIFO from stalling startup.
	return root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}
