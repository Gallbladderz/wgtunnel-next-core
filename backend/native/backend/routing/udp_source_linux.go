//go:build linux

package routing

import (
	"errors"
	"math"
	"net/netip"

	"golang.org/x/sys/unix"
)

func retainUDPSource(descriptor uint32, client netip.AddrPort) (func(), error) {
	if descriptor > math.MaxInt32 {
		return nil, unix.EBADF
	}
	fd, err := unix.FcntlInt(uintptr(descriptor), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if !isExclusiveUDPSource(fd, client) {
		_ = unix.Close(fd)
		return nil, errors.New("invalid UDP source socket")
	}
	return func() { _ = unix.Close(fd) }, nil
}

func isExclusiveUDPSource(fd int, client netip.AddrPort) bool {
	protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if err != nil || protocol != unix.IPPROTO_UDP {
		return false
	}
	for _, option := range []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT} {
		value, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
		if err != nil || value != 0 {
			return false
		}
	}
	addr, err := unix.Getsockname(fd)
	source, ok := addr.(*unix.SockaddrInet4)
	if err != nil || !ok || source.Addr != client.Addr().As4() || source.Port != int(client.Port()) {
		return false
	}
	_, err = unix.Getpeername(fd)
	return err == unix.ENOTCONN
}
