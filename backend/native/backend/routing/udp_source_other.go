//go:build !linux

package routing

import (
	"errors"
	"net/netip"
)

func retainUDPSource(uint32, netip.AddrPort) (func(), error) {
	return nil, errors.New("private UDP source sockets require Linux or Android")
}
