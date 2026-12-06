//go:build android

package proxy

/*
extern int protect_routed_socket(int fd);
extern int allow_routed_underlay(void);
*/
import "C"

import (
	"github.com/wgtunnel/backend/bootstrap/bypass"
	"github.com/wgtunnel/backend/dns/transport/local"
	"github.com/wgtunnel/backend/georuntime"
	"github.com/wgtunnel/backend/routing"
	"golang.org/x/sys/unix"
)

const routedPlatform = true

var routedDirectDial = bypass.NewBypassDialer(func(fd uintptr) error {
	if C.protect_routed_socket(C.int(fd)) == 0 {
		return unix.EACCES
	}
	return nil
}).DialContext

func geoPaths(vpn routing.DialFunc, handle int64) georuntime.Paths {
	underlay := local.New(local.NewResolver(nil))
	underlay.SetNetworkHandleFunc(func() int64 {
		if local.CurrentUnderlayNetworkHandle() != handle {
			return 0
		}
		return handle
	})
	return georuntime.Paths{
		VPN: vpn, Direct: routedDirectDial, Underlay: underlay,
		CurrentNetwork: func() georuntime.Network {
			handle, generation := local.UnderlaySnapshot()
			return georuntime.Network{Handle: handle, Generation: generation}
		},
		AllowUnderlay: func() bool { return C.allow_routed_underlay() != 0 },
	}
}
