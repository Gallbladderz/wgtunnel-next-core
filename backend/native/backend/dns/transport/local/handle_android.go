//go:build android

package local

/*
#include <stdint.h>
*/
import "C"
import (
	"sync/atomic"

	"github.com/wgtunnel/backend/log"
)

type underlaySnapshot struct {
	handle     int64
	generation uint64
}

var underlay atomic.Pointer[underlaySnapshot]

//export setUnderlayNetworkHandle
func setUnderlayNetworkHandle(handle int64, generation uint64) {
	underlay.Store(&underlaySnapshot{handle, generation})
	log.Debug("LocalDNS", "underlay network handle=%d", handle)
}

func CurrentUnderlayNetworkHandle() int64 {
	handle, _ := UnderlaySnapshot()
	return handle
}

func UnderlaySnapshot() (int64, uint64) {
	if value := underlay.Load(); value != nil {
		return value.handle, value.generation
	}
	return 0, 0
}
