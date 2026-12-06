//go:build !android

package proxy

import (
	"github.com/wgtunnel/backend/georuntime"
	"github.com/wgtunnel/backend/routing"
)

const routedPlatform = false

var routedDirectDial routing.DialFunc

func geoPaths(routing.DialFunc, int64) georuntime.Paths { return georuntime.Paths{} }
