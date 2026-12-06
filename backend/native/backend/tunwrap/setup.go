package tunwrap

import (
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/tunwrap/dns"
)

// Setup builds the legacy TUN DNS engine with the platform Kill Switch gate.
func Setup(cfg *dns.TunnelDNSConfig, local transport.Transport, dial DialContextFunc, pathMTU int) (*dns.Engine, error) {
	return dns.Setup(cfg, local, dial, pathMTU, killSwitchGate(cfg))
}
