package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

type OutboundAction string

const (
	VPN    OutboundAction = "VPN"
	Direct OutboundAction = "DIRECT"
	Block  OutboundAction = "BLOCK"
)

// DomainStatus describes how reliably the supplied name identifies this flow.
type DomainStatus uint8

const (
	// DomainAvailable asserts that a non-empty name is attributable to this flow.
	DomainAvailable DomainStatus = iota
	DomainUnavailable
	DomainAmbiguous
	DomainUntrusted
)

type DomainSource string

const (
	DomainSourceUnknown DomainSource = ""
	DomainSourceProxy   DomainSource = "proxy"
	DomainSourceFakeIP  DomainSource = "fakeip"
)

type RoutingContext struct {
	Destination  netip.AddrPort
	Transport    string
	Domain       string
	DomainStatus DomainStatus
	DomainSource DomainSource
}

type RoutingDecision struct {
	Action         OutboundAction
	RuleID         string
	RuleIndex      int
	Reason         string
	UsedDefault    bool
	ProfileVersion uint64
	DomainStatus   DomainStatus
}

type Router interface {
	Decide(RoutingContext) RoutingDecision
}

type rule struct {
	prefix netip.Prefix
	action OutboundAction
}

type CIDRRouter struct {
	rules []rule
}

// ParseRules accepts an ordered comma-separated list such as BLOCK=192.0.2.0/24,DIRECT=2001:db8::1/128.
func ParseRules(config string) (CIDRRouter, error) {
	var router CIDRRouter
	if strings.TrimSpace(config) == "" {
		return router, nil
	}
	for i, entry := range strings.Split(config, ",") {
		action, cidr, ok := strings.Cut(strings.TrimSpace(entry), "=")
		prefix, err := netip.ParsePrefix(cidr)
		a := OutboundAction(action)
		if !ok || err != nil || prefix.Addr().Is4In6() || (a != VPN && a != Direct && a != Block) {
			return CIDRRouter{}, fmt.Errorf("invalid routing rule %d", i+1)
		}
		router.rules = append(router.rules, rule{prefix.Masked(), a})
	}
	return router, nil
}

func (r CIDRRouter) Decide(flow RoutingContext) RoutingDecision {
	for i, rule := range r.rules {
		if rule.prefix.Contains(flow.Destination.Addr().Unmap()) {
			return RoutingDecision{Action: rule.action, RuleIndex: i, Reason: rule.prefix.String()}
		}
	}
	return RoutingDecision{Action: VPN, RuleIndex: -1, Reason: "default", UsedDefault: true}
}

type DialFunc func(context.Context, string, string) (net.Conn, error)

type Dispatcher struct {
	Router            Router
	VPN               DialFunc
	Direct            DialFunc
	PreserveTunnelDNS bool
}

var ErrBlocked = errors.New("outbound blocked")

func (d Dispatcher) Dial(ctx context.Context, flow RoutingContext) (net.Conn, error) {
	if !flow.Destination.IsValid() || flow.Destination.Port() == 0 {
		return nil, ErrBlocked
	}
	decision := RoutingDecision{Action: VPN, RuleIndex: -1, Reason: "disabled", UsedDefault: true}
	if d.Router != nil {
		decision = d.Router.Decide(flow)
	}
	return d.dialDecision(ctx, flow, decision)
}

// DialPinned uses the final decision for the corresponding, already checked destination.
func (d Dispatcher) DialPinned(ctx context.Context, pin PinnedRoute) (net.Conn, error) {
	d.PreserveTunnelDNS = false
	return d.dialDecision(ctx, pin.flow, pin.Decision())
}

func (d Dispatcher) dialDecision(ctx context.Context, flow RoutingContext, decision RoutingDecision) (net.Conn, error) {
	dial := d.VPN
	switch decision.Action {
	case VPN:
	case Direct:
		// The existing DNS TUN wrapper enforces Split DNS and foreign DNS policy.
		if !d.PreserveTunnelDNS || flow.Destination.Port() != 53 {
			dial = d.Direct
		}
	default:
		return nil, ErrBlocked
	}
	if dial == nil {
		return nil, ErrBlocked
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return dial(ctx, flow.Transport, flow.Destination.String())
}
