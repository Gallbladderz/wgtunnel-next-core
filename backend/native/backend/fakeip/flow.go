package fakeip

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/routing"
	"go4.org/netipx"
)

// AddressPolicy records effective AllowedIPs and local network exceptions
// for this session. A LAN allowance never overrides a routing BLOCK.
type AddressPolicy struct {
	AllowedIPs, Restricted, PrivateVPN, PrivateDirect, NAT64 []netip.Prefix
}

type Planner struct {
	resolver                                              *Resolver
	engine                                                *routing.Engine
	allowed, restricted, privateVPN, privateDirect, nat64 *netipx.IPSet
}

func NewPlanner(resolver *Resolver, engine *routing.Engine, policy AddressPolicy) (*Planner, error) {
	if resolver == nil || engine == nil || engine.ActiveProfile() == nil || resolver.life.Err() != nil {
		return nil, ErrConfig
	}
	p := &Planner{resolver: resolver, engine: engine}
	for _, cfg := range []struct {
		prefixes []netip.Prefix
		set      **netipx.IPSet
	}{
		{policy.AllowedIPs, &p.allowed}, {policy.Restricted, &p.restricted},
		{policy.PrivateVPN, &p.privateVPN}, {policy.PrivateDirect, &p.privateDirect}, {policy.NAT64, &p.nat64},
	} {
		set, err := prefixSet(cfg.prefixes)
		if err != nil {
			return nil, err
		}
		*cfg.set = set
	}
	return p, nil
}

type Candidate struct {
	Context  routing.RoutingContext
	Decision routing.RoutingDecision
	Dialable bool
}

type candidate struct {
	pin      routing.PinnedRoute
	dialable bool
}

// Flow is a plan for one TCP or UDP destination. Close releases its mapping.
// An established connection and its Flow are owned by the caller.
type Flow struct {
	original, synthetic netip.AddrPort
	mapping             *reference
	candidates          []candidate
	life                context.Context
	cancel              context.CancelFunc
	slots               chan struct{}
	closeOnce           sync.Once
	network             uint64
	generation          func() uint64
}

func (f *Flow) Original() netip.AddrPort  { return f.original }
func (f *Flow) Synthetic() netip.AddrPort { return f.synthetic }

func (f *Flow) Mapping() (Mapping, bool) {
	if f.mapping == nil {
		return Mapping{}, false
	}
	return f.mapping.mapping, true
}

func (f *Flow) Candidates() []Candidate {
	out := make([]Candidate, len(f.candidates))
	for i, c := range f.candidates {
		out[i] = Candidate{Context: c.pin.Context(), Decision: c.pin.Decision(), Dialable: c.dialable}
	}
	return out
}

func (f *Flow) Close() {
	f.closeOnce.Do(func() {
		f.cancel()
		if f.mapping != nil {
			f.mapping.release()
		}
		<-f.slots
	})
}

// Pin prepares a plan from one profile snapshot. A peer DNS failure or an
// unknown synthetic address returns an error before any user socket is opened.
func (p *Planner) Pin(ctx context.Context, original routing.RoutingContext) (*Flow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.resolver.life.Err() != nil {
		return nil, ErrClosed
	}
	dst := original.Destination
	if !dst.IsValid() || dst.Port() == 0 || dst.Addr().Zone() != "" ||
		(original.Transport != "tcp" && original.Transport != "udp") {
		return nil, routing.ErrBlocked
	}
	f, err := p.newFlow(dst)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			f.Close()
		}
	}()
	addr := dst.Addr().Unmap()
	profile := p.engine.ActiveProfile()
	table := p.resolver.table
	addresses := []netip.Addr{addr}
	if IsSynthetic(addr) {
		ref, err := table.acquire(addr)
		if err != nil {
			return nil, errors.Join(routing.ErrBlocked, err)
		}
		f.mapping = ref
		qtype := uint16(dns.TypeA)
		if addr.Is6() {
			qtype = dns.TypeAAAA
		}
		ctx, finish, err := p.resolver.begin(ctx, p.resolver.queries)
		if err != nil {
			return nil, err
		}
		resolved, err := p.resolver.resolve(ctx, ref.mapping.Domain, qtype)
		finish()
		if err != nil || len(resolved.addresses) == 0 {
			return nil, errors.Join(routing.ErrBlocked, errResolve, err)
		}
		f.synthetic, addresses = dst, resolved.addresses
		original.Domain, original.DomainStatus, original.DomainSource = ref.mapping.Domain, routing.DomainAvailable, routing.DomainSourceFakeIP
	} else {
		original.DomainSource = routing.DomainSourceUnknown
		if original.DomainStatus != routing.DomainAmbiguous && original.DomainStatus != routing.DomainUntrusted {
			original.DomainStatus = routing.DomainUnavailable
			if original.Domain != "" {
				original.DomainStatus = routing.DomainUntrusted
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.obsolete() {
		return nil, ErrClosed
	}
	p.pinCandidates(f, profile, original, addresses)
	ready = true
	return f, nil
}

func (p *Planner) newFlow(dst netip.AddrPort) (*Flow, error) {
	select {
	case p.resolver.flows <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	life, cancel := context.WithCancel(p.resolver.life)
	return &Flow{
		original: dst, life: life, cancel: cancel, slots: p.resolver.flows,
		network: p.resolver.generation(), generation: p.resolver.generation,
	}, nil
}

// PinHost is for the authenticated in-process DAT transport. The caller owns
// the HTTPS hostname. The resolver checks both families before any egress.
func (p *Planner) PinHost(ctx context.Context, host string, port uint16, validate func(netip.Addr) bool) (*Flow, error) {
	if port == 0 || port == 53 || validate == nil {
		return nil, routing.ErrBlocked
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	original := routing.RoutingContext{Transport: "tcp", DomainStatus: routing.DomainUnavailable}
	addr, parseErr := netip.ParseAddr(host)
	addresses := []netip.Addr{addr.Unmap()}
	if parseErr != nil {
		name, err := routing.NormalizeDomainName(host)
		if err != nil || name == "localhost" || strings.HasSuffix(name, ".localhost") || name == "ipv4only.arpa" {
			return nil, routing.ErrBlocked
		}
		original.Domain, original.DomainStatus, original.DomainSource = name, routing.DomainAvailable, routing.DomainSourceProxy
		addresses = nil
	}
	original.Destination = netip.AddrPortFrom(addr, port)
	f, err := p.newFlow(original.Destination)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			f.Close()
		}
	}()
	profile := p.engine.ActiveProfile()
	if original.Domain != "" {
		query, finish, err := p.resolver.begin(ctx, p.resolver.queries)
		if err != nil {
			return nil, err
		}
		defer finish()
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			resolved, err := p.resolver.resolveChecked(query, original.Domain, qtype, validate)
			if err != nil {
				return nil, err
			}
			if resolved.rcode != dns.RcodeSuccess {
				return nil, errResolve
			}
			addresses = append(addresses, resolved.addresses...)
		}
	}
	if len(addresses) == 0 || f.obsolete() || ctx.Err() != nil {
		return nil, errResolve
	}
	for _, ip := range addresses {
		if !validate(ip) || !p.resolver.table.usableIP(ip) || p.nat64.Contains(ip) {
			return nil, routing.ErrBlocked
		}
	}
	p.pinCandidates(f, profile, original, addresses)
	ready = true
	return f, nil
}

func (p *Planner) pinCandidates(f *Flow, profile *routing.CompiledProfile, original routing.RoutingContext, addresses []netip.Addr) {
	var action routing.OutboundAction
	f.candidates = make([]candidate, 0, len(addresses))
	for i, ip := range addresses {
		flow := original
		flow.Destination = netip.AddrPortFrom(ip, f.original.Port())
		pin := profile.Pin(flow)
		decision := pin.Decision()
		if i == 0 {
			action = decision.Action
		}
		dialable := decision.Action == action && p.resolver.table.usableIP(ip) && p.permits(ip, decision.Action)
		f.candidates = append(f.candidates, candidate{pin: pin, dialable: dialable})
	}
}

var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
	thisNetwork    = netip.MustParsePrefix("0.0.0.0/8")
	reservedV4     = netip.MustParsePrefix("240.0.0.0/4")
	sharedV4       = netip.MustParsePrefix("100.64.0.0/10")
)

func (p *Planner) permits(addr netip.Addr, action routing.OutboundAction) bool {
	if p.nat64.Contains(addr) || standardNAT64(addr) ||
		thisNetwork.Contains(addr) || reservedV4.Contains(addr) || addr.IsLinkLocalUnicast() {
		return false
	}
	local := addr.IsPrivate() || addr.IsLoopback() || sharedV4.Contains(addr) || p.restricted.Contains(addr)
	switch action {
	case routing.VPN:
		return p.allowed.Contains(addr) && (!local || p.privateVPN.Contains(addr))
	case routing.Direct:
		return !local || p.privateDirect.Contains(addr)
	default:
		return false
	}
}

func standardNAT64(addr netip.Addr) bool {
	return nat64WellKnown.Contains(addr) || nat64Local.Contains(addr)
}

func (f *Flow) obsolete() bool { return f.life.Err() != nil || f.generation() != f.network }

// Dial tries checked numeric addresses in DNS answer order, with a single
// timeout and outbound for the entire plan.
func (f *Flow) Dial(parent context.Context, dispatcher routing.Dispatcher) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(f.life, cancel)
	defer stop()
	var last error = routing.ErrBlocked
	for _, c := range f.candidates {
		if f.obsolete() {
			return nil, ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !c.dialable {
			continue
		}
		conn, err := dispatcher.DialPinned(ctx, c.pin)
		if err == nil && conn == nil {
			err = errors.New("fakeip: dialer returned no connection")
		}
		if err == nil && ctx.Err() == nil && !f.obsolete() {
			return conn, nil
		}
		if conn != nil {
			_ = conn.Close()
		}
		last = err
	}
	if f.obsolete() {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, last
}
