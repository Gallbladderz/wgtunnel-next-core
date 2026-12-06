package georuntime

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/fakeip"
	"github.com/wgtunnel/backend/routing"
	tundns "github.com/wgtunnel/backend/tunwrap/dns"
)

type State uint32

const (
	Initializing State = iota
	Capturing
	Ready
	Stopping
	Closed
)

type Network struct {
	Handle     int64
	Generation uint64
}

type Paths struct {
	VPN, Direct    routing.DialFunc
	Underlay       transport.Transport
	CurrentNetwork func() Network
	AllowUnderlay  func() bool
}

type StartupTimings struct {
	DAT, Compile, Total time.Duration
}

// Session owns one immutable profile, namespace lock and SOCKS listener.
// The caller owns Android capture, HEV and the VPN netstack.
type Session struct {
	state    atomic.Uint32
	timings  StartupTimings
	once     sync.Once
	network  Network
	paths    Paths
	table    *fakeip.Table
	resolver *fakeip.Resolver
	planner  *fakeip.Planner
	engine   *routing.Engine
	bridge   *routing.Bridge
	foreign  string
}

func Start(ctx context.Context, cfg Config, env Environment, dns *tundns.TunnelDNSConfig, paths Paths, password string) (_ *Session, err error) {
	started := time.Now()
	if paths.VPN == nil || paths.CurrentNetwork == nil {
		return nil, errors.New("missing Geo Routing VPN path or network generation")
	}
	if dns == nil || dns.FakeDNS != service4.String() || dns.FakeDNSV6 != service6.String() {
		return nil, errors.New("Geo Routing requires both virtual DNS addresses")
	}
	s := &Session{network: Network{env.NetworkHandle, env.NetworkGeneration}, paths: paths, engine: routing.NewEngine()}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if s.network != paths.CurrentNetwork() {
		return nil, errors.New("physical network changed before Geo Routing initialization")
	}
	assetsDir := env.AssetsDir
	if cfg.Version == 2 {
		assetsDir = env.ManagedAssetsDir
	}
	if err = s.loadProfile(cfg, assetsDir); err != nil {
		return nil, err
	}
	pools, err := env.pool(cfg)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	s.table, err = fakeip.OpenNamespaceTable(env.StateDir, fakeip.TableConfig{
		Pools: pools, MaxMappings: cfg.Limits.MaxMappings, MaxReferences: cfg.Limits.MaxReferences,
	}, cfg.InitializeLedger)
	if err != nil {
		return nil, err
	}
	s.foreign = strings.ToLower(dns.ForeignDNSPolicy)
	switch s.foreign {
	case "", "redirect", "block", "drop", "allow":
	default:
		return nil, errors.New("invalid foreign DNS policy")
	}
	var underlay transport.Transport
	if cfg.AllowUnderlayDNS && paths.AllowUnderlay != nil {
		underlay = paths.Underlay
	}
	s.resolver, err = fakeip.NewResolver(s.table, fakeip.DNSConfig{
		Tunnel: dns, TunnelDial: s.vpnDNS(env.AllowedIPs),
		Underlay: underlay,
		AllowUnderlay: func() bool {
			return underlay != nil && s.usable() && paths.AllowUnderlay()
		},
		NetworkGeneration: func() uint64 { return paths.CurrentNetwork().Generation },
		Limits: fakeip.DNSLimits{
			MaxFlows: cfg.Limits.MaxFlows, MaxCache: cfg.Limits.MaxCache, MaxQueries: cfg.Limits.MaxQueries,
			MaxTCPClients: cfg.Limits.MaxTCPClients, MaxTCPQueries: cfg.Limits.MaxTCPQueries, MaxWire: cfg.Limits.MaxWire,
		},
	})
	if err != nil {
		return nil, err
	}
	s.planner, err = fakeip.NewPlanner(s.resolver, s.engine, fakeip.AddressPolicy{
		AllowedIPs: env.AllowedIPs, Restricted: env.Conflicts, NAT64: env.NAT64,
		PrivateVPN: cfg.PrivateVPN, PrivateDirect: cfg.PrivateDirect,
	})
	if err != nil {
		return nil, err
	}
	s.bridge, err = routing.StartPolicyBridge(routing.BridgePolicy{
		Dial: s.dial, DialDat: s.dialDat, DNS: s.dnsIngress, DNSUDP: s.resolver.HandleUDP,
		DNSTCP: s.resolver.ServeTCP, Ready: s.usable,
	}, password)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	s.timings.Total = time.Since(started)
	s.state.Store(uint32(Capturing))
	return s, nil
}

func (s *Session) dialDat(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if !s.usable() {
		return nil, net.ErrClosed
	}
	flow, err := s.planner.PinHost(ctx, host, port, publicDatIP)
	if err != nil {
		return nil, err
	}
	return s.dialFlow(ctx, flow, port)
}

func (s *Session) Timings() StartupTimings { return s.timings }

func (s *Session) Port() int                { return s.bridge.Port() }
func (s *Session) State() State             { return State(s.state.Load()) }
func (s *Session) Stats() fakeip.TableStats { return s.table.Stats() }

func (s *Session) Activate() bool {
	return s.network == s.paths.CurrentNetwork() &&
		s.state.CompareAndSwap(uint32(Capturing), uint32(Ready))
}

func (s *Session) usable() bool {
	return s.State() == Ready && s.network == s.paths.CurrentNetwork()
}

func (s *Session) Close() {
	s.once.Do(func() {
		s.state.Store(uint32(Stopping))
		if s.bridge != nil {
			s.bridge.Close()
		}
		if s.resolver != nil {
			_ = s.resolver.Close()
		}
		if s.table != nil {
			_ = s.table.Close()
		}
		s.state.Store(uint32(Closed))
	})
}

func (s *Session) dnsIngress(_ context.Context, flow routing.RoutingContext) bool {
	dst := flow.Destination
	if dst.Port() != 53 {
		return false
	}
	if serviceIP(dst.Addr()) {
		return true
	}
	if s.foreign != "redirect" || fakeip.IsSynthetic(dst.Addr()) {
		return false
	}
	flow.DomainStatus = routing.DomainUnavailable
	return s.engine.Decide(flow).Action != routing.Block
}

func (s *Session) dial(ctx context.Context, original routing.RoutingContext) (net.Conn, error) {
	if !s.usable() {
		return nil, routing.ErrBlocked
	}
	if original.Destination.Port() == 53 && (s.foreign != "allow" || fakeip.IsSynthetic(original.Destination.Addr())) {
		return nil, routing.ErrBlocked
	}
	flow, err := s.planner.Pin(ctx, original)
	if err != nil {
		return nil, err
	}
	return s.dialFlow(ctx, flow, original.Destination.Port())
}

func (s *Session) dialFlow(ctx context.Context, flow *fakeip.Flow, port uint16) (net.Conn, error) {
	dispatcher := routing.Dispatcher{
		VPN: s.guarded(s.paths.VPN),
	}
	if port != 53 && s.paths.Direct != nil {
		dispatcher.Direct = s.guarded(s.paths.Direct)
	}
	out, err := flow.Dial(ctx, dispatcher)
	if err != nil {
		flow.Close()
		return nil, err
	}
	return &flowConn{Conn: out, flow: flow}, nil
}

func (s *Session) guarded(dial routing.DialFunc) routing.DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(address)
		if err != nil || !s.usable() || fakeip.IsSynthetic(dst.Addr()) || serviceIP(dst.Addr()) {
			return nil, routing.ErrBlocked
		}
		return dial(ctx, network, address)
	}
}

func (s *Session) vpnDNS(allowed []netip.Prefix) routing.DialFunc {
	dial := s.guarded(s.paths.VPN)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, routing.ErrBlocked
		}
		for _, prefix := range allowed {
			if prefix.Contains(dst.Addr()) {
				return dial(ctx, network, address)
			}
		}
		return nil, routing.ErrBlocked
	}
}

type flowConn struct {
	net.Conn
	flow *fakeip.Flow
}

func (c *flowConn) Close() error {
	defer c.flow.Close()
	return c.Conn.Close()
}

func (c *flowConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return c.Close()
}

func (s *Session) loadProfile(cfg Config, path string) error {
	started := time.Now()
	assetParsing.Lock()
	defer assetParsing.Unlock()
	assets, err := loadAssets(cfg, path)
	if err != nil {
		return err
	}
	s.timings.DAT = time.Since(started)
	started = time.Now()
	_, err = s.engine.Update(cfg.Profile, assets, compileLimits(cfg.Version))
	s.timings.Compile = time.Since(started)
	return err
}

// RecoveredFakeIP reports successful startup recovery without exposing state data.
func (s *Session) RecoveredFakeIP() bool { return s.table.Recovered() }
