package fakeip

import (
	"container/list"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/dns/transport/doh"
	"github.com/wgtunnel/backend/routing"
	tundns "github.com/wgtunnel/backend/tunwrap/dns"
)

type DNSLimits struct {
	MaxCache, MaxQueries, MaxWire, MaxCNAME, MaxAddresses int
	MaxTCPClients, MaxTCPQueries, MaxFlows, MaxBytes      int
	Timeout, TCPIdle                                      time.Duration
}

type DNSConfig struct {
	Tunnel *tundns.TunnelDNSConfig
	// TunnelDial must use an exclusive VPN path, such as the WG netstack.
	TunnelDial routing.DialFunc
	// Underlay must use the explicitly bound physical Network. The gate must
	// also check whether the active network and Kill Switch permit the exchange.
	Underlay      transport.Transport
	AllowUnderlay func() bool
	// An increment on network replacement invalidates cache entries and in-flight DNS.
	NetworkGeneration func() uint64
	Limits            DNSLimits
}

type Resolver struct {
	table                   *Table
	engine                  *tundns.Engine
	limits                  DNSLimits
	queries, clients, flows chan struct{}
	cache                   dnsCache
	generation              func() uint64
	allowUnderlay           func() bool
	life                    context.Context
	cancel                  context.CancelFunc
	mu                      sync.Mutex
	work                    sync.WaitGroup
	closeOnce               sync.Once
	closeErr                error
}

func normalizeLimits(l DNSLimits) (DNSLimits, error) {
	setDefault(&l.MaxCache, 512)
	setDefault(&l.MaxQueries, 32)
	setDefault(&l.MaxWire, 16384)
	setDefault(&l.MaxCNAME, 8)
	setDefault(&l.MaxAddresses, 32)
	setDefault(&l.MaxTCPClients, 32)
	setDefault(&l.MaxTCPQueries, 64)
	setDefault(&l.MaxFlows, 256)
	setDefault(&l.MaxBytes, 32<<20)
	if l.Timeout == 0 {
		l.Timeout = 4 * time.Second
	}
	if l.TCPIdle == 0 {
		l.TCPIdle = 10 * time.Second
	}
	if l.MaxCache < -1 || l.MaxCache > 65536 || l.MaxQueries < 1 || l.MaxQueries > 1024 ||
		l.MaxWire < dns.MinMsgSize || l.MaxWire > dns.MaxMsgSize || l.MaxCNAME < 1 || l.MaxCNAME > 32 ||
		l.MaxAddresses < 1 || l.MaxAddresses > 128 || l.MaxTCPClients < 1 || l.MaxTCPClients > 1024 ||
		l.MaxTCPQueries < 1 || l.MaxTCPQueries > 4096 || l.MaxFlows < 1 || l.MaxFlows > 16384 ||
		l.MaxBytes < 1 || l.Timeout <= 0 || l.TCPIdle <= 0 {
		return l, ErrConfig
	}
	cacheBytes := int64(l.MaxCNAME*768+l.MaxAddresses*48+2048) * int64(max(0, l.MaxCache))
	queryBytes := int64(8*dns.MaxMsgSize+4*l.MaxWire+4096) * int64(l.MaxQueries)
	tcpBytes := int64(2*l.MaxWire+4096) * int64(l.MaxTCPClients)
	flowBytes := int64(1024+l.MaxAddresses*384) * int64(l.MaxFlows)
	if cacheBytes+queryBytes+tcpBytes+flowBytes > int64(l.MaxBytes) {
		return l, ErrConfig
	}
	return l, nil
}

func NewResolver(table *Table, cfg DNSConfig) (*Resolver, error) {
	if table == nil || cfg.Tunnel == nil || table.life.Err() != nil {
		return nil, ErrConfig
	}
	l, err := normalizeLimits(cfg.Limits)
	if err != nil {
		return nil, err
	}
	tunnel := *cfg.Tunnel
	if len(tunnel.Upstream) > 16 || len(tunnel.LocalSuffixes) > 4096 {
		return nil, ErrConfig
	}
	for _, endpoint := range tunnel.Upstream {
		if len(endpoint) > 4096 {
			return nil, ErrConfig
		}
	}
	for _, suffix := range tunnel.LocalSuffixes {
		if len(suffix) > 254 {
			return nil, ErrConfig
		}
	}
	tunnel.Upstream = append([]string(nil), tunnel.Upstream...)
	tunnel.LocalSuffixes = append([]string(nil), tunnel.LocalSuffixes...)
	if err := tunnel.Validate(); err != nil {
		return nil, err
	}
	for i, raw := range [2]string{tunnel.FakeDNS, tunnel.FakeDNSV6} {
		if raw == "" {
			continue
		}
		ip, err := netip.ParseAddr(raw)
		_, reserved := table.reserved[ip]
		if err != nil || ip.Is4In6() || (i == 0) != ip.Is4() || !reserved {
			return nil, fmt.Errorf("%w: DNS service address is not reserved", ErrConfig)
		}
	}
	usesLocal := tunnel.DefaultTransport == "local" || len(tunnel.LocalSuffixes) != 0
	if usesLocal && (cfg.Underlay == nil || cfg.AllowUnderlay == nil) {
		return nil, fmt.Errorf("%w: explicit underlay transport and gate required", ErrConfig)
	}
	if tunnel.DefaultTransport != "local" {
		if cfg.TunnelDial == nil {
			return nil, fmt.Errorf("%w: bounded VPN DNS configuration required", ErrConfig)
		}
		for _, raw := range tunnel.Upstream {
			host := raw
			if tunnel.DefaultTransport == "doh" {
				u, err := url.Parse(raw)
				if err != nil || u.Hostname() == "" {
					return nil, ErrConfig
				}
				host = u.Hostname()
			} else if h, _, err := net.SplitHostPort(raw); err == nil {
				host = h
			}
			ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
			if err != nil || !table.usableIP(ip.Unmap()) {
				return nil, fmt.Errorf("%w: VPN DNS endpoint must be a pre-resolved nonsynthetic IP", ErrConfig)
			}
		}
	}
	guarded := func(ctx context.Context, network, address string) (net.Conn, error) {
		ip, err := netip.ParseAddrPort(address)
		if err != nil || ip.Port() == 0 || !table.usableIP(ip.Addr().Unmap()) || cfg.TunnelDial == nil {
			return nil, ErrConfig
		}
		return cfg.TunnelDial(ctx, network, ip.String())
	}
	allowUnderlay := func() bool {
		return !tunnel.KillSwitchEnabled && cfg.AllowUnderlay != nil && cfg.AllowUnderlay()
	}
	engine, err := tundns.Setup(&tunnel, cfg.Underlay, guarded, 0, func() bool { return !allowUnderlay() })
	if err != nil {
		return nil, err
	}
	if t, ok := engine.GetTransport("doh"); ok {
		t.(*doh.Transport).RejectRedirects = true
	}
	gen := cfg.NetworkGeneration
	if gen == nil {
		gen = func() uint64 { return 0 }
	}
	life, cancel := context.WithCancel(table.life)
	r := &Resolver{
		table: table, engine: engine, limits: l, life: life, cancel: cancel,
		queries: make(chan struct{}, l.MaxQueries), clients: make(chan struct{}, l.MaxTCPClients), flows: make(chan struct{}, l.MaxFlows),
		generation: gen, cache: dnsCache{items: make(map[cacheKey]*list.Element)},
		allowUnderlay: allowUnderlay,
	}
	return r, nil
}

func (r *Resolver) begin(parent context.Context, slots chan struct{}) (context.Context, func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.life.Err() != nil {
		return nil, nil, ErrClosed
	}
	if err := parent.Err(); err != nil {
		return nil, nil, err
	}
	select {
	case slots <- struct{}{}:
	default:
		return nil, nil, ErrBusy
	}
	r.work.Add(1)
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(r.life, cancel)
	return ctx, func() {
		stop()
		cancel()
		<-slots
		r.work.Done()
	}, nil
}

func (r *Resolver) Close() error {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.cancel()
		r.mu.Unlock()
		r.work.Wait()
		r.cache.clear()
		r.closeErr = r.engine.Close()
	})
	return r.closeErr
}

func (r *Resolver) resolve(parent context.Context, canonical string, qtype uint16) (records, error) {
	return r.resolveChecked(parent, canonical, qtype, nil)
}

func (r *Resolver) resolveChecked(parent context.Context, canonical string, qtype uint16, validate func(netip.Addr) bool) (records, error) {
	ctx, cancel := context.WithTimeout(parent, r.limits.Timeout)
	defer cancel()
	ctx = transport.WithExchangeOptions(ctx, transport.ExchangeOptions{SuppressLogging: true, RawOnly: true})
	name := dns.Fqdn(canonical)
	msg := new(dns.Msg).SetQuestion(name, qtype)
	selected, err := r.engine.Select(msg.Question[0])
	if err != nil {
		return records{}, errResolve
	}
	if selected.Underlay && !r.allowUnderlay() {
		return records{}, errResolve
	}
	key := cacheKey{name: canonical, qtype: qtype, upstream: selected.Tag, network: r.generation()}
	cacheLimit := r.limits.MaxCache
	if selected.DisableCache || selected.Underlay || validate != nil {
		cacheLimit = 0
	}
	if cacheLimit > 0 {
		if cached, ok := r.cache.get(key, r.table.clock()); ok && r.generation() == key.network && ctx.Err() == nil {
			return cached, nil
		}
	}

	out := records{ttl: 60}
	seen := map[string]bool{name: true}
	for {
		if err := ctx.Err(); err != nil {
			return records{}, err
		}
		if r.generation() != key.network || (selected.Underlay && !r.allowUnderlay()) {
			return records{}, errResolve
		}
		response, err := selected.Transport.Exchange(ctx, msg)
		if ctx.Err() != nil {
			return records{}, ctx.Err()
		}
		if err != nil {
			return records{}, errResolve
		}
		if !transport.MatchesResponse(msg, response) || response.Truncated || response.Len() > r.limits.MaxWire {
			return records{}, errResponse
		}
		next, follow, err := r.readRecords(msg.Question[0], response, &out, name, seen, validate)
		if err != nil {
			return records{}, err
		}
		if !follow {
			break
		}
		name = next
		msg = new(dns.Msg).SetQuestion(name, qtype)
	}
	if r.generation() != key.network || (selected.Underlay && !r.allowUnderlay()) {
		return records{}, errResolve
	}
	if cacheLimit > 0 && (out.rcode == dns.RcodeSuccess || out.rcode == dns.RcodeNameError) {
		r.cache.put(key, out, cacheLimit, r.table.clock())
	}
	return out, nil
}
