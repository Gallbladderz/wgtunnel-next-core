//go:build linux

package fakeip

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/geodata"
	"github.com/wgtunnel/backend/routing"
)

func enabled(kind routing.RuleType, value string, action routing.OutboundAction) routing.RoutingRule {
	return routing.RoutingRule{ID: string(kind) + ":" + value, Type: kind, Value: value, Enabled: true, Action: action}
}

func engineFor(t testing.TB, profile routing.RoutingProfile, assets routing.AssetResolver) *routing.Engine {
	t.Helper()
	if profile.ID == "" {
		profile.ID = "lab"
	}
	engine := routing.NewEngine()
	if _, err := engine.Update(profile, assets, routing.CompileLimits{}); err != nil {
		t.Fatal(err)
	}
	return engine
}

func fixtureField(n byte, body []byte) []byte {
	out := binary.AppendUvarint([]byte{n*8 + 2}, uint64(len(body)))
	return append(out, body...)
}

func labAssets(t *testing.T) routing.StaticAssets {
	t.Helper()
	// Tiny DAT fixtures encode 127.0.0.1/32 and exact names with the same shared IP.
	cidr := append(fixtureField(1, []byte{127, 0, 0, 1}), 16, 32)
	geoip := fixtureField(1, append(fixtureField(1, []byte("loop")), fixtureField(2, cidr)...))
	ip, err := geodata.ReadGeoIP(bytes.NewReader(geoip), geodata.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var geosite []byte
	for _, name := range []string{"youtube", "example", "blocked"} {
		entry := fixtureField(1, []byte(name))
		full := append([]byte{8, 3}, fixtureField(2, []byte(name+".test"))...)
		entry = append(entry, fixtureField(2, full)...)
		geosite = append(geosite, fixtureField(1, entry)...)
	}
	site, err := geodata.ReadGeoSite(bytes.NewReader(geosite), geodata.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return routing.StaticAssets{
		GeoIP:   map[string]*geodata.GeoIPDB{"default": ip},
		GeoSite: map[string]*geodata.GeoSiteDB{"default": site},
	}
}

func echo(t *testing.T, network string) uint16 {
	t.Helper()
	done := make(chan struct{})
	if network == "udp" {
		listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer close(done)
			buf := make([]byte, 128)
			for {
				n, from, err := listener.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, _ = listener.WriteToUDP(buf[:n], from)
			}
		}()
		t.Cleanup(func() { listener.Close(); <-done })
		return uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.Copy(conn, conn)
			conn.Close()
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

func ingress(t *testing.T, r *Resolver) (string, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		tcp.Close()
		cancel()
		t.Fatal(err)
	}
	doneTCP, doneUDP := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { cancel(); tcp.Close(); udp.Close(); <-doneTCP; <-doneUDP })
	go func() {
		defer close(doneTCP)
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			if err := r.ServeTCP(ctx, c); err != nil && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}
	}()
	go func() {
		defer close(doneUDP)
		packet := make([]byte, 1232)
		for {
			n, addr, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			response, err := r.HandleUDP(ctx, packet[:n], len(packet))
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
				continue
			}
			_, _ = udp.WriteTo(response, addr)
		}
	}()
	return tcp.Addr().String(), udp.LocalAddr().String()
}

func TestIntegrationDNSFakeIPRoutingEcho(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Name
		a := new(dns.Msg).SetReply(q)
		if name == "youtube.test." {
			a.Answer = append(a.Answer, rr(t, "youtube.test. 50 IN CNAME cdn.test."))
			name = "cdn.test."
		}
		a.Answer = append(a.Answer, rr(t, name+" 50 IN A 127.0.0.1"))
		if err := w.WriteMsg(a); err != nil {
			t.Error(err)
		}
	})
	r := makeResolver(t, table, dnsConfig(server))
	tcpDNS, udpDNS := ingress(t, r)
	profile := routing.RoutingProfile{ID: "lab", Rules: []routing.RoutingRule{
		enabled(routing.RuleGeoSite, "youtube", routing.VPN),
		enabled(routing.RuleGeoSite, "example", routing.Direct),
		enabled(routing.RuleGeoSite, "blocked", routing.Block),
		enabled(routing.RuleGeoIP, "loop", routing.Block),
	}}
	assets := labAssets(t)
	engine := engineFor(t, profile, assets)
	allowed := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	p, err := NewPlanner(r, engine, AddressPolicy{AllowedIPs: allowed, PrivateVPN: allowed, PrivateDirect: allowed})
	if err != nil {
		t.Fatal(err)
	}
	var dials []routing.OutboundAction
	dial := func(action routing.OutboundAction) routing.DialFunc {
		return func(ctx context.Context, network, dst string) (net.Conn, error) {
			dials = append(dials, action)
			if built, err := netip.ParseAddrPort(dst); err != nil || built.Addr().String() != "127.0.0.1" {
				t.Errorf("unexpected target %s", dst)
				return nil, errors.New("invalid egress")
			}
			return (&net.Dialer{}).DialContext(ctx, network, dst)
		}
	}
	dispatch := routing.Dispatcher{VPN: dial(routing.VPN), Direct: dial(routing.Direct)}
	addresses := make(map[string]netip.Addr)
	for _, tc := range []struct {
		name, protocol, dnsAddr string
		action                  routing.OutboundAction
		port                    uint16
	}{
		{"youtube.test", "tcp", tcpDNS, routing.VPN, echo(t, "tcp")},
		{"example.test", "udp", udpDNS, routing.Direct, echo(t, "udp")},
		{"blocked.test", "udp", udpDNS, routing.Block, 54321},
	} {
		client := dns.Client{Net: tc.protocol, Timeout: 2 * time.Second}
		req := new(dns.Msg).SetQuestion(dns.Fqdn(tc.name), dns.TypeA)
		resp, _, err := client.Exchange(req, tc.dnsAddr)
		if err != nil {
			t.Fatal(err)
		}
		synthetic := responseIP(resp)
		if !IsSynthetic(synthetic) {
			t.Fatal(resp)
		}
		addresses[tc.name] = synthetic
		original := routing.RoutingContext{Destination: netip.AddrPortFrom(synthetic, tc.port), Transport: tc.protocol}
		flow, err := p.Pin(context.Background(), original)
		if err != nil {
			t.Fatal(err)
		}
		defer flow.Close()
		got := flow.Candidates()[0]
		mapping, ok := flow.Mapping()
		if !ok || mapping.Domain != tc.name || flow.Synthetic() != original.Destination || flow.Original() != original.Destination ||
			got.Decision.Action != tc.action || got.Context.Domain != tc.name || got.Context.DomainSource != routing.DomainSourceFakeIP ||
			got.Decision.DomainStatus != routing.DomainAvailable || got.Decision.ProfileVersion != 1 ||
			got.Context.Destination.Addr().String() != "127.0.0.1" {
			t.Fatalf("mapping %+v, candidate %+v", mapping, got)
		}
		conn, err := flow.Dial(context.Background(), dispatch)
		if tc.action == routing.Block {
			if !errors.Is(err, routing.ErrBlocked) || conn != nil {
				t.Fatal(err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		want := []byte("local echo")
		_, err = conn.Write(want)
		gotEcho := make([]byte, len(want))
		if err == nil {
			_, err = io.ReadFull(conn, gotEcho)
		}
		conn.Close()
		if err != nil || !bytes.Equal(want, gotEcho) {
			t.Fatalf("%q %v", gotEcho, err)
		}
	}
	if addresses["youtube.test"] == addresses["example.test"] || !reflect.DeepEqual(dials, []routing.OutboundAction{routing.VPN, routing.Direct}) {
		t.Fatalf("mappings %v; dials %v", addresses, dials)
	}
	// The same destination now matches GeoIP before Geosite on a new profile.
	profile.Rules = append([]routing.RoutingRule{profile.Rules[3]}, profile.Rules[:3]...)
	if _, err := engine.Update(profile, assets, routing.CompileLimits{}); err != nil {
		t.Fatal(err)
	}
	flow, err := p.Pin(context.Background(), routing.RoutingContext{Destination: netip.AddrPortFrom(addresses["youtube.test"], 443), Transport: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if d := flow.Candidates()[0].Decision; d.Action != routing.Block || d.ProfileVersion != 2 || d.RuleIndex != 0 {
		t.Fatal(d)
	}
}

func TestFlowRebindRetryAndReplacement(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	var rebinding atomic.Bool
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		out := new(dns.Msg).SetReply(q)
		ips := []string{"203.0.113.1", "203.0.113.2", "203.0.114.1", "203.0.113.3"}
		if rebinding.Load() {
			ips = []string{"127.0.0.1", "192.168.10.8", "198.18.25.4"}
		}
		for _, ip := range ips {
			out.Answer = append(out.Answer, rr(t, "rebind.test. 0 IN A "+ip))
		}
		if err := w.WriteMsg(out); err != nil {
			t.Error(err)
		}
	})
	r := makeResolver(t, table, dnsConfig(server))
	engine := engineFor(t, routing.RoutingProfile{Rules: []routing.RoutingRule{
		enabled(routing.RuleCIDR, "203.0.113.2/32", routing.Direct),
	}}, nil)
	p, err := NewPlanner(r, engine, AddressPolicy{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	a := answerUDP(t, r, new(dns.Msg).SetQuestion("rebind.test.", dns.TypeA))
	ctx := context.Background()
	flowctx := routing.RoutingContext{Destination: netip.AddrPortFrom(responseIP(a), 443), Transport: "tcp"}
	f, err := p.Pin(ctx, flowctx)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	candidates := f.Candidates()
	if len(candidates) != 4 || !candidates[0].Dialable || candidates[1].Dialable || candidates[2].Dialable || !candidates[3].Dialable {
		t.Fatal(candidates)
	}
	if _, err := engine.Update(routing.RoutingProfile{ID: "replacement", DefaultAction: routing.Direct}, nil, routing.CompileLimits{}); err != nil {
		t.Fatal(err)
	}
	rebinding.Store(true)
	var attempts []string
	vpnFail := errors.New("simulated VPN peer failure")
	dispatch := routing.Dispatcher{
		VPN: func(_ context.Context, _, dst string) (net.Conn, error) {
			attempts = append(attempts, dst)
			return nil, vpnFail
		},
		Direct: func(_ context.Context, _, dst string) (net.Conn, error) {
			t.Errorf("unexpected DIRECT to %s", dst)
			return nil, routing.ErrBlocked
		},
	}
	if _, err := f.Dial(ctx, dispatch); !errors.Is(err, vpnFail) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(attempts, []string{"203.0.113.1:443", "203.0.113.3:443"}) {
		t.Fatal(attempts)
	}
	other, err := p.Pin(ctx, flowctx)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if got := other.Candidates(); len(got) != 2 || got[0].Decision.ProfileVersion != 2 || got[0].Dialable || got[1].Dialable {
		t.Fatal(got)
	}
	if _, err := other.Dial(ctx, dispatch); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal(err)
	}
}

func TestDATFlowPinsCheckedCandidates(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	var rebound atomic.Bool
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		out := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		if q.Question[0].Qtype == dns.TypeA {
			out.Answer = append(out.Answer, rr(t, name+" 60 IN A 8.8.8.8"))
			if name == "mixed.test." {
				out.Answer = append(out.Answer, rr(t, name+" 60 IN A 198.18.11.1"))
			}
		} else if rebound.Load() {
			out.Answer = append(out.Answer, rr(t, name+" 60 IN AAAA ::1"))
		}
		_ = w.WriteMsg(out)
	})
	resolver := makeResolver(t, table, dnsConfig(server))
	engine := engineFor(t, routing.RoutingProfile{Rules: []routing.RoutingRule{
		enabled(routing.RuleFull, "direct.test", routing.Direct),
		enabled(routing.RuleFull, "blocked.test", routing.Block),
	}}, nil)
	planner, err := NewPlanner(resolver, engine, AddressPolicy{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	if err != nil {
		t.Fatal(err)
	}
	validate := func(ip netip.Addr) bool { return ip == netip.MustParseAddr("8.8.8.8") }
	ctx := context.Background()
	for _, host := range []string{"mixed.test", "127.0.0.1"} {
		if flow, err := planner.PinHost(ctx, host, 443, validate); !errors.Is(err, routing.ErrBlocked) {
			if flow != nil {
				flow.Close()
			}
			t.Fatalf("%s: %v", host, err)
		}
	}
	for _, tc := range []struct {
		host string
		want routing.OutboundAction
	}{
		{"vpn.test", routing.VPN},
		{"direct.test", routing.Direct},
		{"blocked.test", routing.Block},
	} {
		flow, err := planner.PinHost(ctx, tc.host, 443, validate)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(flow.Close)
		candidate := flow.Candidates()[0]
		if candidate.Context.Domain != tc.host || candidate.Decision.Action != tc.want {
			t.Fatal(candidate)
		}
		rebound.Store(true)
		dialFailed := errors.New("egress attempt observed")
		dial := func(path routing.OutboundAction) routing.DialFunc {
			return func(_ context.Context, _, dst string) (net.Conn, error) {
				if tc.want != path || dst != "8.8.8.8:443" {
					t.Errorf("unexpected dial via %s to %s", path, dst)
				}
				return nil, dialFailed
			}
		}
		want := error(dialFailed)
		if tc.want == routing.Block {
			want = routing.ErrBlocked
		}
		_, err = flow.Dial(ctx, routing.Dispatcher{VPN: dial(routing.VPN), Direct: dial(routing.Direct)})
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v", tc.host, err)
		}
		flow.Close()
		if flow, err = planner.PinHost(ctx, tc.host, 443, validate); !errors.Is(err, routing.ErrBlocked) {
			if flow != nil {
				flow.Close()
			}
			t.Fatalf("rebound %s: %v", tc.host, err)
		}
		rebound.Store(false)
	}
}

func TestUnknownDomainAndSpecialIP(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(new(dns.Msg).SetReply(q)) })
	r := makeResolver(t, table, dnsConfig(server))
	for _, tc := range []struct {
		policy routing.UnknownDomainPolicy
		action routing.OutboundAction
	}{
		{routing.UnknownDomainVPN, routing.VPN}, {routing.UnknownDomainBlock, routing.Block}, {routing.UnknownDomainContinue, routing.Direct},
	} {
		engine := engineFor(t, routing.RoutingProfile{DefaultAction: routing.Direct, UnknownDomainPolicy: tc.policy,
			Rules: []routing.RoutingRule{enabled(routing.RuleFull, "blocked.test", routing.Block)}}, nil)
		p, err := NewPlanner(r, engine, AddressPolicy{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
		if err != nil {
			t.Fatal(err)
		}
		for _, status := range []routing.DomainStatus{routing.DomainUnavailable, routing.DomainAmbiguous, routing.DomainUntrusted, routing.DomainAvailable} {
			context := routing.RoutingContext{Destination: netip.MustParseAddrPort("[::ffff:203.0.113.7]:443"), Transport: "udp", DomainStatus: status}
			if status != routing.DomainUnavailable {
				context.Domain = "blocked.test"
			}
			f, err := p.Pin(t.Context(), context)
			if err != nil {
				t.Fatal(err)
			}
			c := f.Candidates()[0]
			f.Close()
			if status == routing.DomainAvailable {
				status = routing.DomainUntrusted
			}
			if c.Decision.Action != tc.action || c.Decision.DomainStatus != status || !c.Context.Destination.Addr().Is4() {
				t.Fatal(c)
			}
		}
		for _, ip := range []string{"198.18.1.1", "fd92:47d5:2c3a:5::55", "198.18.0.2"} {
			_, err := p.Pin(t.Context(), routing.RoutingContext{Destination: netip.AddrPortFrom(netip.MustParseAddr(ip), 53), Transport: "tcp"})
			if !errors.Is(err, routing.ErrBlocked) || !errors.Is(err, ErrUnknown) {
				t.Fatal(ip, err)
			}
		}
		for _, address := range []string{"[64:ff9b::c000:201]:443", "[2001:db8::53]:53", "255.255.255.255:53"} {
			f, err := p.Pin(t.Context(), routing.RoutingContext{Destination: netip.MustParseAddrPort(address), Transport: "tcp"})
			if err != nil {
				t.Fatal(err)
			}
			if f.Candidates()[0].Dialable {
				t.Fatal(address)
			}
			f.Close()
		}
	}
}
