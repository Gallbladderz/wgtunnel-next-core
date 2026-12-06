//go:build linux

package fakeip

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/routing"
)

func stableDNS(tb testing.TB, table *Table, server string, generation func() uint64, cache int) *Resolver {
	cfg := dnsConfig(server)
	cfg.NetworkGeneration = generation
	cfg.Limits.MaxCache = cache
	return makeResolver(tb, table, cfg)
}

func testA(tb testing.TB, r *Resolver, domain string) netip.Addr {
	tb.Helper()
	a := answerUDP(tb, r, new(dns.Msg).SetQuestion(dns.Fqdn(domain), dns.TypeA))
	if a.Rcode != dns.RcodeSuccess || len(a.Answer) != 1 {
		tb.Fatalf("unexpected A result: %v", a)
	}
	ip, _ := netip.AddrFromSlice(a.Answer[0].(*dns.A).A)
	return ip.Unmap()
}

func testDualUpstream(tb testing.TB, ttl uint32, lastOctet func() byte) string {
	return upstream(tb, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: ttl}
		if h.Rrtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(203, 0, 113, lastOctet())}}
		} else {
			m.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8:1::7")}}
		}
		_ = w.WriteMsg(m)
	})
}

func TestStableDNSAndPinnedPolicy(t *testing.T) {
	root := t.TempDir()
	cfg := recoveryConfig()
	now := time.Unix(1, 0)
	cfg.Clock = func() time.Time { return now }
	var real, lookups, network atomic.Uint64
	real.Store(7)
	server := testDualUpstream(t, 2, func() byte { lookups.Add(1); return byte(real.Load()) })
	table := stableTable(t, root, cfg, true, stateFS{})
	r := stableDNS(t, table, server, network.Load, 1)
	engine := routing.NewEngine()
	setPolicy := func(action routing.OutboundAction) {
		t.Helper()
		_, err := engine.Update(routing.RoutingProfile{ID: "test", DefaultAction: action, UnknownDomainPolicy: routing.UnknownDomainContinue},
			nil, routing.DefaultCompileLimits())
		if err != nil {
			t.Fatal(err)
		}
	}
	setPolicy(routing.VPN)
	newPlanner := func(resolver *Resolver) *Planner {
		t.Helper()
		p, err := NewPlanner(resolver, engine, AddressPolicy{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	planner := newPlanner(r)
	fake := testA(t, r, "owned.test")
	if repeat := testA(t, r, "OWNED.test"); repeat != fake || lookups.Load() != 1 {
		t.Fatal(repeat, lookups.Load())
	}
	dst := routing.RoutingContext{Transport: "tcp", Destination: netip.AddrPortFrom(fake, 443)}
	pin := func(planner *Planner, action routing.OutboundAction, address string) *Flow {
		t.Helper()
		f, err := planner.Pin(t.Context(), dst)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(f.Close)
		candidate := f.Candidates()[0]
		if candidate.Decision.Action != action || candidate.Context.Destination.Addr().String() != address || candidate.Dialable != (action != routing.Block) {
			t.Fatal(candidate)
		}
		return f
	}
	oldFlow := pin(planner, routing.VPN, "203.0.113.7")
	testA(t, r, "evict.test")
	real.Store(8)
	if renewed := testA(t, r, "owned.test"); renewed != fake || lookups.Load() != 3 {
		t.Fatal(renewed, lookups.Load())
	}
	setPolicy(routing.Direct)
	direct := pin(planner, routing.Direct, "203.0.113.8")
	if was := oldFlow.Candidates()[0]; was.Context.Destination.Addr().String() != "203.0.113.7" || was.Decision.Action != routing.VPN {
		t.Fatal(was)
	}
	now = now.Add(3 * time.Second)
	if _, err := planner.Pin(t.Context(), dst); !errors.Is(err, routing.ErrBlocked) || !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	real.Store(9)
	network.Add(1)
	setPolicy(routing.Block)
	if renewed := testA(t, r, "owned.test"); renewed != fake || !direct.obsolete() {
		t.Fatal(renewed)
	}
	blocked := pin(planner, routing.Block, "203.0.113.9")
	if _, err := blocked.Dial(t.Context(), routing.Dispatcher{}); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal(err)
	}
	for _, f := range []*Flow{oldFlow, direct, blocked} {
		f.Close()
	}
	path := table.ledger.catalogPath()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	_ = table.Close()
	data, err := os.ReadFile(path)
	if err != nil || len(data) != catalogHeaderSize+2*catalogRecordSize {
		t.Fatal(len(data), err)
	}
	for _, value := range []string{"owned.test", "203.0.113.7", "203.0.113.8", "203.0.113.9", string([]byte{203, 0, 113, 7})} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("catalog contains runtime data")
		}
	}
	table = stableTable(t, root, cfg, false, stateFS{})
	r = stableDNS(t, table, server, network.Load, 1)
	planner = newPlanner(r)
	if _, err := planner.Pin(t.Context(), dst); !errors.Is(err, routing.ErrBlocked) || !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	if fresh := testA(t, r, "owned.test"); fresh != fake {
		t.Fatal(fresh)
	}
	pin(planner, routing.Block, "203.0.113.9")
}

func TestStableDNSExhaustionBothFamilies(t *testing.T) {
	for _, family := range []uint16{dns.TypeA, dns.TypeAAAA} {
		t.Run(fmt.Sprint(family), func(t *testing.T) {
			root := t.TempDir()
			cfg := recoveryConfig()
			if family == dns.TypeA {
				cfg.Pools.IPv4 = netip.MustParsePrefix("198.18.1.0/30")
			} else {
				cfg.Pools.IPv6 = netip.MustParsePrefix("fd92:47d5:2c3a:5::/126")
			}
			server := testDualUpstream(t, 60, func() byte { return 7 })
			table := stableTable(t, root, cfg, true, stateFS{})
			r := stableDNS(t, table, server, nil, 1)
			ask := func(name string, qtype uint16) *dns.Msg {
				return answerUDP(t, r, new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype))
			}
			first := ask("known.test", family)
			if len(first.Answer) != 1 || first.Rcode != dns.RcodeSuccess {
				t.Fatal(first)
			}
			ip := testAllocation(t, table, "known.test", family == dns.TypeAAAA).IP
			ref, err := table.acquire(ip)
			if err != nil {
				t.Fatal(err)
			}
			stats := func() FamilyStats {
				s := table.Stats()
				if family == dns.TypeA {
					return s.IPv4
				}
				return s.IPv6
			}
			if s := stats(); s.Remaining != 1 || s.Exhausted || s.ReservedOffsets != 2 {
				t.Fatal(s)
			}
			if s := ask("second.test", family); s.Rcode != dns.RcodeSuccess || !stats().Exhausted {
				t.Fatal(s, stats())
			}
			if rejected := ask("new.test", family); rejected.Rcode != dns.RcodeServerFailure || len(rejected.Answer) != 0 {
				t.Fatal(rejected)
			}
			if got := ask("known.test", family); got.Answer[0].String() != first.Answer[0].String() || table.Stats().References != 1 || table.life.Err() != nil {
				t.Fatal(got, table.Stats())
			}
			other := uint16(dns.TypeAAAA)
			if family == dns.TypeAAAA {
				other = dns.TypeA
			}
			if fresh := ask("new.test", other); len(fresh.Answer) != 1 {
				t.Fatal(fresh)
			}
			ref.release()
			_ = r.Close()
			_ = table.Close()
			table = stableTable(t, root, cfg, false, stateFS{})
			r = stableDNS(t, table, server, nil, 1)
			if got := ask("known.test", family); got.Answer[0].String() != first.Answer[0].String() || stats().Reactivations != 1 || !stats().Exhausted {
				t.Fatal(got, stats())
			}
		})
	}
}

func TestStableDNSWaitsForBindingSync(t *testing.T) {
	written, release := make(chan struct{}), make(chan struct{})
	fs := stateFS{fault: func(_ string, step string) error {
		if step == "sync-append" {
			close(written)
			<-release
		}
		return nil
	}}
	table := stableTable(t, t.TempDir(), recoveryConfig(), true, fs)
	r := stableDNS(t, table, testDualUpstream(t, 60, func() byte { return 7 }), nil, 1)
	query := pack(t, new(dns.Msg).SetQuestion("durable.test.", dns.TypeA))
	type result struct {
		wire []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		wire, err := r.HandleUDP(t.Context(), query, 0)
		done <- result{wire, err}
	}()
	select {
	case <-written:
	case early := <-done:
		close(release)
		t.Fatal("DNS returned before catalog write", early.err)
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("catalog write did not reach sync")
	}
	select {
	case early := <-done:
		close(release)
		t.Fatal("DNS returned before catalog sync", early.err)
	default:
		close(release)
	}
	got := <-done
	var response dns.Msg
	if got.err != nil || response.Unpack(got.wire) != nil || response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatal(got.err, &response)
	}
}

func TestStableVsLegacyFullPool(t *testing.T) {
	for _, stable := range []bool{false, true} {
		t.Run(fmt.Sprintf("stable=%v", stable), func(t *testing.T) {
			root := t.TempDir()
			cfg := recoveryConfig()
			cfg.Pools.IPv4 = netip.MustParsePrefix("198.18.1.0/30")
			server := testDualUpstream(t, 60, func() byte { return 7 })
			open := func(initialize bool) (*Table, *Resolver) {
				t.Helper()
				table, err := openTable(cfg, func(pools [2]pool) (*ledger, error) {
					return openNamespaceLedgerVersion(root, pools, initialize, stateFS{}, stable)
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = table.Close() })
				return table, stableDNS(t, table, server, nil, 1)
			}
			table, resolver := open(true)
			first := testA(t, resolver, "first.test")
			testA(t, resolver, "second.test")
			ask := func(name string, qtype uint16, rcode int, records int) {
				t.Helper()
				response := answerUDP(t, resolver, new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype))
				if response.Rcode != rcode || len(response.Answer) != records {
					t.Fatal(response)
				}
			}
			ask("new.test", dns.TypeA, dns.RcodeServerFailure, 0)
			_ = resolver.Close()
			_ = table.Close()
			table, resolver = open(false)
			ask("new.test", dns.TypeA, dns.RcodeServerFailure, 0)
			ask("new.test", dns.TypeAAAA, dns.RcodeSuccess, 1)
			if stable {
				if fresh := testA(t, resolver, "first.test"); fresh != first {
					t.Fatal(fresh, first)
				}
			} else {
				ask("first.test", dns.TypeA, dns.RcodeServerFailure, 0)
			}
			if s := table.Stats().IPv4; s.ReservedOffsets != 2 || s.Remaining != 0 {
				t.Fatal(s)
			}
			t.Logf("exhausted IPv4: new SERVFAIL, known survives restart=%t, new IPv6 works", stable)
		})
	}
}
