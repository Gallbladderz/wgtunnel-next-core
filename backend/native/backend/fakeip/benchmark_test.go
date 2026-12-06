//go:build linux

package fakeip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/routing"
)

func BenchmarkFakeIPAllocation(b *testing.B) {
	now := time.Unix(100, 0)
	table, _ := makeTable(b, TableConfig{Pools: testPools(), Clock: func() time.Time { return now }})
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		i++
		now = now.Add(time.Second)
		if _, err := table.Allocate("d"+strconv.Itoa(i)+".test", true, time.Second); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFakeIPLookup(b *testing.B) {
	table, _ := makeTable(b, TableConfig{Pools: testPools()})
	m, err := table.Allocate("bench.test", false, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("ExistingDomain", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := table.Allocate(m.Domain, false, time.Hour); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Reverse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := table.Lookup(m.IP); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ConcurrentReverse", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, err := table.Lookup(m.IP); err != nil {
					b.Error(err)
				}
			}
		})
	})
	b.Run("RoutingContext", func(b *testing.B) {
		b.ReportAllocs()
		ip := netip.MustParseAddr("203.0.113.7")
		var result routing.RoutingContext
		for b.Loop() {
			mapping, err := table.Lookup(m.IP)
			if err != nil {
				b.Fatal(err)
			}
			result = routing.RoutingContext{Destination: netip.AddrPortFrom(ip, 443), Transport: "tcp",
				Domain: mapping.Domain, DomainStatus: routing.DomainAvailable, DomainSource: routing.DomainSourceFakeIP}
		}
		runtime.KeepAlive(result)
	})
}

func BenchmarkFakeIPDNSAndRouting(b *testing.B) {
	server := upstream(b, func(w dns.ResponseWriter, q *dns.Msg) {
		out := new(dns.Msg).SetReply(q)
		out.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(203, 0, 113, 7)}}
		if err := w.WriteMsg(out); err != nil {
			b.Error(err)
		}
	})
	table, _ := makeTable(b, TableConfig{Pools: testPools()})
	cfg := dnsConfig(server)
	r := makeResolver(b, table, cfg)
	q := new(dns.Msg).SetQuestion("bench.test.", dns.TypeA)
	reply := answerUDP(b, r, q)
	target := routing.RoutingContext{Destination: netip.AddrPortFrom(responseIP(reply), 443), Transport: "tcp"}
	ctx := context.Background()
	b.Run("CacheHit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.resolve(ctx, "bench.test", dns.TypeA); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("CacheMissLoopback", func(b *testing.B) {
		cfg.Limits.MaxCache = -1
		miss := makeResolver(b, table, cfg)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := miss.resolve(ctx, "bench.test", dns.TypeA); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("FlowPin", func(b *testing.B) {
		engine := engineFor(b, routing.RoutingProfile{Rules: []routing.RoutingRule{
			enabled(routing.RuleFull, "bench.test", routing.VPN),
			enabled(routing.RuleCIDR, "203.0.113.0/24", routing.Direct),
		}}, nil)
		p, err := NewPlanner(r, engine, AddressPolicy{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			flow, err := p.Pin(ctx, target)
			if err != nil {
				b.Fatal(err)
			}
			if flow.candidates[0].pin.Decision().Action != routing.VPN {
				b.Fatal("unexpected action")
			}
			flow.Close()
		}
	})
}

func TestMappingMemory(t *testing.T) {
	value := os.Getenv("FAKEIP_MEMORY_MAPPINGS")
	if value == "" {
		t.Skip("set FAKEIP_MEMORY_MAPPINGS for isolated memory measurement")
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 100000 {
		t.Fatal("invalid mapping count")
	}
	table, _ := makeTable(t, TableConfig{Pools: testPools(), MaxMappings: n, MaxBytes: 96 << 20})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	for i := range n {
		if _, err := table.Allocate(fmt.Sprintf("load-%06d.test", i), i%2 == 0, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if _, err := table.Allocate("exhausted.test", false, time.Minute); !errors.Is(err, ErrExhausted) {
		t.Fatal(err)
	}
	t.Logf("mappings=%d fill=%s retained_heap_delta=%d heap_alloc=%d exhausted=true",
		n, elapsed, int64(after.HeapAlloc)-int64(before.HeapAlloc), after.HeapAlloc)
}
