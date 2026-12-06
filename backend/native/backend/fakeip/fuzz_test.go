//go:build linux

package fakeip

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	tundns "github.com/wgtunnel/backend/tunwrap/dns"
)

func FuzzDNSHandling(f *testing.F) {
	table, _ := makeTable(f, TableConfig{Pools: testPools(), MaxMappings: 512})
	local := new(localFixture)
	r := makeResolver(f, table, DNSConfig{
		Tunnel:   &tundns.TunnelDNSConfig{DefaultTransport: "local", FakeDNS: virtualDNS4.String()},
		Underlay: local, AllowUnderlay: func() bool { return true },
	})
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeCNAME} {
		message := new(dns.Msg).SetQuestion("seed.test.", kind)
		message.SetEdns0(1232, true)
		f.Add(pack(f, message))
	}
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		wire, err := r.HandleUDP(context.Background(), data, 0)
		if err != nil {
			return
		}
		if len(wire) > 1232 {
			t.Fatal("UDP payload exceeded cap")
		}
		reply := new(dns.Msg)
		if err := reply.Unpack(wire); err != nil || !reply.Response || reply.AuthenticatedData {
			t.Fatalf("invalid client reply: %v", err)
		}
		if opt := reply.IsEdns0(); opt != nil {
			query := new(dns.Msg)
			if query.Unpack(data) != nil || query.IsEdns0() == nil || opt.Do() != query.IsEdns0().Do() {
				t.Fatal("response changed DO")
			}
		}
		if ip := responseIP(reply); ip.IsValid() && !IsSynthetic(ip) {
			t.Fatal("real address in synthetic answer")
		}
	})
}

func FuzzMappingInput(f *testing.F) {
	table, _ := makeTable(f, TableConfig{Pools: testPools(), MaxMappings: 1024})
	f.Add("ExAmple.TEST.", false, int64(60))
	f.Add("BÜCHER.test", true, int64(30))
	f.Add("::ffff:198.18.0.2", false, int64(-1))
	f.Fuzz(func(t *testing.T, domain string, v6 bool, ttl int64) {
		m, err := table.Allocate(domain, v6, time.Duration(ttl)*time.Second)
		if err != nil {
			return
		}
		if !IsSynthetic(m.IP) || m.IP.Is6() != v6 || m.Domain != strings.ToLower(m.Domain) || serviceAddress(m.IP) {
			t.Fatalf("invalid mapping %+v", m)
		}
		second, err := table.Lookup(m.IP)
		if err != nil && !errors.Is(err, ErrUnknown) {
			t.Fatal(err)
		}
		if err == nil && second.Domain != m.Domain {
			t.Fatalf("address rebound: %+v %+v", m, second)
		}
	})
}
