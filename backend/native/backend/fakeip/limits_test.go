//go:build linux

package fakeip

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/routing"
)

func TestDNSLimitsAndClose(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	arrived := make(chan struct{}, 1)
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		select {
		case arrived <- struct{}{}:
		default:
		}
	})
	cfg := dnsConfig(server)
	cfg.Limits = DNSLimits{MaxQueries: 1, MaxTCPClients: 1, MaxTCPQueries: 1, TCPIdle: 50 * time.Millisecond, MaxWire: 512}
	r := makeResolver(t, table, cfg)
	q := pack(t, new(dns.Msg).SetQuestion("hold.test.", dns.TypeA))
	results := make(chan error, 1)
	go func() { _, err := r.HandleUDP(t.Context(), q, 0); results <- err }()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		t.Fatal("upstream not reached")
	}
	if _, err := r.HandleUDP(t.Context(), q, 0); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if _, err := r.HandleUDP(t.Context(), make([]byte, 513), 0); !errors.Is(err, ErrPacket) {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-results; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := r.HandleUDP(t.Context(), q, 0); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}

	r2 := makeResolver(t, table, cfg)
	for _, tc := range []struct {
		name  string
		input []byte
		want  error
	}{
		{"oversize", []byte{2, 1}, ErrPacket},
		{"short body", []byte{0, 14, 1}, io.ErrUnexpectedEOF},
		{"idle", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			done := make(chan error, 1)
			go func() { done <- r2.ServeTCP(t.Context(), server) }()
			if len(tc.input) > 0 {
				_, _ = client.Write(tc.input)
				client.Close()
			}
			err := <-done
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatal(err)
				}
			} else {
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestIPv6PinAndFlowCapacity(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{
			rr(t, "ipv6.test. 50 IN AAAA 2001:db8:20::4"),
			rr(t, "ipv6.test. 50 IN AAAA 2001:db8:20::5"),
			rr(t, "ipv6.test. 50 IN AAAA 64:ff9b::c000:201"),
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})
	cfg := dnsConfig(server)
	cfg.Limits.MaxFlows = 1
	r := makeResolver(t, table, cfg)
	engine := engineFor(t, routing.RoutingProfile{}, nil)
	p, err := NewPlanner(r, engine, AddressPolicy{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("2001:db8:20::5/128")}})
	if err != nil {
		t.Fatal(err)
	}
	reply := answerUDP(t, r, new(dns.Msg).SetQuestion("ipv6.test.", dns.TypeAAAA))
	if !responseIP(reply).Is6() {
		t.Fatal(reply)
	}
	target := routing.RoutingContext{Destination: netip.AddrPortFrom(responseIP(reply), 443), Transport: "udp"}
	flow, err := p.Pin(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if c := flow.Candidates(); len(c) != 2 || c[0].Dialable || !c[1].Dialable || c[1].Decision.Action != routing.VPN {
		t.Fatal(c)
	}
	if _, err := p.Pin(t.Context(), target); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	flow.Close()
	again, err := p.Pin(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func TestDNSRejectsUnsafeUpstream(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	for _, addr := range []string{"198.18.0.2:53", "198.18.0.25:53", "[2001:db8::53]:53", "named.example:53"} {
		if _, err := NewResolver(table, dnsConfig(addr)); !errors.Is(err, ErrConfig) {
			t.Fatal(addr, err)
		}
	}
	cfg := dnsConfig("127.0.0.1:53")
	cfg.TunnelDial = nil
	if _, err := NewResolver(table, cfg); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	cfg = dnsConfig("127.0.0.1:53")
	cfg.Tunnel.LocalSuffixes = []string{"lan.test"}
	if _, err := NewResolver(table, cfg); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}
