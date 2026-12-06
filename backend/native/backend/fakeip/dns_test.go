//go:build linux

package fakeip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
	tundns "github.com/wgtunnel/backend/tunwrap/dns"
)

func upstream(tb testing.TB, handler dns.HandlerFunc) string {
	tb.Helper()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		tb.Fatal(err)
	}
	for _, s := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() {
			if err := s.ActivateAndServe(); err != nil {
				tb.Error(err)
			}
		}()
		<-started
		tb.Cleanup(func() {
			if err := s.Shutdown(); err != nil {
				tb.Error(err)
			}
		})
	}
	return tcp.Addr().String()
}

func dnsConfig(server string) DNSConfig {
	return DNSConfig{
		Tunnel: &tundns.TunnelDNSConfig{
			FakeDNS: virtualDNS4.String(), FakeDNSV6: virtualDNS6.String(),
			DefaultTransport: "plain", Upstream: []string{server},
		},
		TunnelDial: (&net.Dialer{}).DialContext,
	}
}

func makeResolver(tb testing.TB, table *Table, cfg DNSConfig) *Resolver {
	tb.Helper()
	resolver, err := NewResolver(table, cfg)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := resolver.Close(); err != nil {
			tb.Error(err)
		}
	})
	return resolver
}

func rr(tb testing.TB, text string) dns.RR {
	tb.Helper()
	rec, err := dns.NewRR(text)
	if err != nil {
		tb.Fatal(err)
	}
	return rec
}

func pack(tb testing.TB, m *dns.Msg) []byte {
	tb.Helper()
	wire, err := m.Pack()
	if err != nil {
		tb.Fatal(err)
	}
	return wire
}

func answerUDP(tb testing.TB, r *Resolver, q *dns.Msg) *dns.Msg {
	tb.Helper()
	raw, err := r.HandleUDP(context.Background(), pack(tb, q), 0)
	if err != nil {
		tb.Fatal(err)
	}
	reply := new(dns.Msg)
	if err := reply.Unpack(raw); err != nil {
		tb.Fatal(err)
	}
	if reply.Id != q.Id {
		tb.Fatalf("mismatched reply to client: %d != %d", reply.Id, q.Id)
	}
	return reply
}

func TestDNSRecordsAndValidation(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	var fallback atomic.Int32
	longName := strings.Repeat("q", 60)
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		reply.RecursionAvailable = true
		switch q.Question[0].Name {
		case "a.test.":
			reply.AuthenticatedData = true
			reply.Answer = []dns.RR{rr(t, "a.test. 50 IN A 203.0.113.7"), rr(t, "a.test. 40 IN RRSIG A 8 2 50 20300101000000 20200101000000 1 test. AQID")}
			reply.Extra = []dns.RR{rr(t, "a.test. 50 IN AAAA 2001:db8:1::7")}
		case "v6.test.":
			reply.Answer = []dns.RR{rr(t, "v6.test. 30 IN AAAA 2001:db8:1::7")}
		case "alias.test.":
			reply.Answer = []dns.RR{rr(t, "alias.test. 15 IN CNAME cdn.test.")}
		case "cdn.test.":
			reply.Answer = []dns.RR{rr(t, "cdn.test. 49 IN A 203.0.113.7")}
		case "loop.test.":
			reply.Answer = []dns.RR{rr(t, "loop.test. 50 IN CNAME loop2.test.")}
		case "loop2.test.":
			reply.Answer = []dns.RR{rr(t, "loop2.test. 50 IN CNAME loop.test.")}
		case "long.test.":
			name := "long.test."
			for i := range 7 {
				next := fmt.Sprintf("%d-%s.%s.%s.test.", i, longName[:58], longName, longName)
				reply.Answer = append(reply.Answer, rr(t, fmt.Sprintf("%s 30 IN CNAME %s", name, next)))
				name = next
			}
		case "absent.test.", "nodata.test.":
			if q.Question[0].Name == "absent.test." {
				reply.Rcode = dns.RcodeNameError
			}
			reply.Ns = []dns.RR{rr(t, "test. 30 IN SOA ns.test. admin.test. 1 5 5 5 12")}
		case "failure.test.":
			reply.Rcode = dns.RcodeServerFailure
		case "badid.test.":
			reply.Id++
		case "badquestion.test.":
			reply.Question[0].Name = "other.test."
		case "tc.test.":
			if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
				reply.Truncated = true
			} else {
				fallback.Add(1)
				reply.Answer = []dns.RR{rr(t, "tc.test. 9 IN A 203.0.113.9")}
			}
		case "svc.test.":
			reply.Answer = []dns.RR{
				rr(t, "svc.test. 45 IN HTTPS 1 . ipv4hint=203.0.113.7 ipv6hint=2001:db8:1::7"),
				rr(t, "svc.test. 45 IN SVCB 0 cdn.test."),
			}
			reply.Extra = []dns.RR{rr(t, "cdn.test. 45 IN A 203.0.113.7")}
		case "fake-record.test.":
			reply.Answer = []dns.RR{rr(t, "fake-record.test. 30 IN A 198.18.25.4")}
		case "mapped.test.":
			reply.Answer = []dns.RR{rr(t, "mapped.test. 30 IN AAAA ::ffff:203.0.113.7")}
		}
		reply.Compress = true
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})
	r := makeResolver(t, table, dnsConfig(server))
	for _, tc := range []struct {
		name           string
		qtype          uint16
		rcode, answers int
		ttl            uint32
	}{
		{"A.TEST.", dns.TypeA, dns.RcodeSuccess, 1, 50},
		{"v6.test.", dns.TypeAAAA, dns.RcodeSuccess, 1, 30},
		{"alias.test.", dns.TypeA, dns.RcodeSuccess, 1, 15},
		{"alias.test.", dns.TypeCNAME, dns.RcodeSuccess, 1, 15},
		{"loop.test.", dns.TypeA, dns.RcodeServerFailure, 0, 0},
		{"absent.test.", dns.TypeA, dns.RcodeNameError, 0, 0},
		{"nodata.test.", dns.TypeAAAA, dns.RcodeSuccess, 0, 0},
		{"failure.test.", dns.TypeA, dns.RcodeServerFailure, 0, 0},
		{"badid.test.", dns.TypeA, dns.RcodeServerFailure, 0, 0},
		{"badquestion.test.", dns.TypeA, dns.RcodeServerFailure, 0, 0},
		{"tc.test.", dns.TypeA, dns.RcodeSuccess, 1, 9},
		{"svc.test.", dns.TypeHTTPS, dns.RcodeSuccess, 0, 0},
		{"svc.test.", dns.TypeSVCB, dns.RcodeSuccess, 0, 0},
		{"svc.test.", dns.TypeDNSKEY, dns.RcodeNotImplemented, 0, 0},
		{"svc.test.", 65123, dns.RcodeNotImplemented, 0, 0},
		{"ipv4only.arpa.", dns.TypeAAAA, dns.RcodeRefused, 0, 0},
		{"fake-record.test.", dns.TypeA, dns.RcodeServerFailure, 0, 0},
		{"mapped.test.", dns.TypeAAAA, dns.RcodeServerFailure, 0, 0},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.name, tc.qtype), func(t *testing.T) {
			q := new(dns.Msg).SetQuestion(tc.name, tc.qtype)
			q.CheckingDisabled = true
			q.SetEdns0(4096, true)
			got := answerUDP(t, r, q)
			if got.Rcode != tc.rcode || len(got.Answer) != tc.answers || got.IsEdns0() == nil ||
				!got.IsEdns0().Do() || got.IsEdns0().UDPSize() != 1232 || got.AuthenticatedData || !got.CheckingDisabled ||
				len(got.Extra) != 1 {
				t.Fatalf("unexpected DNS response: %s", got)
			}
			if tc.answers > 0 && got.Answer[0].Header().Ttl != tc.ttl {
				t.Fatal(got)
			}
			if tc.answers == 1 && (tc.qtype == dns.TypeA || tc.qtype == dns.TypeAAAA) {
				m, err := table.Lookup(responseIP(got))
				if err != nil || m.Domain != strings.TrimSuffix(strings.ToLower(tc.name), ".") ||
					got.Answer[0].Header().Name != tc.name {
					t.Fatalf("mapping: %+v %v", m, err)
				}
			}
			if (tc.name == "absent.test." || tc.name == "nodata.test.") &&
				(len(got.Ns) != 1 || got.Ns[0].Header().Ttl != 12) {
				t.Fatalf("negative SOA: %v", got.Ns)
			}
		})
	}
	if fallback.Load() != 1 {
		t.Fatalf("TCP upstream calls %d", fallback.Load())
	}
	q := new(dns.Msg).SetQuestion("long.test.", dns.TypeCNAME)
	got := answerUDP(t, r, q)
	if !got.Truncated || len(got.Answer) != 0 {
		t.Fatal(got)
	}
	tcpAddr, _ := ingress(t, r)
	client := dns.Client{Net: "tcp", Timeout: time.Second}
	full, _, err := client.Exchange(q, tcpAddr)
	if err != nil || full.Truncated || len(full.Answer) != 7 {
		t.Fatalf("TCP retry: %v %v", full, err)
	}
	q.SetEdns0(8192, false)
	q.IsEdns0().SetVersion(1)
	if got := answerUDP(t, r, q); got.Rcode != dns.RcodeBadVers {
		t.Fatal(got)
	}
	raw := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1} // self-referencing compression pointer
	if _, err := r.HandleUDP(context.Background(), raw, 0); !errors.Is(err, ErrPacket) {
		t.Fatal(err)
	}
}

func responseIP(msg *dns.Msg) netip.Addr {
	if len(msg.Answer) == 0 {
		return netip.Addr{}
	}
	switch v := msg.Answer[0].(type) {
	case *dns.A:
		ip, _ := netip.AddrFromSlice(v.A.To4())
		return ip
	case *dns.AAAA:
		ip, _ := netip.AddrFromSlice(v.AAAA)
		return ip
	default:
		return netip.Addr{}
	}
}

type localFixture struct{ calls atomic.Int32 }

func (f *localFixture) Exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	if opts := transport.Options(ctx); !opts.SuppressLogging || !opts.RawOnly {
		return nil, errors.New("underlay query must use raw DNS without query logging")
	}
	f.calls.Add(1)
	out := new(dns.Msg).SetReply(query)
	q := query.Question[0]
	out.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, A: net.IPv4(192, 0, 2, 17)}}
	return out, nil
}
func (*localFixture) Close() error { return nil }

func TestDNSCachePolicyCancellation(t *testing.T) {
	now := time.Unix(100, 0)
	table, _ := makeTable(t, TableConfig{Pools: testPools(), Clock: func() time.Time { return now }})
	var calls, failures atomic.Int32
	arrived := make(chan struct{}, 1)
	server := upstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		out := new(dns.Msg).SetReply(q)
		switch q.Question[0].Name {
		case "hold.test.":
			select {
			case arrived <- struct{}{}:
			default:
			}
			return
		case "failure.test.":
			failures.Add(1)
			out.Rcode = dns.RcodeServerFailure
		default:
			calls.Add(1)
			out.Rcode = dns.RcodeNameError
			out.Ns = []dns.RR{rr(t, "test. 20 IN SOA ns.test. admin.test. 1 5 5 5 10")}
		}
		if err := w.WriteMsg(out); err != nil {
			t.Error(err)
		}
	})
	cfg := dnsConfig(server)
	cfg.Tunnel.LocalSuffixes = []string{"lan.test"}
	var generation atomic.Uint64
	var underlayAllowed atomic.Bool
	cfg.NetworkGeneration = generation.Load
	cfg.AllowUnderlay = underlayAllowed.Load
	f := new(localFixture)
	cfg.Underlay = f
	cfg.Limits.Timeout = 60 * time.Millisecond
	r := makeResolver(t, table, cfg)
	q := new(dns.Msg).SetQuestion("negative.test.", dns.TypeA)
	if got := answerUDP(t, r, q); got.Rcode != dns.RcodeNameError {
		t.Fatal(got)
	}
	now = now.Add(3 * time.Second)
	if got := answerUDP(t, r, q); got.Ns[0].Header().Ttl != 7 || calls.Load() != 1 {
		t.Fatal(got, calls.Load())
	}
	generation.Add(1)
	answerUDP(t, r, q)
	now = now.Add(11 * time.Second)
	answerUDP(t, r, q)
	if calls.Load() != 3 {
		t.Fatalf("cache misses = %d", calls.Load())
	}

	q.SetQuestion("device.lan.test.", dns.TypeA)
	if got := answerUDP(t, r, q); got.Rcode != dns.RcodeServerFailure {
		t.Fatal(got)
	}
	underlayAllowed.Store(true)
	for range 2 {
		if got := answerUDP(t, r, q); !IsSynthetic(responseIP(got)) {
			t.Fatal(got)
		}
	}
	underlayAllowed.Store(false)
	if got := answerUDP(t, r, q); got.Rcode != dns.RcodeServerFailure || f.calls.Load() != 2 {
		t.Fatal(got, f.calls.Load())
	}
	q.SetQuestion("failure.test.", dns.TypeA)
	underlayAllowed.Store(true)
	for range 2 {
		if got := answerUDP(t, r, q); got.Rcode != dns.RcodeServerFailure {
			t.Fatal(got)
		}
	}
	if failures.Load() != 2 || f.calls.Load() != 2 {
		t.Fatal("failure cached or underlay contacted")
	}

	q.SetQuestion("hold.test.", dns.TypeA)
	if got := answerUDP(t, r, q); got.Rcode != dns.RcodeServerFailure {
		t.Fatal(got)
	}
	<-arrived
	cfg.Limits.Timeout = 5 * time.Second
	r2 := makeResolver(t, table, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw := pack(t, q)
	done := make(chan error, 1)
	go func() { _, err := r2.HandleUDP(ctx, raw, 0); done <- err }()
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream not reached")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt upstream")
	}
}
