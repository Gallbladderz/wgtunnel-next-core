package routing

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func FuzzRoutingProfile(f *testing.F) {
	for _, value := range []string{"ip:8.8.8.8", "geoip:mixed", "geosite:arbitrary@ads", "full:Bücher.example", "regexp:[", "regexp:^test[.]org$"} {
		f.Add(value, uint8(0), uint8(0))
	}
	assets := fixtureAssets(f)
	f.Fuzz(func(t *testing.T, value string, enabled uint8, policy uint8) {
		p := RoutingProfile{ID: "fuzz", Rules: []RoutingRule{testRule("first", value, Block)}}
		p.Rules[0].Enabled = enabled%4 != 3
		p.UnknownDomainPolicy = []UnknownDomainPolicy{"", UnknownDomainBlock, UnknownDomainContinue, "bad"}[policy%4]
		c, err := CompileProfile(p, assets, CompileLimits{MaxPatternBytes: 16 << 10, MaxMatcherBytes: 2 << 20})
		if err != nil {
			if c != nil {
				t.Fatal("partial profile returned")
			}
			return
		}
		d := c.Decide(testFlow("192.0.2.1", "video.example"))
		if !validAction(d.Action) || d.RuleIndex < -1 || d.RuleIndex > 0 || !p.Rules[0].Enabled && d.RuleIndex != -1 {
			t.Fatalf("invalid decision: %+v", d)
		}
	})
}

func FuzzCIDRMatcher(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 32, 24, 96, 128}, uint8(31))
	f.Add([]byte{255, 255, 255, 255, 255, 255, 255, 255}, uint8(255))
	f.Fuzz(func(t *testing.T, data []byte, query uint8) {
		if len(data) > 256 {
			data = data[:256]
		}
		var prefixes []netip.Prefix
		for i, v := range data {
			addr4 := netip.AddrFrom4([4]byte{192, 0, byte(i), v})
			addr6 := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, byte(i), v, 0, 0, 0, 0, 0, 0, 0, 0, 0, v})
			prefixes = append(prefixes, netip.PrefixFrom(addr4, int(v)%33), netip.PrefixFrom(addr6, int(v)%129))
		}
		set, err := newCIDRSet(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range []netip.Addr{
			netip.AddrFrom4([4]byte{192, 0, query, query}),
			netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, query, query}),
			netip.AddrFrom4([4]byte{255, 255, 255, 255}),
			netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
		} {
			var want bool
			for _, prefix := range prefixes {
				want = want || prefix.Contains(addr)
			}
			if got := set.contains(addr); got != want {
				t.Fatalf("query %v: got %t, want %t", addr, got, want)
			}
		}
	})
}

func FuzzDomainMatcher(f *testing.F) {
	f.Add("ushers.example", "he,she,his,hers,he,ushers")
	f.Add("abababa.example", "aba,bab,a,ba,ababa")
	f.Fuzz(func(t *testing.T, domain, seeds string) {
		if len(domain) > 253 || len(seeds) > 1024 {
			return
		}
		var patterns []keywordPattern
		for _, word := range strings.Split(seeds, ",") {
			if word != "" {
				patterns = append(patterns, keywordPattern{value: word, ruleIndex: len(patterns)})
			}
		}
		for i := range 16 {
			patterns = append(patterns, keywordPattern{value: fmt.Sprintf("seed%d", i), ruleIndex: len(patterns)})
		}
		budget := compileBudget{limits: DefaultCompileLimits()}
		m, err := buildKeywordAutomaton(patterns, &budget)
		if err != nil {
			t.Fatal(err)
		}
		want := noRuleMatch
		for _, p := range patterns {
			if strings.Contains(domain, p.value) {
				want = p.ruleIndex
				break
			}
		}
		if got := m.match(domain); got != want {
			t.Fatalf("automaton got %d, want %d", got, want)
		}
	})
}

func FuzzRoutingContext(f *testing.F) {
	f.Add("192.0.2.1:443", "VIDEO.EXAMPLE.", uint8(0))
	f.Add("[2001:db8::1]:53", "bücher.example", uint8(1))
	f.Add("invalid", "xn--.example", uint8(2))
	p := RoutingProfile{ID: "flow", DefaultAction: Direct, Rules: []RoutingRule{
		testRule("site", "full:video.example", Block),
	}}
	c := compileTest(f, p, nil)
	f.Fuzz(func(t *testing.T, destination, domain string, status uint8) {
		addr, _ := netip.ParseAddrPort(destination)
		d := c.Decide(RoutingContext{Destination: addr, Domain: domain, DomainStatus: DomainStatus(status)})
		if !addr.IsValid() || addr.Port() == 0 {
			if d.Action != Block || d.UsedDefault {
				t.Fatalf("invalid destination: %+v", d)
			}
		} else if d.DomainStatus != DomainAvailable && d.Action != VPN {
			t.Fatalf("unknown domain bypassed safe policy: %+v", d)
		}
	})
}
