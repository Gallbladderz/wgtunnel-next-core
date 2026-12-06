package routing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/wgtunnel/backend/geodata"
)

func testRule(id, value string, action OutboundAction) RoutingRule {
	return RoutingRule{ID: id, Enabled: true, Value: value, Action: action}
}

func testFlow(ip, domain string) RoutingContext {
	return RoutingContext{Destination: netip.AddrPortFrom(netip.MustParseAddr(ip), 443), Transport: "tcp", Domain: domain}
}

func compileTest(t testing.TB, p RoutingProfile, assets AssetResolver) *CompiledProfile {
	t.Helper()
	c, err := CompileProfile(p, assets, CompileLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func requireDecision(t *testing.T, c Router, flow RoutingContext, action OutboundAction, id string, index int, usedDefault bool) {
	t.Helper()
	d := c.Decide(flow)
	if d.Action != action || d.RuleID != id || d.RuleIndex != index || d.UsedDefault != usedDefault || d.Reason == "" {
		t.Fatalf("flow %+v: got %+v, want %s %q at %d, default %t", flow, d, action, id, index, usedDefault)
	}
}

func datBytes(field uint64, data []byte) []byte {
	result := binary.AppendUvarint(nil, field<<3|2)
	result = binary.AppendUvarint(result, uint64(len(data)))
	return append(result, data...)
}

func datInteger(field, value uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, field<<3), value)
}

func datIPCategory(name string, reverse bool, prefixes ...string) []byte {
	data := datBytes(1, []byte(name))
	for _, v := range prefixes {
		p := netip.MustParsePrefix(v)
		fields := append(datBytes(1, p.Addr().AsSlice()), datInteger(2, uint64(p.Bits()))...)
		data = append(data, datBytes(2, fields)...)
	}
	if reverse {
		data = append(data, datInteger(3, 1)...)
	}
	return datBytes(1, data)
}

func datDomain(kind geodata.DomainType, value string, attributes ...string) []byte {
	data := append(datInteger(1, uint64(kind)), datBytes(2, []byte(value))...)
	for _, key := range attributes {
		data = append(data, datBytes(3, append(datBytes(1, []byte(key)), datInteger(2, 0)...))...)
	}
	return datBytes(2, data)
}

func fixtureAssets(t testing.TB) StaticAssets {
	t.Helper()
	ipData := datIPCategory("mixed", false, "192.0.2.0/24", "2001:db8::/32", "::ffff:203.0.113.0/120")
	ipData = append(ipData, datIPCategory("inverse", true, "192.0.2.0/24")...)
	ipData = append(ipData, datIPCategory("empty", true)...)
	ip, err := geodata.ReadGeoIP(bytes.NewReader(ipData), geodata.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	alternate, err := geodata.ReadGeoIP(bytes.NewReader(datIPCategory("mixed", false, "198.51.100.0/24")), geodata.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	siteData := datBytes(1, []byte("arbitrary"))
	siteData = append(siteData, datDomain(geodata.DomainFull, "Video.Example", "ads", "actual")...)
	siteData = append(siteData, datDomain(geodata.DomainRootDomain, "example.org", "ads", "cn")...)
	siteData = append(siteData, datDomain(geodata.DomainPlain, "Track")...)
	siteData = append(siteData, datDomain(geodata.DomainRegex, "^re[0-9]+[.]example$")...)
	site, err := geodata.ReadGeoSite(bytes.NewReader(datBytes(1, siteData)), geodata.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return StaticAssets{
		GeoIP:   map[string]*geodata.GeoIPDB{"default": ip, "alternate": alternate},
		GeoSite: map[string]*geodata.GeoSiteDB{"default": site, "selected": site},
	}
}

func TestEngineRuleTypes(t *testing.T) {
	assets := fixtureAssets(t)
	cases := []struct{ rule, ip, domain string }{
		{"ip:8.8.8.8", "8.8.8.8", ""},
		{"ip:2001:4860:4860::8888", "2001:4860:4860::8888", ""},
		{"cidr:192.0.2.0/24", "::ffff:192.0.2.255", ""},
		{"cidr:2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", ""},
		{"geoip:mixed", "203.0.113.255", ""},
		{"geoip:mixed", "2001:db8::", ""},
		{"full:xn--bcher-kva.example", "8.8.8.8", "BÜCHER.Example。"},
		{"domain:example.org", "8.8.8.8", "SUB.EXAMPLE.ORG."},
		{"keyword:Track", "8.8.8.8", "tracker.example"},
		{"regexp:^re[0-9]+[.]example$", "8.8.8.8", "RE51.example"},
		{"geosite:arbitrary", "8.8.8.8", "Video.Example"},
		{"geosite:arbitrary", "8.8.8.8", "sub.example.org"},
		{"geosite:arbitrary", "8.8.8.8", "tracking.example"},
		{"geosite:arbitrary", "8.8.8.8", "re15.example"},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p := RoutingProfile{ID: "test", Rules: []RoutingRule{testRule("match", tc.rule, Direct)}}
			requireDecision(t, compileTest(t, p, assets), testFlow(tc.ip, tc.domain), Direct, "match", 0, false)
		})
	}
}

func TestEngineOrderingAndAssets(t *testing.T) {
	assets := fixtureAssets(t)
	ip := testRule("ip", "geoip:mixed", Direct)
	ip.AssetID = "alternate"
	site := testRule("site", "geosite:arbitrary@ads", Block)
	site.AssetID = "selected"
	site.Attributes = geodata.AttributeFilter{Require: []string{"ACTUAL"}, Exclude: []string{"cn"}}
	p := RoutingProfile{ID: "conflict", Rules: []RoutingRule{{ID: "disabled", Value: "invalid"}, site, ip}}
	both := testFlow("198.51.100.5", "video.example")
	c := compileTest(t, p, assets)
	requireDecision(t, c, both, Block, "site", 1, false)
	requireDecision(t, c, testFlow("198.51.100.5", "sub.example.org"), Direct, "ip", 2, false)
	requireDecision(t, c, testFlow("192.0.2.5", "sub.example.org"), VPN, "", -1, true)
	p.Rules[1], p.Rules[2] = p.Rules[2], p.Rules[1]
	requireDecision(t, compileTest(t, p, assets), both, Direct, "ip", 1, false)
	p.Rules = []RoutingRule{testRule("early", "cidr:192.0.2.0/24", VPN), testRule("late", "ip:192.0.2.1", Direct)}
	requireDecision(t, compileTest(t, p, assets), testFlow("192.0.2.1", ""), VPN, "early", 0, false)
}

func TestEngineInverseModes(t *testing.T) {
	assets := fixtureAssets(t)
	for _, mode := range []InverseMatchMode{InverseMatchXray, InverseMatchV2Fly} {
		p := RoutingProfile{ID: "inverse", InverseMatchMode: mode, Rules: []RoutingRule{testRule("reverse", "geoip:inverse", Block)}}
		c := compileTest(t, p, assets)
		requireDecision(t, c, testFlow("::ffff:192.0.2.1", ""), VPN, "", -1, true)
		requireDecision(t, c, testFlow("192.0.3.0", ""), Block, "reverse", 0, false)
		if mode == InverseMatchXray {
			requireDecision(t, c, testFlow("2001:db8::1", ""), VPN, "", -1, true)
		} else {
			requireDecision(t, c, testFlow("2001:db8::1", ""), Block, "reverse", 0, false)
		}
		p.Rules[0].Value = "geoip:empty"
		c = compileTest(t, p, assets)
		if mode == InverseMatchXray {
			requireDecision(t, c, testFlow("192.0.2.1", ""), VPN, "", -1, true)
		} else {
			requireDecision(t, c, testFlow("192.0.2.1", ""), Block, "reverse", 0, false)
		}
	}
}

func TestEngineUnknownDomain(t *testing.T) {
	for _, policy := range []UnknownDomainPolicy{"", UnknownDomainVPN, UnknownDomainBlock, UnknownDomainContinue} {
		p := RoutingProfile{ID: "unknown", DefaultAction: Direct, UnknownDomainPolicy: policy, Rules: []RoutingRule{
			testRule("earlier", "ip:192.0.2.1", Block),
			testRule("site", "domain:example.org", VPN),
			testRule("later", "ip:192.0.2.2", Direct),
		}}
		c := compileTest(t, p, nil)
		requireDecision(t, c, testFlow("192.0.2.1", ""), Block, "earlier", 0, false)
		requireDecision(t, c, testFlow("192.0.2.2", "suffixexample.org"), Direct, "later", 2, false)
		requireDecision(t, c, testFlow("192.0.2.2", "sub.example.org"), VPN, "site", 1, false)
		requireDecision(t, c, testFlow("192.0.2.3", "other.example"), Direct, "", -1, true)
		for _, state := range []DomainStatus{DomainAvailable, DomainUnavailable, DomainAmbiguous, DomainUntrusted, DomainStatus(99)} {
			for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
				flow := testFlow(ip, "")
				flow.DomainStatus = state
				if state != DomainAvailable {
					flow.Domain = "other.example"
				}
				wantStatus := DomainUnavailable
				if state == DomainAmbiguous || state == DomainUntrusted {
					wantStatus = state
				}
				if got := c.Decide(flow).DomainStatus; got != wantStatus {
					t.Fatalf("domain status %v, want %v", got, wantStatus)
				}
				switch policy {
				case UnknownDomainContinue:
					if ip == "192.0.2.2" {
						requireDecision(t, c, flow, Direct, "later", 2, false)
					} else {
						requireDecision(t, c, flow, Direct, "", -1, true)
					}
				case UnknownDomainBlock:
					requireDecision(t, c, flow, Block, "", -1, false)
				default:
					requireDecision(t, c, flow, VPN, "", -1, false)
				}
			}
		}
	}
	p := RoutingProfile{ID: "ip-only", DefaultAction: Direct, Rules: []RoutingRule{
		testRule("sites", "geosite:arbitrary@missing", VPN),
		testRule("ip", "geoip:mixed", Block),
	}}
	c := compileTest(t, p, fixtureAssets(t))
	requireDecision(t, c, testFlow("192.0.2.1", ""), Block, "ip", 1, false)
	requireDecision(t, c, testFlow("192.0.3.1", ""), Direct, "", -1, true)
	requireDecision(t, c, RoutingContext{Domain: "other.example"}, Block, "", -1, false)
}

func TestEngineSameIPAndDomainValidation(t *testing.T) {
	p := RoutingProfile{ID: "same-ip", DefaultAction: Direct, Rules: []RoutingRule{
		testRule("blocked", "full:ads.example", Block),
		testRule("direct", "full:video.example", Direct),
	}}
	c := compileTest(t, p, nil)
	requireDecision(t, c, testFlow("192.0.2.1", "ads.example"), Block, "blocked", 0, false)
	requireDecision(t, c, testFlow("192.0.2.1", "video.example"), Direct, "direct", 1, false)
	for _, domain := range []string{"192.0.2.1", ".example", "example..org", "xn--.org", "-ex.org", "xx-.org", "a_b.org", strings.Repeat("a", 64) + ".org", strings.Repeat("é", 1024)} {
		requireDecision(t, c, testFlow("192.0.2.1", domain), VPN, "", -1, false)
	}
}

func TestEngineValidationAndBudgets(t *testing.T) {
	rule := testRule("r", "full:example.org", Direct)
	for _, tc := range []struct {
		name   string
		rules  []RoutingRule
		limits CompileLimits
		want   error
	}{
		{"duplicate ID", []RoutingRule{rule, rule}, CompileLimits{}, ErrDuplicateRuleID},
		{"missing asset", []RoutingRule{testRule("r", "geoip:miXed", Block)}, CompileLimits{}, ErrAssetNotFound},
		{"missing category", []RoutingRule{testRule("r", "geosite:absent", Block)}, CompileLimits{}, geodata.ErrCategoryNotFound},
		{"bad prefix", []RoutingRule{testRule("r", "cidr:::ffff:0.0.0.0/80", Block)}, CompileLimits{}, ErrInvalidRule},
		{"scoped address", []RoutingRule{testRule("r", "ip:fe80::1%wlan0", Block)}, CompileLimits{}, ErrInvalidRule},
		{"bad regexp", []RoutingRule{testRule("r", "regexp:[", Block)}, CompileLimits{}, geodata.ErrInvalidRegex},
		{"empty keyword", []RoutingRule{testRule("r", "keyword:", Block)}, CompileLimits{}, ErrInvalidRule},
		{"bad keyword", []RoutingRule{testRule("r", "keyword:\xff", Block)}, CompileLimits{}, ErrInvalidRule},
		{"matcher bytes", []RoutingRule{rule}, CompileLimits{MaxMatcherBytes: 40}, ErrRoutingResourceLimit},
		{"pattern bytes", []RoutingRule{rule}, CompileLimits{MaxPatternBytes: 4}, ErrRoutingResourceLimit},
		{"DAT scan records", []RoutingRule{testRule("r", "geosite:arbitrary@missing", VPN)}, CompileLimits{MaxScannedRecords: 3}, ErrRoutingResourceLimit},
		{"CIDR records", []RoutingRule{testRule("r", "geoip:mixed", Block)}, CompileLimits{MaxRecords: 2}, ErrRoutingResourceLimit},
		{"rule count", []RoutingRule{rule, testRule("other", "ip:192.0.2.1", VPN)}, CompileLimits{MaxRules: 1}, ErrRoutingResourceLimit},
		{"regexp expansion", []RoutingRule{testRule("r", "regexp:("+strings.Repeat("ab", 100)+"){1000}", Block)}, CompileLimits{}, ErrRoutingResourceLimit},
		{"regexp count", []RoutingRule{testRule("r", "regexp:a", Block), testRule("s", "regexp:b", VPN)}, CompileLimits{MaxRegexps: 1}, ErrRoutingResourceLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := RoutingProfile{ID: "bad", Rules: tc.rules}
			assets := fixtureAssets(t)
			if tc.name == "missing asset" {
				assets = StaticAssets{}
			}
			if _, err := CompileProfile(p, assets, tc.limits); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	for _, p := range []RoutingProfile{{}, {ID: "x", DefaultAction: "x"}, {ID: "x", UnknownDomainPolicy: "x"}, {ID: "x", InverseMatchMode: "x"}} {
		if _, err := CompileProfile(p, nil, CompileLimits{}); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("profile %+v got %v", p, err)
		}
	}
}

func TestEngineAtomicReplacement(t *testing.T) {
	e := NewEngine()
	flow := testFlow("192.0.2.1", "video.example")
	requireDecision(t, e, flow, Block, "", -1, false)
	a := RoutingProfile{ID: "a", Rules: []RoutingRule{testRule("a", "ip:192.0.2.1", VPN)}}
	b := RoutingProfile{ID: "b", Rules: []RoutingRule{testRule("b", "full:video.example", Block)}}
	first, err := e.Update(a, nil, CompileLimits{})
	if err != nil {
		t.Fatal(err)
	}
	pinned := e.Pin(flow)
	bad := RoutingProfile{ID: "bad", Rules: []RoutingRule{testRule("bad", "regexp:[", Direct)}}
	if _, err := e.Update(bad, nil, CompileLimits{}); err == nil || e.ActiveProfile() != first {
		t.Fatalf("failed update replaced active profile: %v", err)
	}
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for range 4000 {
				d := e.Decide(flow)
				if d.ProfileVersion%2 == 1 && (d.RuleID != "a" || d.Action != VPN) ||
					d.ProfileVersion%2 == 0 && (d.RuleID != "b" || d.Action != Block) {
					t.Errorf("inconsistent decision: %+v", d)
					return
				}
			}
		})
	}
	for range 100 {
		for _, p := range []RoutingProfile{b, a} {
			if _, err := e.Update(p, nil, CompileLimits{}); err != nil {
				t.Error(err)
			}
		}
	}
	readers.Wait()
	if d := pinned.Decision(); d.ProfileVersion != first.Version() || d.RuleID != "a" {
		t.Fatalf("changed pinned decision: %+v", d)
	}
}

func TestCIDRIntervalEndpoints(t *testing.T) {
	set, err := newCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("192.0.2.0/25"),
		netip.MustParsePrefix("192.0.2.128/25"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("2001:db8:0:1::/64"),
		netip.MustParsePrefix("2001:db8:0:2::/64"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.ipv4) != 3 || len(set.ipv6) != 2 {
		t.Fatalf("adjacent ranges failed to merge: %+v", set)
	}
	for ip, want := range map[string]bool{
		"0.0.0.0": true, "0.0.0.1": false, "255.255.255.255": true,
		"192.0.1.255": false, "192.0.2.0": true, "192.0.2.255": true, "192.0.3.0": false,
		"2001:db8:0:0:ffff:ffff:ffff:ffff": false, "2001:db8:0:1::": true,
		"2001:db8:0:2:ffff:ffff:ffff:ffff": true, "2001:db8:0:3::": false,
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": true,
	} {
		if got := set.contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s matched %t, want %t", ip, got, want)
		}
	}
	all, err := newCIDRSet([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	if err != nil || !all.contains(netip.MustParseAddr("255.255.255.255")) ||
		!all.contains(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")) {
		t.Fatalf("/0 boundaries failed: %v", err)
	}
}

func TestKeywordAutomatonBudgetAndPriority(t *testing.T) {
	patterns := []keywordPattern{{"she", 5}, {"he", 2}, {"hers", 4}, {"he", 1}, {"aba", 7}, {"bab", 6}}
	budget := compileBudget{limits: DefaultCompileLimits()}
	automaton, err := buildKeywordAutomaton(patterns, &budget)
	if err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]int{"ushers": 1, "abababa": 6, "nothing": noRuleMatch} {
		if got := automaton.match(domain); got != want {
			t.Errorf("%q matched %d, want %d", domain, got, want)
		}
	}
	budget = compileBudget{limits: CompileLimits{MaxMatcherBytes: 64}}
	if _, err := buildKeywordAutomaton(patterns, &budget); !errors.Is(err, ErrRoutingResourceLimit) {
		t.Fatalf("automaton exceeded state budget: %v", err)
	}
}
