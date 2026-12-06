package routing

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/wgtunnel/backend/geodata"
)

type referenceRule struct {
	rule    RoutingRule
	ip      []netip.Prefix
	inverse bool
	domains []geodata.Domain
}

type referenceProfile struct {
	profile RoutingProfile
	rules   []referenceRule
	regexps map[string]*regexp.Regexp
}

// referenceCompile uses the DAT parser and Go standard library, independently
// of the engine's interval sets, domain maps, normalizer and automaton.
// Differential inputs use canonical ASCII names and canonical CIDRs.
func referenceCompile(t testing.TB, p RoutingProfile, assets StaticAssets) referenceProfile {
	t.Helper()
	r := referenceProfile{profile: p, rules: make([]referenceRule, len(p.Rules)), regexps: make(map[string]*regexp.Regexp)}
	for i, entry := range p.Rules {
		rule := referenceRule{rule: entry}
		if !entry.Enabled {
			continue
		}
		kind, value, _ := strings.Cut(entry.Value, ":")
		asset := entry.AssetID
		if asset == "" {
			asset = "default"
		}
		switch kind {
		case "geoip":
			c, err := assets.GeoIP[asset].Category(value)
			if err != nil {
				t.Fatal(err)
			}
			rule.ip, rule.inverse = c.Prefixes, c.InverseMatch
		case "geosite":
			category, err := assets.GeoSite[asset].Selector(entry.Value)
			if err != nil {
				t.Fatal(err)
			}
			rule.domains = category.Domains
		case "ip":
			addr := netip.MustParseAddr(value).Unmap()
			rule.ip = []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}
		case "cidr":
			rule.ip = []netip.Prefix{netip.MustParsePrefix(value)}
		case "domain", "full", "keyword", "regexp":
			domainType := map[string]geodata.DomainType{
				"domain": geodata.DomainRootDomain, "full": geodata.DomainFull,
				"keyword": geodata.DomainPlain, "regexp": geodata.DomainRegex,
			}
			rule.domains = []geodata.Domain{{Type: domainType[kind], Value: value}}
		default:
			t.Fatalf("unsupported reference rule %q", kind)
		}
		for _, d := range rule.domains {
			if d.Type == geodata.DomainRegex && r.regexps[d.Value] == nil {
				r.regexps[d.Value] = regexp.MustCompile(d.Value)
			}
		}
		r.rules[i] = rule
	}
	return r
}

func (r referenceProfile) decide(flow RoutingContext) (OutboundAction, int) {
	addr := flow.Destination.Addr().Unmap()
	domain := strings.ToLower(strings.TrimSuffix(flow.Domain, "."))
	for i, rule := range r.rules {
		if !rule.rule.Enabled {
			continue
		}
		if len(rule.domains) > 0 {
			if flow.DomainStatus != DomainAvailable || domain == "" {
				switch r.profile.UnknownDomainPolicy {
				case UnknownDomainContinue:
					continue
				case UnknownDomainBlock:
					return Block, -1
				default:
					return VPN, -1
				}
			}
			for _, pattern := range rule.domains {
				if r.domainMatch(pattern, domain) {
					return rule.rule.Action, i
				}
			}
			continue
		}
		familyPresent, inside := false, false
		for _, prefix := range rule.ip {
			familyPresent = familyPresent || prefix.Addr().BitLen() == addr.BitLen()
			if prefix.Contains(addr) {
				inside = true
				break
			}
		}
		if (familyPresent || r.profile.InverseMatchMode == InverseMatchV2Fly) && inside != rule.inverse {
			return rule.rule.Action, i
		}
	}
	action := r.profile.DefaultAction
	if action == "" {
		action = VPN
	}
	return action, -1
}

func (r referenceProfile) domainMatch(pattern geodata.Domain, domain string) bool {
	value := pattern.Value
	switch pattern.Type {
	case geodata.DomainFull:
		return domain == strings.ToLower(value)
	case geodata.DomainRootDomain:
		value = strings.ToLower(value)
		return domain == value || strings.HasSuffix(domain, "."+value)
	case geodata.DomainPlain:
		return strings.Contains(domain, strings.ToLower(value))
	case geodata.DomainRegex:
		return r.regexps[value].MatchString(domain)
	default:
		return false
	}
}

func TestEngineDifferential(t *testing.T) {
	assets := fixtureAssets(t)
	random := rand.New(rand.NewPCG(123, 42))
	actions := []OutboundAction{VPN, Direct, Block}
	policies := []UnknownDomainPolicy{UnknownDomainVPN, UnknownDomainBlock, UnknownDomainContinue}
	fixedSelectors := []string{"geoip:inverse", "geoip:empty", "geoip:mixed", "geosite:arbitrary", "geosite:arbitrary@ads", "geosite:arbitrary@missing"}
	addresses := []string{"192.0.2.0", "192.0.2.255", "192.0.3.0", "::ffff:203.0.113.1", "2001:db8::", "2001:db9::1"}
	domains := []string{"video.example", "www.example.org", "notexample.org", "TRACKING.EXAMPLE.", "re99.example", ""}
	for iteration := range 120 {
		p := RoutingProfile{ID: "property", DefaultAction: actions[random.IntN(3)], UnknownDomainPolicy: policies[random.IntN(3)]}
		if iteration%2 == 0 {
			p.InverseMatchMode = InverseMatchV2Fly
		}
		for index := range 33 {
			value := fixedSelectors[random.IntN(len(fixedSelectors))]
			switch random.IntN(7) {
			case 0:
				value = fmt.Sprintf("cidr:192.0.%d.0/%d", random.IntN(8), 20+random.IntN(13))
			case 1:
				value = fmt.Sprintf("cidr:2001:%x::/%d", 0xdb8+random.IntN(4), 28+random.IntN(36))
			case 2:
				value = fmt.Sprintf("ip:192.0.2.%d", random.IntN(256))
			case 3:
				value = fmt.Sprintf("full:d%d.example", random.IntN(40))
			case 4:
				value = fmt.Sprintf("domain:d%d.example", random.IntN(40))
			case 5:
				value = fmt.Sprintf("keyword:d%d", random.IntN(40))
			}
			rule := testRule(fmt.Sprint(index), value, actions[random.IntN(3)])
			rule.Enabled = random.IntN(4) != 0
			p.Rules = append(p.Rules, rule)
		}
		slices.Reverse(p.Rules[:iteration%len(p.Rules)])
		compiled := compileTest(t, p, assets)
		reference := referenceCompile(t, p, assets)
		for trial := range 120 {
			domain := domains[random.IntN(len(domains))]
			if trial%2 == 0 {
				domain = fmt.Sprintf("sub.d%d.example", random.IntN(40))
			}
			ip := addresses[random.IntN(len(addresses))]
			if trial%3 == 0 {
				ip = fmt.Sprintf("192.0.%d.%d", random.IntN(10), random.IntN(256))
			}
			flow := testFlow(ip, domain)
			flow.DomainStatus = DomainStatus(random.IntN(3))
			action, index := reference.decide(flow)
			if got := compiled.Decide(flow); got.Action != action || got.RuleIndex != index {
				t.Fatalf("iteration %d, trial %d, %+v: got %+v, want %s at %d", iteration, trial, flow, got, action, index)
			}
		}
	}
}
