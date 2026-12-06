package routing

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/wgtunnel/backend/geodata"
)

func realRoutingAssets(tb testing.TB) StaticAssets {
	tb.Helper()
	dir := os.Getenv("GEODATA_TEST_CACHE")
	if dir == "" {
		tb.Skip("set GEODATA_TEST_CACHE to the directory containing the four DAT files")
	}
	assets := StaticAssets{
		GeoIP:   make(map[string]*geodata.GeoIPDB),
		GeoSite: make(map[string]*geodata.GeoSiteDB),
	}
	for _, source := range []string{"v2fly", "xray"} {
		var err error
		assets.GeoIP[source], err = geodata.ReadGeoIPFile(filepath.Join(dir, source+"-geoip.dat"), geodata.Limits{})
		if err != nil {
			tb.Fatal(err)
		}
		assets.GeoSite[source], err = geodata.ReadGeoSiteFile(filepath.Join(dir, source+"-geosite.dat"), geodata.Limits{})
		if err != nil {
			tb.Fatal(err)
		}
	}
	return assets
}

func realProfile(size string, assets StaticAssets) RoutingProfile {
	p := RoutingProfile{ID: size, UnknownDomainPolicy: UnknownDomainContinue}
	add := func(asset, value string, action OutboundAction) {
		rule := testRule(fmt.Sprint(len(p.Rules)), value, action)
		rule.AssetID = asset
		p.Rules = append(p.Rules, rule)
	}
	if size == "small" {
		add("v2fly", "geoip:private", Direct)
		add("xray", "geosite:google@ads", Block)
		add("", "ip:2001:4860:4860::8888", VPN)
		return p
	}
	add("v2fly", "geosite:category-ads-all", Block)
	add("xray", "geosite:category-ads-all", Block)
	add("v2fly", "geosite:youtube", VPN)
	add("xray", "geosite:google@ads", Block)
	add("v2fly", "geoip:private", Direct)
	add("v2fly", "geoip:ru", Direct)
	add("xray", "geoip:ru", VPN)
	if size == "large" {
		for _, id := range []string{"v2fly", "xray"} {
			categories := assets.GeoIP[id].Categories()
			sort.SliceStable(categories, func(i, j int) bool {
				return categories[i].RecordCount > categories[j].RecordCount
			})
			for _, category := range categories[:min(8, len(categories))] {
				if category.Name != "ru" && category.Name != "private" {
					add(id, "geoip:"+category.Name, VPN)
				}
			}
		}
	}
	return p
}

func realBenchmarkFlows() []RoutingContext {
	return []RoutingContext{
		testFlow("198.51.100.1", ""),
		testFlow("2001:db8:8080::3", ""),
		testFlow("198.51.100.1", "www.youtube.com"),
		testFlow("8.8.8.8", "doubleclick.net"),
		testFlow("2001:db8:8080::3", "no-routing-test-match.example"),
	}
}

func TestRoutingRealDAT(t *testing.T) {
	assets := realRoutingAssets(t)
	for _, size := range []string{"small", "typical", "large"} {
		t.Run(size, func(t *testing.T) {
			p := realProfile(size, assets)
			c := compileTest(t, p, assets)
			r := referenceCompile(t, p, assets)
			t.Logf("%+v", c.Stats())
			for _, flow := range realBenchmarkFlows() {
				action, index := r.decide(flow)
				if got := c.Decide(flow); got.Action != action || got.RuleIndex != index {
					t.Fatalf("%+v: got %+v, want %s at %d", flow, got, action, index)
				}
			}
			if size != "small" {
				requireDecision(t, c, testFlow("198.51.100.1", "www.youtube.com"), VPN, "2", 2, false)
				requireDecision(t, c, testFlow("8.8.8.8", "doubleclick.net"), Block, "0", 0, false)
			}
		})
	}
}

func BenchmarkRoutingCompile(b *testing.B) {
	assets := realRoutingAssets(b)
	for _, size := range []string{"small", "typical", "large"} {
		p := realProfile(size, assets)
		b.Run(size, func(b *testing.B) {
			var c *CompiledProfile
			for b.Loop() {
				var err error
				c, err = CompileProfile(p, assets, CompileLimits{})
				if err != nil {
					b.Fatal(err)
				}
			}
			stats := c.Stats()
			b.ReportMetric(float64(stats.MatcherBytes), "budget-B/profile")
			b.ReportMetric(float64(stats.CIDRIntervals), "intervals/profile")
			b.ReportMetric(float64(stats.CIDRBackingBytes), "cidr-backing-B/profile")
			b.ReportMetric(float64(stats.Prefixes), "prefixes/profile")
			b.ReportMetric(float64(stats.DomainRecords), "domains/profile")
			b.ReportMetric(float64(stats.AutomatonStates), "ac-states/profile")
		})
	}
}

func BenchmarkRoutingLookup(b *testing.B) {
	assets := realRoutingAssets(b)
	p := realProfile("large", assets)
	c := compileTest(b, p, assets)
	r := referenceCompile(b, p, assets)
	flows := realBenchmarkFlows()
	cases := []struct {
		name  string
		flows []RoutingContext
	}{
		{"ipv4", flows[:1]}, {"ipv6", flows[1:2]}, {"domain", flows[2:4]}, {"mixed", flows},
	}
	for _, tc := range cases {
		b.Run(tc.name+"/indexed", func(b *testing.B) {
			var i int
			for b.Loop() {
				c.Decide(tc.flows[i%len(tc.flows)])
				i++
			}
		})
		b.Run(tc.name+"/linear", func(b *testing.B) {
			var i int
			for b.Loop() {
				r.decide(tc.flows[i%len(tc.flows)])
				i++
			}
		})
	}
	b.Run("parallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			var i int
			for pb.Next() {
				c.Decide(flows[i%len(flows)])
				i++
			}
		})
	})
}

func BenchmarkRoutingReplace(b *testing.B) {
	assets := realRoutingAssets(b)
	p := realProfile("typical", assets)
	var e Engine
	for b.Loop() {
		if _, err := e.Update(p, assets, CompileLimits{}); err != nil {
			b.Fatal(err)
		}
	}
	runtime.KeepAlive(&e)
}
