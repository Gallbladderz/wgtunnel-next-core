package georuntime

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wgtunnel/backend/fakeip"
	"github.com/wgtunnel/backend/routing"
	tundns "github.com/wgtunnel/backend/tunwrap/dns"
)

const sampleConfig = `{
	"version":1,"enabled":true,"initializeLedger":true,
	"profile":{"id":"fixture","defaultAction":"VPN","unknownDomainPolicy":"CONTINUE"},
	"geoIP":{"id":"fixture-ip","file":"geoip.dat"},"geoSite":{"id":"fixture-site","file":"geosite.dat"},
	"ipv4":"198.19.0.0/29"
}`

const sampleEnvironment = `{
	"AssetsDir":"/assets","StateDir":"/state","NetworkHandle":20,"NetworkGeneration":1,
	"Captured":["0.0.0.0/0","::/0"],"AllowedIPs":["0.0.0.0/0","::/0"],
	"TunnelAddresses":["192.0.2.1/32","2001:db8:20::1/128"],
	"PeerEndpoints":["192.0.2.10:51820"]
}`

func TestConfigValidation(t *testing.T) {
	for name, input := range map[string]string{
		"version":               strings.Replace(sampleConfig, `"version":1`, `"version":2`, 1),
		"duplicate":             strings.Replace(sampleConfig, `"version":1`, `"version":1,"VERSION":1`, 1),
		"unknown":               strings.Replace(sampleConfig, `"version":1`, `"version":1,"typo":1`, 1),
		"path":                  strings.Replace(sampleConfig, "geoip.dat", "../geoip.dat", 1),
		"oversize":              strings.Repeat(" ", MaxConfigBytes) + sampleConfig,
		"trailing":              sampleConfig + "{}",
		"invalid UTF-8":         sampleConfig + string([]byte{0xff}),
		"v1 with null assets":   strings.Replace(sampleConfig, `"version":1`, `"version":1,"ASSETS":null`, 1),
		"v1 with empty type":    strings.Replace(sampleConfig, `"id":"fixture-ip"`, `"id":"fixture-ip","TYPE":""`, 1),
		"v2 with null v1 asset": `{"version":2,"enabled":true,"profile":{"id":"fixture"},"geoIP":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Decode([]byte(input), []byte(sampleEnvironment)); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	for name, input := range map[string]string{
		"peer in fake pool": strings.Replace(sampleEnvironment, "192.0.2.10:51820", "198.18.0.1:51820", 1),
		"missing capture":   strings.Replace(sampleEnvironment, `"0.0.0.0/0","::/0"`, `"0.0.0.0/0"`, 1),
		"invalid network":   strings.Replace(sampleEnvironment, `"NetworkGeneration":1`, `"NetworkGeneration":0`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Decode([]byte(sampleConfig), []byte(input)); err == nil {
				t.Fatal("invalid environment accepted")
			}
		})
	}
}

func TestManagedTemplateRejectsExplicitAssets(t *testing.T) {
	template := `{"version":2,"enabled":true,"profile":{"id":"fixture"},"assets":null}`
	if _, err := decodeConfig([]byte(template), true); err == nil {
		t.Fatal("managed template accepted explicit asset references")
	}
}

func TestLedgerDoesNotReset(t *testing.T) {
	cfg, env, err := Decode([]byte(sampleConfig), []byte(sampleEnvironment))
	if err != nil {
		t.Fatal(err)
	}
	pools, err := env.pool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "geo-routing-v1", "allocations")
	table, err := fakeip.OpenNamespaceTable(root, fakeip.TableConfig{Pools: pools, MaxMappings: 1}, true)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := table.Allocate("youtube.test", false, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := table.Allocate("direct.test", false, time.Minute); !errors.Is(err, fakeip.ErrMappingCapacity) {
		t.Fatalf("want live mapping capacity error, got %v", err)
	}
	if table.Stats().IPv4.IssuedThisSession != 1 {
		t.Fatal(table.Stats())
	}
	if _, err := fakeip.OpenNamespaceTable(root, fakeip.TableConfig{Pools: pools}, false); !errors.Is(err, fakeip.ErrStateLocked) {
		t.Fatalf("second ledger owner accepted: %v", err)
	}
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	restart, err := fakeip.OpenNamespaceTable(root, fakeip.TableConfig{Pools: pools}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restart.Lookup(mapping.IP); !errors.Is(err, fakeip.ErrUnknown) {
		t.Fatalf("stale fake address resolved: %v", err)
	}
	if _, err := restart.Allocate("direct.test", false, time.Minute); !errors.Is(err, fakeip.ErrAddressSpace) {
		t.Fatalf("want persistent exhaustion, got %v", err)
	}
	_ = restart.Close()
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeip.OpenNamespaceTable(root, fakeip.TableConfig{Pools: pools}, false); !errors.Is(err, fakeip.ErrStateConsistency) {
		t.Fatalf("rolled-back state accepted: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeip.OpenNamespaceTable(root, fakeip.TableConfig{Pools: pools}, true); !errors.Is(err, fakeip.ErrStateMissing) {
		t.Fatalf("want missing ledger, got %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing ledger was recreated: %v", err)
	}
}

func TestSessionLifecycleAndForeignDNS(t *testing.T) {
	cfg, env, err := Decode([]byte(sampleConfig), []byte(sampleEnvironment))
	if err != nil {
		t.Fatal(err)
	}
	env.AssetsDir, env.StateDir = t.TempDir(), t.TempDir()
	// Entry LAB, CIDR 192.0.2.0/24 and entry LAB, full domain youtube.test.
	const ip = "\x0a\x0f\x0a\x03LAB\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18"
	const site = "\x0a\x17\x0a\x03LAB\x12\x10\x08\x03\x12\x0cyoutube.test"
	cfg.Profile.Rules = []routing.RoutingRule{{
		ID: "literal", Enabled: true, Type: routing.RuleIP, Value: "192.0.2.53", Action: routing.Block,
	}}
	dns := &tundns.TunnelDNSConfig{
		FakeDNS: service4.String(), FakeDNSV6: service6.String(),
		Upstream: []string{"192.0.2.11:53"}, DefaultTransport: "plain", ForeignDNSPolicy: "redirect",
	}
	var calls atomic.Int32
	var generation atomic.Uint64
	generation.Store(env.NetworkGeneration)
	paths := Paths{
		CurrentNetwork: func() Network { return Network{env.NetworkHandle, generation.Load()} },
		VPN: func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("test VPN unreachable")
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Start(ctx, cfg, env, dns, paths, "password"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled startup: %v", err)
	}
	for name, data := range map[string]string{"geoip.dat": ip, "geosite.dat": "\x0a\xff"} {
		if err := os.WriteFile(filepath.Join(env.AssetsDir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Start(context.Background(), cfg, env, dns, paths, "password"); err == nil {
		t.Fatal("invalid DAT accepted")
	}
	if err := os.WriteFile(filepath.Join(env.AssetsDir, "geosite.dat"), []byte(site), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), cfg, env, dns, paths, ""); err == nil {
		t.Fatal("unauthenticated bridge accepted")
	}
	s, err := Start(context.Background(), cfg, env, dns, paths, "password")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	unlisted := routing.RoutingContext{Transport: "udp", Destination: netip.MustParseAddrPort("192.0.2.54:53")}
	blocked := unlisted
	blocked.Destination = netip.MustParseAddrPort("192.0.2.53:53")
	if s.State() != Capturing || s.usable() || !s.Activate() || s.Activate() {
		t.Fatal("invalid readiness transitions")
	}
	if s.dnsIngress(context.Background(), blocked) || !s.dnsIngress(context.Background(), unlisted) {
		t.Fatal("foreign redirect bypassed BLOCK")
	}
	if _, err := s.dial(context.Background(), blocked); !errors.Is(err, routing.ErrBlocked) || calls.Load() != 0 {
		t.Fatalf("blocked flow opened an outbound: %v", err)
	}
	generation.Add(1)
	if s.usable() {
		t.Fatal("obsolete network generation still serving")
	}
	s.Close()
	s.Close()
	if s.State() != Closed {
		t.Fatal(s.State())
	}
}

func FuzzConfig(f *testing.F) {
	f.Add([]byte(sampleConfig))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = Decode(data, []byte(sampleEnvironment))
	})
}
