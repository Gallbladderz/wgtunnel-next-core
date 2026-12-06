//go:build linux

package fakeip

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testPools() PoolConfig {
	return PoolConfig{
		IPv4: space4, IPv6: space6,
		Captured: []netip.Prefix{space4, space6},
	}
}

func TestProcessRestartRetiresAddresses(t *testing.T) {
	const childPath = "FAKEIP_RESTART_TEST_LEDGER"
	cfg := TableConfig{Pools: testPools()}
	if path := os.Getenv(childPath); path != "" {
		table, err := OpenTable(path, cfg)
		if err != nil {
			t.Fatal(err)
		}
		m, err := table.Allocate("before.test", false, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(m.IP)
		os.Exit(42) // Exit with a live mapping and without releasing the lock.
	}
	path := filepath.Join(t.TempDir(), "fakeip.state")
	if err := Provision(path, cfg.Pools); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProcessRestartRetiresAddresses$")
	cmd.Env = append(os.Environ(), childPath+"="+path)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 {
		t.Fatalf("child: %s (%v)", output, err)
	}
	old := netip.MustParseAddr(strings.TrimSpace(string(output)))
	reopened, err := OpenTable(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Lookup(old); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	current, err := reopened.Allocate("after.test", false, time.Minute)
	if err != nil || current.IP == old || current.Generation != 2 {
		t.Fatalf("reopened mapping %+v, %v", current, err)
	}
}

func makeTable(tb testing.TB, cfg TableConfig) (*Table, string) {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "fakeip.state")
	if err := Provision(path, cfg.Pools); err != nil {
		tb.Fatal(err)
	}
	table, err := OpenTable(path, cfg)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := table.Close(); err != nil {
			tb.Error(err)
		}
	})
	return table, path
}

func TestPoolValidation(t *testing.T) {
	small := netip.MustParsePrefix("198.18.0.0/29")
	for _, tt := range []struct {
		name   string
		modify func(*PoolConfig)
	}{
		{"partially captured IPv4", func(c *PoolConfig) { c.Captured[0] = small }},
		{"partially captured IPv6", func(c *PoolConfig) { c.Captured[1] = netip.MustParsePrefix("fd92:47d5:2c3a:5::/65") }},
		{"underlay", func(c *PoolConfig) { c.Conflicts = []netip.Prefix{small} }},
		{"IPv6 LAN", func(c *PoolConfig) { c.Conflicts = []netip.Prefix{netip.MustParsePrefix("fd92:47d5:2c3a::/48")} }},
		{"interface", func(c *PoolConfig) { c.InterfaceAddresses = []netip.Addr{netip.MustParseAddr("::ffff:198.18.0.100")} }},
		{"endpoint", func(c *PoolConfig) { c.PeerEndpoints = []netip.Addr{netip.MustParseAddr("fd92:47d5:2c3a:5::5")} }},
		{"resolver endpoint", func(c *PoolConfig) { c.PeerEndpoints = []netip.Addr{virtualDNS6} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testPools()
			tt.modify(&cfg)
			if _, err := validatePools(cfg); !errors.Is(err, ErrConfig) {
				t.Fatalf("got %v", err)
			}
		})
	}
	cfg := testPools()
	cfg.Captured = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16"), netip.MustParsePrefix("198.19.0.0/16"), space6}
	if _, err := validatePools(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestTableExhaustionAndReserved(t *testing.T) {
	cfg := testPools()
	cfg.IPv4 = netip.MustParsePrefix("198.18.0.0/29")
	cfg.ResolverAddresses = []netip.Addr{netip.MustParseAddr("198.18.0.4")}
	table, _ := makeTable(t, TableConfig{Pools: cfg})
	for i, want := range []string{"198.18.0.1", "198.18.0.3", "198.18.0.5", "198.18.0.6"} {
		m, err := table.Allocate(fmt.Sprintf("a%d.example", i), false, time.Minute)
		if err != nil || m.IP.String() != want {
			t.Fatalf("mapping = %+v, %v; want %s", m, err, want)
		}
	}
	if _, err := table.Allocate("overflow.example", false, time.Minute); !errors.Is(err, ErrExhausted) {
		t.Fatal(err)
	}
	m, err := table.Allocate("BÜCHER.Example.", true, time.Minute)
	if err != nil || !m.IP.Is6() || m.Domain != "xn--bcher-kva.example" {
		t.Fatalf("%+v %v", m, err)
	}
	repeat, err := table.Allocate("xn--bcher-kva.example", true, time.Minute)
	if err != nil || repeat.IP != m.IP {
		t.Fatalf("%+v %v", repeat, err)
	}
}

func TestTableTTLReferencesAndRestart(t *testing.T) {
	now := time.Unix(100, 0)
	cfg := TableConfig{Pools: testPools(), MaxMappings: 1, MaxReferences: 1, Clock: func() time.Time { return now }}
	table, path := makeTable(t, cfg)
	first, err := table.Allocate("one.example", false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTable(path, cfg); !errors.Is(err, ErrState) {
		t.Fatalf("concurrent ledger: %v", err)
	}
	ref, err := table.acquire(first.IP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := table.acquire(first.IP); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if _, err := table.Lookup(first.IP); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	if _, err := table.Allocate("two.example", false, time.Minute); !errors.Is(err, ErrExhausted) {
		t.Fatal(err)
	}
	if ref.mapping != first {
		t.Fatalf("reference changed: %+v", ref.mapping)
	}
	ref.release()
	ref.release()
	second, err := table.Allocate("two.example", false, time.Minute)
	if err != nil || second.IP == first.IP {
		t.Fatalf("%+v %v", second, err)
	}
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := table.Lookup(second.IP); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if err := Provision(path, cfg.Pools); !errors.Is(err, ErrState) {
		t.Fatalf("reprovision: %v", err)
	}
	restarted, err := OpenTable(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	newMapping, err := restarted.Allocate("three.example", false, time.Minute)
	if err != nil || newMapping.IP.Compare(second.IP) <= 0 || newMapping.Generation == second.Generation {
		t.Fatalf("%+v %v", newMapping, err)
	}
	if _, err := restarted.Lookup(second.IP); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
}

func TestTableLostState(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprint(corrupt), func(t *testing.T) {
			cfg := TableConfig{Pools: testPools()}
			table, path := makeTable(t, cfg)
			if err := table.Close(); err != nil {
				t.Fatal(err)
			}
			if corrupt {
				if err := os.WriteFile(path, []byte("torn state"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenTable(path, cfg); !errors.Is(err, ErrState) {
				t.Fatal(err)
			}
			if err := Provision(path, cfg.Pools); !errors.Is(err, ErrState) {
				t.Fatal(err)
			}
		})
	}
}

func TestTableConcurrent(t *testing.T) {
	table, _ := makeTable(t, TableConfig{Pools: testPools()})
	var work sync.WaitGroup
	for i := range 96 {
		work.Go(func() {
			m, err := table.Allocate(fmt.Sprintf("d%d.test", i%8), i%2 == 0, time.Minute)
			if err != nil {
				t.Error(err)
				return
			}
			reverse, err := table.Lookup(m.IP)
			if err != nil || m.Domain != reverse.Domain {
				t.Errorf("%+v %+v %v", m, reverse, err)
			}
		})
	}
	work.Wait()
	if len(table.byName) != 8 || len(table.byIP) != 8 {
		t.Fatalf("duplicate allocation: %d %d", len(table.byName), len(table.byIP))
	}
}
