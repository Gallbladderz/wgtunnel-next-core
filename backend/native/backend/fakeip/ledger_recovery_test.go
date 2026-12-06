//go:build linux

package fakeip

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const markerName = "geo-routing-v1.initialized"

func recoveryConfig() TableConfig {
	v4 := netip.MustParsePrefix("198.18.1.0/24")
	v6 := netip.MustParsePrefix("fd92:47d5:2c3a:5::/120")
	return TableConfig{Pools: PoolConfig{IPv4: v4, IPv6: v6, Captured: []netip.Prefix{v4, v6}}}
}

func namespaceAllocations(root string) string {
	return filepath.Join(root, "geo-routing-v1", "allocations")
}

func openRecoveryTable(t *testing.T, root string, initialize bool, fs stateFS) *Table {
	t.Helper()
	table, err := openTable(recoveryConfig(), func(pools [2]pool) (*ledger, error) {
		return openNamespaceLedgerVersion(root, pools, initialize, fs, false)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = table.Close() })
	return table
}

func testAllocation(t *testing.T, table *Table, name string, v6 bool) Mapping {
	t.Helper()
	mapping, err := table.Allocate(name, v6, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return mapping
}

func testJournal(t *testing.T, root string) ledgerJournal {
	t.Helper()
	path := filepath.Join(root, markerName)
	raw, err := readRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	var journal ledgerJournal
	if err := decodeRecord(path, raw, journalMagic, &journal); err != nil {
		t.Fatal(err)
	}
	return journal
}

func requireRetired(t *testing.T, table *Table, floor [2]uint64, stale ...Mapping) {
	t.Helper()
	for _, mapping := range stale {
		if _, err := table.Lookup(mapping.IP); !errors.Is(err, ErrUnknown) {
			t.Fatalf("stale address accepted: %v", err)
		}
	}
	for i := range floor {
		want := table.pools[i].at(floor[i] + 1)
		newMapping := testAllocation(t, table, "after.test", i == 1)
		if newMapping.IP != want {
			t.Fatalf("family %d got %v, want first address after retired offsets %v", i, newMapping.IP, want)
		}
	}
}

type crashPoint struct {
	file, step string
	occurrence int
}

func TestNamespaceCrashChild(t *testing.T) {
	root := os.Getenv("FAKEIP_CRASH_ROOT")
	if root == "" {
		return
	}
	mode := os.Getenv("FAKEIP_CRASH_MODE")
	point := strings.Split(os.Getenv("FAKEIP_CRASH_POINT"), ":")
	at, err := strconv.Atoi(point[2])
	if err != nil {
		t.Fatal(err)
	}
	allocation := mode == "reserve" || mode == "stable-append" || mode == "stable-reserve"
	armed := !allocation
	var seen int
	fs := stateFS{fault: func(path, step string) error {
		if armed && filepath.Base(path) == point[0] && step == point[1] {
			seen++
			if seen == at {
				if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
					t.Fatal(err)
				}
				select {}
			}
		}
		return nil
	}}
	var table *Table
	if strings.HasPrefix(mode, "stable-") {
		table = stableTable(t, root, recoveryConfig(), false, fs)
	} else {
		table = openRecoveryTable(t, root, mode == "initial", fs)
	}
	if allocation {
		armed = true
		testAllocation(t, table, "interrupted.test", false)
	}
	t.Fatal("crash point not reached")
}

func killAt(t *testing.T, root, mode string, point crashPoint) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNamespaceCrashChild$")
	cmd.Env = append(os.Environ(),
		"FAKEIP_CRASH_ROOT="+root, "FAKEIP_CRASH_MODE="+mode,
		fmt.Sprintf("FAKEIP_CRASH_POINT=%s:%s:%d", point.file, point.step, point.occurrence),
	)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("expected SIGKILL at %+v, got %v\n%s", point, err, output)
	}
}

func publicationPoints(t *testing.T, run func(*testing.T, crashPoint)) {
	t.Helper()
	for _, record := range []struct {
		file       string
		occurrence int
	}{{markerName, 1}, {"allocations.anchor", 1}, {"allocations", 1}, {markerName, 2}} {
		for _, step := range []string{"create", "write", "file-sync", "rename", "dir-sync"} {
			name := fmt.Sprintf("%s/%d/%s", record.file, record.occurrence, step)
			t.Run(name, func(t *testing.T) {
				run(t, crashPoint{record.file, step, record.occurrence})
			})
		}
	}
}

func TestNamespaceReservationCrashRecovery(t *testing.T) {
	publicationPoints(t, func(t *testing.T, point crashPoint) {
		root := t.TempDir()
		table := openRecoveryTable(t, root, true, stateFS{})
		stale4 := testAllocation(t, table, "before.test", false)
		stale6 := testAllocation(t, table, "before.test", true)
		if err := table.Close(); err != nil {
			t.Fatal(err)
		}
		killAt(t, root, "reserve", point)
		j := testJournal(t, root)
		floor := [2]uint64{128, 64}
		beforeRename := point.step != "rename" && point.step != "dir-sync"
		if point.file == markerName && point.occurrence == 1 && beforeRename {
			floor[0] = 64
			if j.Phase != journalClean {
				t.Fatal(j)
			}
		} else if point.file == markerName && point.occurrence == 2 && !beforeRename {
			if j.Phase != journalClean {
				t.Fatal(j)
			}
		} else if j.Phase != journalUpdate || j.From.High != ([2]uint64{64, 64}) {
			t.Fatal(j)
		}
		if j.To.High != floor {
			t.Fatal(j)
		}
		path := namespaceAllocations(root)
		ld, err := readCopy(path, false)
		if err != nil {
			t.Fatal(err)
		}
		an, err := readCopy(path+".anchor", false)
		if err != nil {
			t.Fatal(err)
		}
		wantLedger, wantAnchor := floor[0], floor[0]
		switch point.file {
		case markerName:
			if point.occurrence == 1 {
				wantLedger, wantAnchor = 64, 64
			}
		case "allocations.anchor":
			wantLedger = 64
			if beforeRename {
				wantAnchor = 64
			}
		case "allocations":
			if beforeRename {
				wantLedger = 64
			}
		}
		if ld.State.High[0] != wantLedger || an.State.High[0] != wantAnchor {
			t.Fatalf("unexpected filesystem copies: ledger=%v anchor=%v", ld.State.High, an.State.High)
		}
		reopened := openRecoveryTable(t, root, false, stateFS{})
		if reopened.Recovered() != (j.Phase != journalClean) {
			t.Fatal("unexpected recovery diagnostic")
		}
		requireRetired(t, reopened, floor, stale4, stale6)
	})
}

func TestNamespaceGenerationCrashRecovery(t *testing.T) {
	root := t.TempDir()
	table := openRecoveryTable(t, root, true, stateFS{})
	stale := testAllocation(t, table, "before.test", false)
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	killAt(t, root, "open", crashPoint{"allocations.anchor", "rename", 1})
	j := testJournal(t, root)
	if j.Phase != journalUpdate || j.From.Generation != stale.Generation || j.To.Generation != stale.Generation+1 ||
		j.From.High != j.To.High {
		t.Fatal(j)
	}
	table = openRecoveryTable(t, root, false, stateFS{})
	if !table.Recovered() || table.Stats().Generation != stale.Generation+2 {
		t.Fatal(table.Stats())
	}
	requireRetired(t, table, [2]uint64{64, 0}, stale)
}

func TestNamespaceRepeatedRecovery(t *testing.T) {
	root := t.TempDir()
	table := openRecoveryTable(t, root, true, stateFS{})
	stale := testAllocation(t, table, "before.test", false)
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	killAt(t, root, "reserve", crashPoint{"allocations.anchor", "dir-sync", 1})
	killAt(t, root, "open", crashPoint{"allocations", "rename", 1})
	killAt(t, root, "open", crashPoint{markerName, "file-sync", 1})
	table = openRecoveryTable(t, root, false, stateFS{})
	if !table.Recovered() {
		t.Fatal("expected recovery")
	}
	requireRetired(t, table, [2]uint64{128, 0}, stale)
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	table = openRecoveryTable(t, root, false, stateFS{})
	if table.Recovered() {
		t.Fatal("committed recovery replayed")
	}
	requireRetired(t, table, [2]uint64{192, 64}, stale)
}

func TestNamespaceReplayedIntentPreservesCommittedReservation(t *testing.T) {
	root := t.TempDir()
	var armed bool
	var pending []byte
	marker := filepath.Join(root, markerName)
	fs := stateFS{fault: func(path, step string) error {
		if armed && path == marker && step == "dir-sync" && pending == nil {
			raw, err := os.ReadFile(path)
			pending = raw
			return err
		}
		return nil
	}}
	table := openRecoveryTable(t, root, true, fs)
	armed = true
	stale := testAllocation(t, table, "before.test", false)
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, pending, 0600); err != nil {
		t.Fatal(err)
	}
	table = openRecoveryTable(t, root, false, stateFS{})
	if !table.Recovered() {
		t.Fatal("expected idempotent replay of the same committed transition")
	}
	requireRetired(t, table, [2]uint64{64, 0}, stale)
}

func TestNamespaceInitializationCrashRecovery(t *testing.T) {
	run := func(t *testing.T, point crashPoint) {
		root := t.TempDir()
		killAt(t, root, "initial", point)
		_, err := os.Lstat(filepath.Join(root, markerName))
		initialize := errors.Is(err, os.ErrNotExist)
		if initialize {
			if _, err := OpenNamespaceTable(root, recoveryConfig(), false); !errors.Is(err, ErrStateMissing) {
				t.Fatalf("unpublished marker authorized initialization: %v", err)
			}
		}
		table := openRecoveryTable(t, root, initialize, stateFS{})
		if table.Stats().Generation != 1 {
			t.Fatal(table.Stats())
		}
		requireRetired(t, table, [2]uint64{})
	}
	publicationPoints(t, run)
	for _, point := range []crashPoint{
		{"geo-routing-v1", "mkdir", 1}, {"geo-routing-v1", "dir-sync", 1},
		{"allocations.lock", "create", 1}, {"allocations.lock", "file-sync", 1}, {"allocations.lock", "dir-sync", 1},
	} {
		t.Run(point.file+"/"+point.step, func(t *testing.T) { run(t, point) })
	}
}

func legacyNamespace(t *testing.T, root string, high [2]uint64) ledgerState {
	t.Helper()
	path := namespaceAllocations(root)
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path + ".lock", filepath.Join(root, markerName)} {
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pools, err := validatePools(recoveryConfig().Pools)
	if err != nil {
		t.Fatal(err)
	}
	state := ledgerState{Prefixes: poolIdentity(pools), Generation: 9, High: high}
	for _, file := range []string{path, path + ".anchor"} {
		if err := writeState(file, state); err != nil {
			t.Fatal(err)
		}
	}
	return state
}

func TestNamespaceLegacyMigrationCrashRecovery(t *testing.T) {
	publicationPoints(t, func(t *testing.T, point crashPoint) {
		root := t.TempDir()
		legacy := legacyNamespace(t, root, [2]uint64{64, 64})
		killAt(t, root, "open", point)
		table := openRecoveryTable(t, root, false, stateFS{})
		if table.ledger.state.Generation != legacy.Generation+1 || table.ledger.state.High != legacy.High ||
			table.ledger.state.Prefixes != legacy.Prefixes {
			t.Fatal(table.ledger.state)
		}
		for _, path := range []string{table.ledger.path, table.ledger.path + ".anchor"} {
			if _, err := readState(path); !errors.Is(err, ErrStateCorrupt) {
				t.Fatalf("legacy decoder accepted v2 file: %v", err)
			}
		}
		requireRetired(t, table, legacy.High)
	})
}

func TestNamespaceRejectsStateDamage(t *testing.T) {
	for _, file := range []string{markerName, "allocations", "allocations.anchor", "allocations.lock"} {
		for _, fault := range []string{"missing", "corrupt", "rollback"} {
			if file == "allocations.lock" && fault == "rollback" {
				continue // The immutable empty lock has no earlier distinct bytes.
			}
			t.Run(file+"/"+fault, func(t *testing.T) {
				root := t.TempDir()
				table := openRecoveryTable(t, root, true, stateFS{})
				path := filepath.Join(filepath.Dir(table.ledger.path), file)
				if file == markerName {
					path = table.ledger.journal
				}
				old, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				testAllocation(t, table, "before.test", false)
				if _, err := OpenNamespaceTable(root, recoveryConfig(), true); !errors.Is(err, ErrStateLocked) {
					t.Fatalf("second owner: %v", err)
				}
				if err := table.Close(); err != nil {
					t.Fatal(err)
				}
				var want error
				switch fault {
				case "missing":
					err, want = os.Remove(path), ErrStateMissing
				case "corrupt":
					err, want = os.WriteFile(path, []byte("corrupt"), 0600), ErrStateCorrupt
				case "rollback":
					err, want = os.WriteFile(path, old, 0600), ErrStateConsistency
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := OpenNamespaceTable(root, recoveryConfig(), true); !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
			})
		}
	}
}

func TestNamespaceRejectsInvalidHistory(t *testing.T) {
	for _, fault := range []string{"legacy mismatch", "legacy partial", "different installation", "invalid generation", "reversed publication", "lower high-water"} {
		t.Run(fault, func(t *testing.T) {
			root := t.TempDir()
			want := ErrStateConsistency
			fs := stateFS{}
			switch fault {
			case "legacy mismatch":
				state := legacyNamespace(t, root, [2]uint64{64, 0})
				state.Generation++
				if err := writeState(namespaceAllocations(root)+".anchor", state); err != nil {
					t.Fatal(err)
				}
			case "legacy partial":
				legacyNamespace(t, root, [2]uint64{64, 0})
				if err := os.Remove(namespaceAllocations(root)); err != nil {
					t.Fatal(err)
				}
				want = ErrStateMissing
			default:
				table := openRecoveryTable(t, root, true, fs)
				testAllocation(t, table, "before.test", false)
				l := table.ledger
				j := ledgerJournal{Phase: journalUpdate, Namespace: l.namespace, From: l.state, To: l.state}
				if err := table.Close(); err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "different installation":
					other := openRecoveryTable(t, t.TempDir(), true, fs)
					record := anchoredState{Namespace: other.ledger.namespace, State: l.state}
					if err := fs.writeRecord(l.path+".anchor", stateMagic, record); err != nil {
						t.Fatal(err)
					}
					want = ErrStateNamespace
				case "invalid generation":
					j.To.Generation += 2
				case "reversed publication":
					j.To.Generation++
					if err := fs.writeRecord(l.path, stateMagic, anchoredState{Namespace: l.namespace, State: j.To}); err != nil {
						t.Fatal(err)
					}
				case "lower high-water":
					j.To.High[0]--
				}
				if fault != "different installation" {
					if err := fs.writeRecord(l.journal, journalMagic, j); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := OpenNamespaceTable(root, recoveryConfig(), true); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
}

func TestNamespaceReservationStorageFailure(t *testing.T) {
	for _, fault := range []struct {
		name, file, step string
		err              error
		floor            uint64
	}{
		{"enospc", markerName, "create", syscall.ENOSPC, 0},
		{"file fsync", "allocations.anchor", "write", syscall.EIO, 64},
		{"directory fsync", "allocations", "rename", syscall.EIO, 64},
	} {
		t.Run(fault.name, func(t *testing.T) {
			root := t.TempDir()
			var armed bool
			fs := stateFS{fault: func(path, step string) error {
				if armed && filepath.Base(path) == fault.file && step == fault.step {
					return fault.err
				}
				return nil
			}}
			table := openRecoveryTable(t, root, true, fs)
			armed = true
			m, err := table.Allocate("failed.test", false, time.Minute)
			if m.IP.IsValid() || !errors.Is(err, ErrStateStorage) || !errors.Is(err, fault.err) ||
				table.Stats().IPv4.IssuedThisSession != 0 || table.Stats().IPv4.ReservedOffsets != 0 {
				t.Fatalf("allocation escaped failed publication: %+v %v", m, err)
			}
			if _, err := table.Allocate("retry.test", false, time.Minute); err == nil {
				t.Fatal("failed owner resumed")
			}
			if err := table.Close(); err != nil {
				t.Fatal(err)
			}
			table = openRecoveryTable(t, root, false, stateFS{})
			requireRetired(t, table, [2]uint64{fault.floor, 0})
		})
	}
	t.Run("filesystem error", func(t *testing.T) {
		root := t.TempDir()
		table := openRecoveryTable(t, root, true, stateFS{})
		tmp := table.ledger.journal + ".tmp"
		if err := os.MkdirAll(filepath.Join(tmp, "nonempty"), 0700); err != nil {
			t.Fatal(err)
		}
		if m, err := table.Allocate("failed.test", false, time.Minute); m.IP.IsValid() || !errors.Is(err, ErrStateStorage) {
			t.Fatalf("allocation escaped filesystem error: %+v %v", m, err)
		}
	})
}

func TestNamespaceRecoveryPoolBoundary(t *testing.T) {
	root := t.TempDir()
	legacyNamespace(t, root, [2]uint64{253, 253})
	killAt(t, root, "reserve", crashPoint{"allocations.anchor", "dir-sync", 1})
	table := openRecoveryTable(t, root, false, stateFS{})
	if !table.Recovered() || table.Stats().IPv4.ReservedOffsets != 254 || table.Stats().IPv4.Remaining != 0 {
		t.Fatal(table.Stats())
	}
	if m, err := table.Allocate("exhausted.test", false, time.Minute); m.IP.IsValid() || !errors.Is(err, ErrAddressSpace) {
		t.Fatalf("unexpected allocation beyond IPv4 boundary: %+v %v", m, err)
	}
	server := upstream(t, func(w dns.ResponseWriter, query *dns.Msg) {
		reply := new(dns.Msg).SetReply(query)
		reply.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   netip.MustParseAddr("192.0.2.1").AsSlice(),
		}}
		_ = w.WriteMsg(reply)
	})
	resolver := makeResolver(t, table, dnsConfig(server))
	reply := answerUDP(t, resolver, new(dns.Msg).SetQuestion("exhausted.test.", dns.TypeA))
	if reply.Rcode != dns.RcodeServerFailure || len(reply.Answer) != 0 {
		t.Fatalf("exhaustion exposed a real address: %v", reply)
	}
	_ = testAllocation(t, table, "last.test", true)
	if m, err := table.Allocate("exhausted.test", true, time.Minute); m.IP.IsValid() || !errors.Is(err, ErrAddressSpace) {
		t.Fatalf("unexpected allocation beyond IPv6 boundary: %+v %v", m, err)
	}
	const max = ^uint64(0)
	if end := reservationEnd(max-2, max, legacyBlockSize); end != max-1 {
		t.Fatalf("IPv6 /64 wraparound: %d", end)
	}
}
