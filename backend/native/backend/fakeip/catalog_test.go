//go:build linux

package fakeip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func stableTable(tb testing.TB, root string, cfg TableConfig, initialize bool, fs stateFS) *Table {
	tb.Helper()
	table, err := openTable(cfg, func(pools [2]pool) (*ledger, error) {
		return openNamespaceLedger(root, pools, initialize, fs)
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = table.Close() })
	return table
}

func TestStableBindingsLifecycle(t *testing.T) {
	root := t.TempDir()
	cfg := recoveryConfig()
	now := time.Unix(1, 0)
	cfg.Clock = func() time.Time { return now }
	writes := 0
	fs := stateFS{fault: func(_, step string) error {
		if step == "file-sync" || step == "appended" {
			writes++
		}
		return nil
	}}
	table := stableTable(t, root, cfg, true, fs)
	first := testAllocation(t, table, "BÜCHER.test.", false)
	second := testAllocation(t, table, "other.test", false)
	first6 := testAllocation(t, table, "BÜCHER.test.", true)
	if first.IP == second.IP || first.IP == first6.IP || first.Domain != "xn--bcher-kva.test" {
		t.Fatal(first, second, first6)
	}
	before := writes
	if hit := testAllocation(t, table, "XN--BCHER-KVA.TEST", false); hit.IP != first.IP || writes != before {
		t.Fatal(hit, writes)
	}
	ref, err := table.acquire(first.IP)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := table.Lookup(first.IP); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	// This active reference is excluded from heap cleanup; the unpinned mapping is removed.
	testAllocation(t, table, "cleaner.test", false)
	if table.byName[tableKey{second.Domain, 0}] != nil || ref.mapping != first {
		t.Fatal("heap cleanup removed a pinned snapshot or kept an expired mapping")
	}
	before = writes
	for _, old := range []Mapping{first, second, first6} {
		if fresh := testAllocation(t, table, old.Domain, old.IP.Is6()); fresh.IP != old.IP || !fresh.Expires.After(now) {
			t.Fatal(fresh, old)
		}
	}
	if stats := table.Stats(); stats.IPv4.Reactivations != 2 || stats.IPv6.Reactivations != 1 || writes != before {
		t.Fatal(stats, writes)
	}
	ref.release()
	path := table.ledger.catalogPath()
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != catalogHeaderSize+4*catalogRecordSize ||
		bytes.Contains(data, []byte(first.Domain)) || bytes.Contains(data, []byte(second.Domain)) {
		t.Fatalf("unexpected private catalog contents or size: %d, %v", len(data), err)
	}
	table = stableTable(t, root, cfg, false, fs)
	before = writes
	if _, err := table.Lookup(first.IP); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	if fresh := testAllocation(t, table, first.Domain, false); fresh.IP != first.IP || fresh.Generation != first.Generation+1 || writes != before {
		t.Fatal(fresh, writes)
	}
}

func TestStableBindingsConcurrent(t *testing.T) {
	table := stableTable(t, t.TempDir(), recoveryConfig(), true, stateFS{})
	var wg sync.WaitGroup
	var answers [120]Mapping
	for i := range answers {
		wg.Go(func() {
			name := fmt.Sprintf("domain%d.test", i%30)
			mapping, err := table.Allocate(name, false, time.Minute)
			if err != nil {
				t.Error(err)
			}
			answers[i] = mapping
		})
	}
	wg.Wait()
	owners := make(map[netip.Addr]string)
	for i, m := range answers {
		if previous := owners[m.IP]; previous != "" && previous != m.Domain {
			t.Fatalf("%s changed owner", m.IP)
		}
		owners[m.IP] = m.Domain
		if m.IP != answers[i%30].IP {
			t.Fatalf("%s changed address", m.Domain)
		}
	}
	if stats := table.Stats().IPv4; len(owners) != 30 || stats.NewBindings != 30 || stats.CatalogRecords != 30 {
		t.Fatal(stats)
	}
}

func TestStableCatalogCapacityIndependent(t *testing.T) {
	table := stableTable(t, t.TempDir(), recoveryConfig(), true, stateFS{})
	// Exercise independent budgets without issuing tens of thousands of DNS responses.
	table.catalog.capacity[1] = 1
	known := testAllocation(t, table, "known.test", true)
	if _, err := table.Allocate("new.test", true, time.Minute); !errors.Is(err, ErrCatalogCapacity) {
		t.Fatal(err)
	}
	if testAllocation(t, table, "known.test", true).IP != known.IP ||
		!table.Stats().IPv6.CatalogFull || table.Stats().IPv6.Exhausted {
		t.Fatal(table.Stats())
	}
	testAllocation(t, table, "new.test", false)
}

func TestStableCatalogCorruption(t *testing.T) {
	for _, kind := range []string{"missing", "header", "foreign-header", "record", "torn", "digest", "offset", "beyond-high", "reserved", "family", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			cfg := recoveryConfig()
			cfg.Pools.ResolverAddresses = []netip.Addr{netip.MustParseAddr("198.18.1.3")}
			table := stableTable(t, root, cfg, true, stateFS{})
			testAllocation(t, table, "first.test", false)
			testAllocation(t, table, "second.test", false)
			path := table.ledger.catalogPath()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "missing" {
				err = os.Remove(path)
			} else if kind == "oversized" {
				err = os.Truncate(path, int64(maxCatalogBytes)+catalogRecordSize)
			} else {
				last := data[catalogHeaderSize+catalogRecordSize:]
				first := data[catalogHeaderSize : catalogHeaderSize+catalogRecordSize]
				switch kind {
				case "header":
					data[catalogHeaderSize-1] ^= 1
				case "foreign-header":
					data[len(catalogMagic)] ^= 1
				case "record":
					last[len(last)-1] ^= 1
				case "torn":
					data = data[:len(data)-1]
				default:
					switch kind {
					case "digest":
						copy(last[9:], first[9:41])
					case "offset":
						copy(last[1:9], first[1:9])
					case "beyond-high":
						binary.BigEndian.PutUint64(last[1:], stableBlockSize+1)
					case "reserved":
						binary.BigEndian.PutUint64(last[1:], 3)
					case "family":
						last[0] = 2
					}
					prior := bindingCatalog{sequence: 1, tail: [32]byte(first[41:])}
					checksum := prior.checksum(last[:41])
					copy(last[41:], checksum[:])
				}
				err = os.WriteFile(path, data, 0600)
			}
			if err != nil || table.Close() != nil {
				t.Fatal(err)
			}
			want := ErrStateCorrupt
			if kind == "missing" {
				want = ErrStateMissing
			} else if kind == "foreign-header" {
				want = ErrStateNamespace
			}
			if _, err := OpenNamespaceTable(root, cfg, true); !errors.Is(err, want) {
				t.Fatalf("want %v, got %v", want, err)
			}
		})
	}
}

func TestStableCatalogValidPrefixRollbackRetiresLostOffsets(t *testing.T) {
	root := t.TempDir()
	table := stableTable(t, root, recoveryConfig(), true, stateFS{})
	retained := testAllocation(t, table, "retain.test", false)
	lost := testAllocation(t, table, "lost.test", false)
	path := table.ledger.catalogPath()
	_ = table.Close()
	if err := os.Truncate(path, int64(catalogHeaderSize+catalogRecordSize)); err != nil {
		t.Fatal(err)
	}
	table = stableTable(t, root, recoveryConfig(), false, stateFS{})
	if _, err := table.Lookup(lost.IP); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	if got := testAllocation(t, table, retained.Domain, false); got.IP != retained.IP {
		t.Fatal(got)
	}
	if got := testAllocation(t, table, "different.test", false); got.IP != table.pools[0].at(stableBlockSize+1) {
		t.Fatal(got, lost)
	}
	if got := testAllocation(t, table, lost.Domain, false); got.IP == lost.IP {
		t.Fatal("lost offset was allocated again")
	}
}

func TestStableBindingStorageFailure(t *testing.T) {
	for _, failure := range []struct {
		step string
		err  error
	}{{"append", syscall.ENOSPC}, {"sync-append", syscall.EIO}} {
		t.Run(failure.step, func(t *testing.T) {
			root := t.TempDir()
			fs := stateFS{fault: func(path, step string) error {
				if filepath.Base(path) == "bindings.catalog" && step == failure.step {
					return failure.err
				}
				return nil
			}}
			table := stableTable(t, root, recoveryConfig(), true, fs)
			if m, err := table.Allocate("interrupted.test", false, time.Minute); m.IP.IsValid() || !errors.Is(err, failure.err) || !errors.Is(err, ErrStateStorage) {
				t.Fatal(m, err)
			}
			if _, err := table.Allocate("different.test", false, time.Minute); !errors.Is(err, ErrStateStorage) {
				t.Fatal(err)
			}
			_ = table.Close()
			table = stableTable(t, root, recoveryConfig(), false, stateFS{})
			if got := testAllocation(t, table, "different.test", false); got.IP != table.pools[0].at(stableBlockSize+1) {
				t.Fatal(got)
			}
		})
	}
}

func TestStableBindingProcessDeath(t *testing.T) {
	for _, step := range []string{"append", "sync-append", "appended"} {
		t.Run(step, func(t *testing.T) {
			root := t.TempDir()
			cfg := recoveryConfig()
			table := stableTable(t, root, cfg, true, stateFS{})
			potential := table.pools[0].at(1)
			_ = table.Close()
			killAt(t, root, "stable-append", crashPoint{"bindings.catalog", step, 1})
			table = stableTable(t, root, cfg, false, stateFS{})
			if _, err := table.Lookup(potential); !errors.Is(err, ErrUnknown) {
				t.Fatal(err)
			}
			if got := testAllocation(t, table, "owner-test.test", false); got.IP == potential {
				t.Fatal("potentially issued offset reused by another domain")
			}
			if got := testAllocation(t, table, "interrupted.test", false); (got.IP == potential) != (step != "append") {
				t.Fatal(got, potential)
			}
		})
	}
}

func TestStableMigration(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(fmt.Sprint(pending), func(t *testing.T) {
			root := t.TempDir()
			old := openRecoveryTable(t, root, true, stateFS{})
			stale := testAllocation(t, old, "legacy.test", false)
			namespace := old.ledger.namespace
			_ = old.Close()
			wantHigh, wantGeneration := uint64(64), stale.Generation+1
			if pending {
				killAt(t, root, "reserve", crashPoint{"allocations.anchor", "rename", 1})
				wantHigh, wantGeneration = 128, wantGeneration+1
			}
			table := stableTable(t, root, recoveryConfig(), false, stateFS{})
			if table.ledger.namespace != namespace || table.ledger.state.High[0] != wantHigh || table.ledger.state.Generation != wantGeneration {
				t.Fatal(table.Stats())
			}
			if got := testAllocation(t, table, stale.Domain, false); got.IP != table.pools[0].at(wantHigh+1) {
				t.Fatal(got, stale)
			}
			_ = table.Close()
			paths := []string{table.ledger.journal, table.ledger.path, table.ledger.path + ".anchor", table.ledger.catalogPath()}
			before := make([][]byte, len(paths))
			for i, path := range paths {
				before[i], _ = os.ReadFile(path)
			}
			pools, _ := validatePools(recoveryConfig().Pools)
			if _, err := openNamespaceLedgerVersion(root, pools, true, stateFS{}, false); !errors.Is(err, ErrState) {
				t.Fatal("FIP2 accepted FIP3", err)
			}
			for i, path := range paths {
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before[i], after) {
					t.Fatal("downgrade changed state", err)
				}
			}
		})
	}
}

func TestStableMigrationPublicationAndRepeatedRecovery(t *testing.T) {
	run := func(t *testing.T, point crashPoint) {
		root := t.TempDir()
		old := openRecoveryTable(t, root, true, stateFS{})
		testAllocation(t, old, "legacy.test", false)
		_ = old.Close()
		killAt(t, root, "stable-open", point)
		table := stableTable(t, root, recoveryConfig(), false, stateFS{})
		if got := testAllocation(t, table, "new.test", false); got.IP != table.pools[0].at(65) || table.Stats().IPv4.ReservedOffsets != 64+stableBlockSize {
			t.Fatal(got, table.Stats())
		}
	}
	publicationPoints(t, run)
	for _, step := range []string{"create", "write", "file-sync", "rename", "dir-sync"} {
		t.Run("catalog/"+step, func(t *testing.T) { run(t, crashPoint{"bindings.catalog", step, 1}) })
	}
	t.Run("multiple", func(t *testing.T) {
		root := t.TempDir()
		old := openRecoveryTable(t, root, true, stateFS{})
		testAllocation(t, old, "legacy.test", false)
		_ = old.Close()
		for _, point := range []crashPoint{{markerName, "rename", 1}, {"bindings.catalog", "file-sync", 1},
			{"allocations.anchor", "rename", 1}, {"allocations", "rename", 1}, {markerName, "file-sync", 1}} {
			killAt(t, root, "stable-open", point)
		}
		table := stableTable(t, root, recoveryConfig(), false, stateFS{})
		if !table.Recovered() || table.Stats().IPv4.CatalogRecords != 0 {
			t.Fatal(table.Stats())
		}
		if got := testAllocation(t, table, "distinct.test", false); got.IP != table.pools[0].at(65) {
			t.Fatal(got)
		}
	})
}

func TestStableReservationRecoveryPreservesBindings(t *testing.T) {
	root := t.TempDir()
	cfg := recoveryConfig()
	table := stableTable(t, root, cfg, true, stateFS{})
	known := testAllocation(t, table, "existing.test", false)
	_ = table.Close()
	killAt(t, root, "stable-reserve", crashPoint{"allocations.anchor", "rename", 1})
	killAt(t, root, "stable-open", crashPoint{"allocations", "rename", 1})
	table = stableTable(t, root, cfg, false, stateFS{})
	if !table.Recovered() || table.Stats().IPv4.ReservedOffsets != 2*stableBlockSize {
		t.Fatal(table.Stats())
	}
	if fresh := testAllocation(t, table, known.Domain, false); fresh.IP != known.IP {
		t.Fatal(fresh, known)
	}
	if fresh := testAllocation(t, table, "different.test", false); fresh.IP != table.pools[0].at(2*stableBlockSize+1) {
		t.Fatal(fresh)
	}
}
