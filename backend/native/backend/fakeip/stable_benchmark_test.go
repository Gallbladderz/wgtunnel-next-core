//go:build linux

package fakeip

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// TestStableAllocatorWorkload runs identical DNS requests with each format.
// The fixed workload can also run on an Android device from a Go test binary.
func TestStableAllocatorWorkload(t *testing.T) {
	for _, stable := range []bool{false, true} {
		t.Run(fmt.Sprintf("stable=%v", stable), func(t *testing.T) {
			root := t.TempDir()
			cfg := recoveryConfig()
			cfg.Pools.IPv4, cfg.Pools.Captured[0] = space4, space4
			now := time.Unix(1, 0)
			cfg.Clock = func() time.Time { return now }
			var fileSync, dirSync, appendSync int
			fs := stateFS{fault: func(_ string, step string) error {
				switch step {
				case "file-sync":
					fileSync++
				case "dir-sync":
					dirSync++
				case "appended":
					appendSync++
				}
				return nil
			}}
			server := testDualUpstream(t, 2, func() byte { return 7 })
			var reservations, generationSyncs uint64
			var initial, boundary, withinBlock, active, reactivate, opened []time.Duration
			var firstIPs [100]netip.Addr
			var issued, reactivated uint64
			var final FamilyStats
			for session := range 17 {
				start := time.Now()
				before := fileSync + dirSync
				table, err := openTable(cfg, func(pools [2]pool) (*ledger, error) {
					return openNamespaceLedgerVersion(root, pools, session == 0, fs, stable)
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = table.Close() })
				if session == 0 {
					fileSync, dirSync = 0, 0 // Provisioning is measured separately from DNS.
				} else {
					opened = append(opened, time.Since(start))
					generationSyncs += uint64(fileSync + dirSync - before)
				}
				r := stableDNS(t, table, server, func() uint64 { return uint64(session) }, 128)
				query := func(name string) (netip.Addr, time.Duration) {
					high := table.ledger.state.High[0]
					started := time.Now()
					ip := testA(t, r, name)
					elapsed := time.Since(started)
					if table.ledger.state.High[0] > high {
						reservations++
						boundary = append(boundary, elapsed)
					}
					return ip, elapsed
				}
				for round := range 2 {
					for i := range firstIPs {
						name := fmt.Sprintf("domain%d.test", i)
						high := table.ledger.state.High[0]
						ip, elapsed := query(name)
						if session == 0 && round == 0 {
							firstIPs[i] = ip
							if i == 0 {
								initial = append(initial, elapsed)
							} else if table.ledger.state.High[0] == high {
								withinBlock = append(withinBlock, elapsed)
							}
							_, elapsed = query(name)
							active = append(active, elapsed)
						} else if stable {
							if ip != firstIPs[i] {
								t.Fatalf("%s changed from %s to %s", name, firstIPs[i], ip)
							}
							reactivate = append(reactivate, elapsed)
						}
					}
					// The next allocation sweeps all expired entries and adds exactly
					// one unique domain per session after the first round.
					if round == 0 {
						now = now.Add(3 * time.Second)
						query(fmt.Sprintf("sweep%d.test", session))
					}
				}
				final = table.Stats().IPv4
				issued += final.IssuedThisSession
				reactivated += final.Reactivations
				_ = r.Close()
				_ = table.Close()
			}
			if stable && (issued != 117 || reactivated != 3300 || final.CatalogRecords != 117) {
				t.Fatal(issued, reactivated, final)
			}
			var catalogBytes int64
			if stable {
				info, err := os.Stat(filepath.Join(root, "geo-routing-v1", "bindings.catalog"))
				if err != nil {
					t.Fatal(err)
				}
				catalogBytes = info.Size()
			}
			t.Logf("high=%d issued=%d reactivated=%d reservation_tx=%d dns_syncs=%d catalog_append_syncs=%d generation_file_and_dir_syncs=%d catalog_bytes=%d",
				final.ReservedOffsets, issued, reactivated, reservations, uint64(fileSync+dirSync+appendSync)-generationSyncs, appendSync, generationSyncs, catalogBytes)
			for _, row := range []struct {
				name string
				data []time.Duration
			}{{"first", initial}, {"new_in_block", withinBlock}, {"new_block", boundary}, {"active", active}, {"reactivate", reactivate}, {"reopen", opened}} {
				if len(row.data) > 0 {
					slices.Sort(row.data)
					t.Logf("%s n=%d p50=%s p95=%s", row.name, len(row.data), row.data[len(row.data)/2], row.data[(len(row.data)-1)*95/100])
				}
			}
		})
	}
}

// Write a bounded, valid catalog fixture without timing individual appends.
// The measured heap and open time come from the production streaming loader.
func TestStableCatalogMemory(t *testing.T) {
	for _, counts := range [][2]int{{10_000, 10_000}, {maxIPv4Bindings, maxIPv6Bindings}} {
		t.Run(fmt.Sprint(counts), func(t *testing.T) {
			root := t.TempDir()
			cfg := TableConfig{Pools: PoolConfig{IPv4: space4, IPv6: space6, Captured: []netip.Prefix{space4, space6}}}
			table := stableTable(t, root, cfg, true, stateFS{})
			l, pools, reserved := table.ledger, table.pools, table.reserved
			path := l.catalogPath()
			_ = table.Close()
			file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			writer := bufio.NewWriterSize(file, 64<<10)
			fixture := bindingCatalog{tail: l.catalogID}
			for family, count := range counts {
				offset := uint64(0)
				for i := range count {
					offset++
					if _, excluded := reserved[pools[family].at(offset)]; excluded {
						offset++
					}
					var record [catalogRecordSize]byte
					record[0] = byte(family)
					binary.BigEndian.PutUint64(record[1:], offset)
					binary.BigEndian.PutUint64(record[9:], uint64(i+1))
					checksum := fixture.checksum(record[:41])
					copy(record[41:], checksum[:])
					if _, err := writer.Write(record[:]); err != nil {
						t.Fatal(err)
					}
					fixture.sequence++
					fixture.tail = checksum
				}
				l.state.High[family] = offset
			}
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			started := time.Now()
			catalog, err := openCatalog(l, pools, reserved)
			elapsed := time.Since(started)
			if err != nil {
				t.Fatal(err)
			}
			defer catalog.file.Close()
			runtime.GC()
			runtime.ReadMemStats(&after)
			if catalog.count != counts {
				t.Fatal(catalog.count, counts)
			}
			st, err := catalog.file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("counts=%v catalog_bytes=%d heap_delta=%d validation_time=%s", counts, st.Size(),
				int64(after.HeapAlloc)-int64(before.HeapAlloc), elapsed)
		})
	}
}
