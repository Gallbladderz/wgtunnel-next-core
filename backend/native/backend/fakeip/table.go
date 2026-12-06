package fakeip

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/wgtunnel/backend/routing"
)

const mappingBudget = 768 // Conservative accounting per live entry.
const referenceBudget = 128

type TableConfig struct {
	Pools                      PoolConfig
	MaxMappings, MaxReferences int
	MaxBytes                   int
	Clock                      func() time.Time
	RequireAnchor              bool
}

// Mapping contains the canonical query name and the generation that issued IP.
type Mapping struct {
	Domain     string
	IP         netip.Addr
	Generation uint64
	Expires    time.Time
}

type tableKey struct {
	domain string
	family int
}

type entry struct {
	Mapping
	key   tableKey
	refs  int
	index int
}

// Table owns one DNS/mapping generation. Issued addresses are never recycled.
type Table struct {
	mu                                     sync.Mutex
	ledger                                 *ledger
	catalog                                *bindingCatalog
	pools                                  [2]pool
	next, issued                           [2]uint64
	reactivated                            [2]uint64
	reserved                               map[netip.Addr]struct{}
	byName                                 map[tableKey]*entry
	byIP                                   map[netip.Addr]*entry
	expiry                                 expiryQueue
	maxMappings, maxReferences, references int
	clock                                  func() time.Time
	life                                   context.Context
	cancel                                 context.CancelFunc
	failed                                 error
}

func OpenTable(path string, cfg TableConfig) (*Table, error) {
	return openTable(cfg, func(pools [2]pool) (*ledger, error) {
		return openLedger(path, pools, cfg.RequireAnchor, stateFS{})
	})
}

// OpenNamespaceTable opens the fixed, anchored Geo Routing namespace. Only
// explicit first use can create a marker. A durable initialization intent can
// be completed on a subsequent open without requesting first use again.
func OpenNamespaceTable(root string, cfg TableConfig, initialize bool) (*Table, error) {
	return openTable(cfg, func(pools [2]pool) (*ledger, error) {
		return openNamespaceLedger(root, pools, initialize, stateFS{})
	})
}

func openTable(cfg TableConfig, open func([2]pool) (*ledger, error)) (*Table, error) {
	pools, err := validatePools(cfg.Pools)
	if err != nil {
		return nil, err
	}
	setDefault(&cfg.MaxMappings, 16384)
	setDefault(&cfg.MaxReferences, 4096)
	setDefault(&cfg.MaxBytes, 16<<20)
	if cfg.MaxMappings < 1 || cfg.MaxMappings > 1<<20 || cfg.MaxReferences < 1 || cfg.MaxReferences > 1<<20 || cfg.MaxBytes < 1 ||
		int64(cfg.MaxMappings)*mappingBudget+int64(cfg.MaxReferences)*referenceBudget+
			int64(len(cfg.Pools.ResolverAddresses)+2)*64 > int64(cfg.MaxBytes) {
		return nil, ErrConfig
	}
	l, err := open(pools)
	if err != nil {
		return nil, err
	}
	reserved := map[netip.Addr]struct{}{virtualDNS4: {}, virtualDNS6: {}}
	for _, addr := range cfg.Pools.ResolverAddresses {
		reserved[addr.Unmap()] = struct{}{}
	}
	var catalog *bindingCatalog
	if l.catalogID != ([32]byte{}) {
		catalog, err = openCatalog(l, pools, reserved)
		if err != nil {
			l.close()
			return nil, err
		}
	}
	if err := l.advanceGeneration(); err != nil {
		if catalog != nil {
			catalog.file.Close()
		}
		l.close()
		return nil, err
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	life, cancel := context.WithCancel(context.Background())
	t := &Table{
		ledger: l, catalog: catalog, pools: pools, reserved: reserved,
		byName: make(map[tableKey]*entry), byIP: make(map[netip.Addr]*entry),
		maxMappings: cfg.MaxMappings, maxReferences: cfg.MaxReferences,
		clock: cfg.Clock, life: life, cancel: cancel,
	}
	for i, high := range l.state.High {
		t.next[i] = high + 1
	}
	return t, nil
}

func setDefault(value *int, fallback int) {
	if *value == 0 {
		*value = fallback
	}
}

func (t *Table) enabledFamily(ipv6 bool) bool {
	return t.pools[familyIndex(ipv6)].prefix.IsValid()
}

func familyIndex(ipv6 bool) int {
	if ipv6 {
		return 1
	}
	return 0
}

func (t *Table) Allocate(domain string, ipv6 bool, ttl time.Duration) (Mapping, error) {
	name, err := routing.NormalizeDomainName(domain)
	if err != nil {
		return Mapping{}, err
	}
	if ttl <= 0 {
		return Mapping{}, ErrConfig
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failed != nil {
		return Mapping{}, t.failed
	}
	if err := t.life.Err(); err != nil {
		return Mapping{}, ErrClosed
	}
	family := familyIndex(ipv6)
	key := tableKey{domain: name, family: family}
	now := t.clock()
	if e := t.byName[key]; e != nil {
		if t.catalog != nil && !e.Expires.After(now) {
			t.reactivated[family]++
		}
		e.Expires = now.Add(ttl)
		if e.index >= 0 {
			heap.Fix(&t.expiry, e.index)
		}
		return e.Mapping, nil
	}
	for len(t.expiry) > 0 && !t.expiry[0].Expires.After(now) {
		e := heap.Pop(&t.expiry).(*entry)
		delete(t.byName, e.key)
		delete(t.byIP, e.IP)
	}
	if len(t.byName) == t.maxMappings {
		return Mapping{}, ErrMappingCapacity
	}
	addr, err := t.binding(name, family)
	if err != nil {
		return Mapping{}, err
	}
	e := &entry{
		Mapping: Mapping{name, addr, t.ledger.state.Generation, now.Add(ttl)},
		key:     key,
	}
	t.byName[key], t.byIP[addr] = e, e
	heap.Push(&t.expiry, e)
	return e.Mapping, nil
}

func (t *Table) binding(name string, i int) (netip.Addr, error) {
	p := t.pools[i]
	if t.catalog == nil {
		offset, err := t.nextOffset(i)
		if err != nil {
			return netip.Addr{}, err
		}
		t.issued[i]++
		return p.at(offset), nil
	}
	digest := t.catalog.digest(i, name)
	if offset := t.catalog.offsets[i][digest]; offset != 0 {
		t.reactivated[i]++
		return p.at(offset), nil
	}
	if t.catalog.count[i] == t.catalog.capacity[i] {
		if usableOffsets(p, t.next[i], t.reserved) == 0 {
			return netip.Addr{}, ErrAddressSpace
		}
		return netip.Addr{}, ErrCatalogCapacity
	}
	offset, err := t.nextOffset(i)
	if err != nil {
		return netip.Addr{}, err
	}
	if err := t.catalog.append(i, offset, digest); err != nil {
		t.failed = err
		t.cancel()
		return netip.Addr{}, err
	}
	t.issued[i]++
	return p.at(offset), nil
}

func (t *Table) nextOffset(i int) (uint64, error) {
	p := t.pools[i]
	// Offset zero and the last offset are reserved in each family.
	for t.next[i] < p.last {
		if t.next[i] > t.ledger.state.High[i] {
			state := t.ledger.state
			state.High[i] = reservationEnd(state.High[i], p.last, t.ledger.blockSize())
			if err := t.ledger.persist(state); err != nil {
				t.failed = err
				t.cancel()
				return 0, err
			}
		}
		offset := t.next[i]
		t.next[i]++
		if _, reserved := t.reserved[p.at(offset)]; !reserved {
			return offset, nil
		}
	}
	return 0, ErrAddressSpace
}

// high is below last-1. Bound the increment before adding it, including for
// the /64 pool where last is MaxUint64.
func reservationEnd(high, last, blockSize uint64) uint64 {
	return high + min(blockSize, last-high-1)
}

// Recovered reports whether opening the table completed a pending transaction.
func (t *Table) Recovered() bool { return t.ledger.recovered }

// FamilyStats includes the unused part of the current reserved block in Remaining.
type FamilyStats struct {
	ReservedOffsets, Remaining, IssuedThisSession uint64
	NewBindings, Reactivations                    uint64
	CatalogRecords, CatalogCapacity               int
	Enabled, LowSpace, Exhausted, CatalogFull     bool
}

type TableStats struct {
	IPv4, IPv6           FamilyStats
	Generation           uint64
	Mappings, References int
}

var (
	ErrMappingCapacity = fmt.Errorf("%w: live mapping limit", ErrExhausted)
	ErrAddressSpace    = fmt.Errorf("%w: persistent address space", ErrExhausted)
	ErrCatalogCapacity = fmt.Errorf("%w: stable binding catalog limit", ErrExhausted)
)

func (t *Table) Stats() TableStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	var stats [2]FamilyStats
	for i, pool := range t.pools {
		if pool.last == 0 {
			continue
		}
		remaining := usableOffsets(pool, t.next[i], t.reserved)
		stats[i] = FamilyStats{
			Enabled: true, ReservedOffsets: t.ledger.state.High[i], Remaining: remaining,
			IssuedThisSession: t.issued[i], Exhausted: remaining == 0,
		}
		if i == 0 {
			stats[i].LowSpace = remaining <= max(4096, usableOffsets(pool, 1, t.reserved)/20)
		}
		if t.catalog != nil {
			stats[i].NewBindings, stats[i].Reactivations = t.issued[i], t.reactivated[i]
			stats[i].CatalogRecords, stats[i].CatalogCapacity = t.catalog.count[i], t.catalog.capacity[i]
			stats[i].CatalogFull = t.catalog.count[i] == t.catalog.capacity[i]
		}
	}
	return TableStats{stats[0], stats[1], t.ledger.state.Generation, len(t.byName), t.references}
}

func usableOffsets(p pool, next uint64, reserved map[netip.Addr]struct{}) uint64 {
	if next >= p.last {
		return 0
	}
	remaining := p.last - next
	first, last := p.at(next), p.at(p.last)
	for addr := range reserved {
		if p.prefix.Contains(addr) && addr.Compare(first) >= 0 && addr.Compare(last) < 0 {
			remaining--
		}
	}
	return remaining
}

func (t *Table) Lookup(ip netip.Addr) (Mapping, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, err := t.lookup(ip)
	if err != nil {
		return Mapping{}, err
	}
	return e.Mapping, nil
}

func (t *Table) lookup(ip netip.Addr) (*entry, error) {
	if t.life.Err() != nil {
		return nil, ErrClosed
	}
	e := t.byIP[ip.Unmap()]
	if e == nil || !e.Expires.After(t.clock()) {
		return nil, ErrUnknown
	}
	return e, nil
}

// acquire pins the current mapping even if it expires before the flow closes.
func (t *Table) acquire(ip netip.Addr) (*reference, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, err := t.lookup(ip)
	if err != nil {
		return nil, err
	}
	if t.references == t.maxReferences {
		return nil, ErrBusy
	}
	if e.refs == 0 {
		heap.Remove(&t.expiry, e.index)
	}
	e.refs++
	t.references++
	return &reference{table: t, entry: e, mapping: e.Mapping}, nil
}

type reference struct {
	table   *Table
	entry   *entry
	mapping Mapping
	once    sync.Once
}

func (r *reference) release() {
	r.once.Do(func() {
		t, e := r.table, r.entry
		t.mu.Lock()
		defer t.mu.Unlock()
		t.references--
		e.refs--
		if e.refs != 0 || t.life.Err() != nil {
			return
		}
		if e.Expires.After(t.clock()) {
			heap.Push(&t.expiry, e)
		} else {
			delete(t.byName, e.key)
			delete(t.byIP, e.IP)
		}
	})
}

func (t *Table) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cancel()
	t.byName = nil
	t.byIP = nil
	t.expiry = nil
	if t.ledger.lock == nil {
		return nil
	}
	var err error
	if t.catalog != nil {
		err = t.catalog.file.Close()
		t.catalog.offsets = [2]map[[32]byte]uint64{}
		clear(t.catalog.key[:])
	}
	return errors.Join(err, t.ledger.close())
}

type expiryQueue []*entry

func (q expiryQueue) Len() int           { return len(q) }
func (q expiryQueue) Less(i, j int) bool { return q[i].Expires.Before(q[j].Expires) }
func (q expiryQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}
func (q *expiryQueue) Push(value any) {
	e := value.(*entry)
	e.index = len(*q)
	*q = append(*q, e)
}
func (q *expiryQueue) Pop() any {
	last := len(*q) - 1
	e := (*q)[last]
	(*q)[last] = nil
	*q = (*q)[:last]
	e.index = -1
	return e
}
