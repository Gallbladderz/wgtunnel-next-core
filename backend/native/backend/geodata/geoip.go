package geodata

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"
)

type GeoIPCategory struct {
	Name         string
	InverseMatch bool
	Prefixes     []netip.Prefix
}

type rawGeoIPCategory struct {
	inverse bool
	entries []wireRange
}

type GeoIPDB struct {
	data       []byte
	limits     Limits
	categories map[string]*rawGeoIPCategory
	names      []string
	counts     map[string]int
	records    int
}

func ReadGeoIP(r io.Reader, limits Limits) (*GeoIPDB, error) {
	data, limits, err := readInput(r, limits)
	if err != nil {
		return nil, err
	}
	return parseGeoIP(data, limits)
}

func ReadGeoIPFile(path string, limits Limits) (*GeoIPDB, error) {
	data, limits, err := readFile(path, limits)
	if err != nil {
		return nil, err
	}
	return parseGeoIP(data, limits)
}

func parseGeoIP(data []byte, limits Limits) (*GeoIPDB, error) {
	db := &GeoIPDB{
		data:       data,
		limits:     limits,
		categories: make(map[string]*rawGeoIPCategory),
		counts:     make(map[string]int),
	}
	budget := fieldBudget{remaining: limits.MaxFields, limit: limits.MaxFields}
	decoder := wireDecoder{data: data, budget: &budget}
	for entryIndex := 1; ; entryIndex++ {
		field, ok, err := decoder.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if field.number != 1 {
			continue
		}
		if err := expectWire(field, 2); err != nil {
			return nil, err
		}
		if len(field.bytes) > limits.MaxEntryBytes {
			return nil, &LimitError{Resource: "GeoIP entry bytes", Limit: int64(limits.MaxEntryBytes)}
		}
		name, inverse, records, err := db.parseEntry(field.bytes, entryIndex, &budget)
		if err != nil {
			return nil, err
		}
		db.records += records
		db.counts[name] += records
		category := db.categories[name]
		if category == nil {
			if len(db.categories) >= limits.MaxCategories {
				return nil, &LimitError{Resource: "GeoIP categories", Limit: int64(limits.MaxCategories)}
			}
			category = new(rawGeoIPCategory)
			db.categories[name] = category
			db.names = append(db.names, name)
		} else if category.inverse != inverse {
			return nil, &RecordError{Category: name, Record: entryIndex, Err: fmt.Errorf("%w: conflicting inverse_match values", ErrInvalidRecord)}
		}
		category.inverse = inverse
		category.entries = append(category.entries, wireRange{start: decoder.offset - len(field.bytes), end: decoder.offset})
	}
	sort.Strings(db.names)
	return db, nil
}

func (db *GeoIPDB) parseEntry(data []byte, entryIndex int, budget *fieldBudget) (string, bool, int, error) {
	var name string
	var inverse bool
	record := 0
	decoder := wireDecoder{data: data, budget: budget}
	for {
		field, ok, err := decoder.next()
		if err != nil {
			return "", false, 0, &RecordError{Record: entryIndex, Err: err}
		}
		if !ok {
			break
		}
		switch field.number {
		case 1:
			if err := expectWire(field, 2); err != nil {
				return "", false, 0, &RecordError{Record: entryIndex, Err: err}
			}
			name, err = normalizeCategory(field.bytes, db.limits)
			if err != nil {
				return "", false, 0, &RecordError{Record: entryIndex, Err: err}
			}
		case 2:
			if err := expectWire(field, 2); err != nil {
				return "", false, 0, &RecordError{Category: name, Record: entryIndex, Err: err}
			}
			record++
			if record > db.limits.MaxRecords-db.records {
				return "", false, 0, &LimitError{Resource: "GeoIP records", Limit: int64(db.limits.MaxRecords)}
			}
			if _, err := parseCIDR(field.bytes, budget); err != nil {
				return "", false, 0, &RecordError{Category: name, Record: record, Err: err}
			}
		case 3:
			if err := expectWire(field, 0); err != nil {
				return "", false, 0, &RecordError{Category: name, Record: entryIndex, Err: err}
			}
			inverse = field.value != 0
		}
	}
	if name == "" {
		return "", false, 0, &RecordError{Record: entryIndex, Err: fmt.Errorf("%w: empty category", ErrInvalidRecord)}
	}
	return name, inverse, record, nil
}

func normalizeCategory(data []byte, limits Limits) (string, error) {
	if len(data) > limits.MaxStringBytes {
		return "", &LimitError{Resource: "category string bytes", Limit: int64(limits.MaxStringBytes)}
	}
	if len(data) == 0 || !utf8.Valid(data) {
		return "", fmt.Errorf("%w: invalid category string", ErrInvalidRecord)
	}
	name := strings.ToLower(strings.TrimSpace(string(data)))
	if name == "" {
		return "", fmt.Errorf("%w: empty category", ErrInvalidRecord)
	}
	return name, nil
}

func parseCIDR(data []byte, budget *fieldBudget) (netip.Prefix, error) {
	var ip []byte
	var prefix uint64
	decoder := wireDecoder{data: data, budget: budget}
	for {
		field, ok, err := decoder.next()
		if err != nil {
			return netip.Prefix{}, err
		}
		if !ok {
			break
		}
		switch field.number {
		case 1:
			if err := expectWire(field, 2); err != nil {
				return netip.Prefix{}, err
			}
			ip = field.bytes
		case 2:
			if err := expectWire(field, 0); err != nil {
				return netip.Prefix{}, err
			}
			prefix = field.value
		}
	}
	if len(ip) != 4 && len(ip) != 16 {
		return netip.Prefix{}, fmt.Errorf("%w: IP must contain 4 or 16 bytes", ErrInvalidRecord)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%w: invalid IP", ErrInvalidRecord)
	}
	bits := addr.BitLen()
	if addr.Is4In6() {
		if prefix < 96 || prefix > 128 {
			return netip.Prefix{}, fmt.Errorf("%w: IPv4-mapped IPv6 prefix must be between 96 and 128", ErrInvalidRecord)
		}
		addr = addr.Unmap()
		prefix -= 96
		bits = 32
	}
	if prefix > uint64(bits) {
		return netip.Prefix{}, fmt.Errorf("%w: prefix %d exceeds address width %d", ErrInvalidRecord, prefix, bits)
	}
	return netip.PrefixFrom(addr, int(prefix)).Masked(), nil
}

func (db *GeoIPDB) Metadata() Metadata {
	return metadataCopy(DatabaseGeoIP, len(db.data), db.records, db.names, db.counts)
}

func (db *GeoIPDB) Categories() []CategoryMetadata {
	return db.Metadata().Categories
}

func (db *GeoIPDB) Category(name string) (GeoIPCategory, error) {
	return db.CategoryWithLimit(name, db.limits.MaxRecords)
}

// CategoryRecordCount returns the serialized record count before filtering
// and deduplication, for callers that budget category scan work.
func (db *GeoIPDB) CategoryRecordCount(name string) (int, error) {
	normalized, err := normalizeCategory([]byte(name), db.limits)
	if err != nil {
		return 0, err
	}
	count, ok := db.counts[normalized]
	if !ok {
		return 0, &CategoryNotFoundError{Category: normalized}
	}
	return count, nil
}

// CategoryWithLimit bounds the number of unique matching records retained.
// A zero limit permits an empty result.
func (db *GeoIPDB) CategoryWithLimit(name string, maxRecords int) (GeoIPCategory, error) {
	if maxRecords < 0 {
		return GeoIPCategory{}, ErrInvalidLimits
	}
	normalized, err := normalizeCategory([]byte(name), db.limits)
	if err != nil {
		return GeoIPCategory{}, err
	}
	raw := db.categories[normalized]
	if raw == nil {
		return GeoIPCategory{}, &CategoryNotFoundError{Category: normalized}
	}
	result := GeoIPCategory{Name: normalized, InverseMatch: raw.inverse}
	seen := make(map[netip.Prefix]struct{})
	for _, entry := range raw.entries {
		budget := fieldBudget{remaining: db.limits.MaxFields, limit: db.limits.MaxFields}
		decoder := wireDecoder{data: db.data[entry.start:entry.end], budget: &budget}
		for {
			field, ok, err := decoder.next()
			if err != nil {
				return GeoIPCategory{}, err
			}
			if !ok {
				break
			}
			if field.number != 2 {
				continue
			}
			if err := expectWire(field, 2); err != nil {
				return GeoIPCategory{}, err
			}
			prefix, err := parseCIDR(field.bytes, &budget)
			if err != nil {
				return GeoIPCategory{}, err
			}
			if _, exists := seen[prefix]; exists {
				continue
			}
			if len(result.Prefixes) >= maxRecords {
				return GeoIPCategory{}, &LimitError{Resource: "GeoIP category result records", Limit: int64(maxRecords)}
			}
			seen[prefix] = struct{}{}
			result.Prefixes = append(result.Prefixes, prefix)
		}
	}
	return result, nil
}
