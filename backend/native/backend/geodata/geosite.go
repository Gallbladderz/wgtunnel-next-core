package geodata

import (
	"encoding/binary"
	"fmt"
	"io"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"
)

type DomainType uint8

const (
	DomainPlain DomainType = iota
	DomainRegex
	DomainRootDomain
	DomainFull
)

type AttributeKind uint8

const (
	AttributeUnset AttributeKind = iota
	AttributeBool
	AttributeInt
)

type Attribute struct {
	Key  string
	Kind AttributeKind
	Bool bool
	Int  int64
}

type Domain struct {
	Type       DomainType
	Value      string
	Attributes []Attribute
}

type AttributeFilter struct {
	Require []string
	Exclude []string
}

type GeoSiteSelector struct {
	Category string
	Filter   AttributeFilter
}

type GeoSiteCategory struct {
	Name    string
	Domains []Domain
}

type rawGeoSiteCategory struct {
	entries []wireRange
}

type GeoSiteDB struct {
	data       []byte
	limits     Limits
	categories map[string]*rawGeoSiteCategory
	names      []string
	counts     map[string]int
	records    int
}

func ReadGeoSite(r io.Reader, limits Limits) (*GeoSiteDB, error) {
	data, limits, err := readInput(r, limits)
	if err != nil {
		return nil, err
	}
	return parseGeoSite(data, limits)
}

func ReadGeoSiteFile(path string, limits Limits) (*GeoSiteDB, error) {
	data, limits, err := readFile(path, limits)
	if err != nil {
		return nil, err
	}
	return parseGeoSite(data, limits)
}

func parseGeoSite(data []byte, limits Limits) (*GeoSiteDB, error) {
	db := &GeoSiteDB{
		data:       data,
		limits:     limits,
		categories: make(map[string]*rawGeoSiteCategory),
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
			return nil, &LimitError{Resource: "GeoSite entry bytes", Limit: int64(limits.MaxEntryBytes)}
		}
		name, records, err := db.parseEntry(field.bytes, entryIndex, &budget)
		if err != nil {
			return nil, err
		}
		db.records += records
		db.counts[name] += records
		category := db.categories[name]
		if category == nil {
			if len(db.categories) >= limits.MaxCategories {
				return nil, &LimitError{Resource: "GeoSite categories", Limit: int64(limits.MaxCategories)}
			}
			category = new(rawGeoSiteCategory)
			db.categories[name] = category
			db.names = append(db.names, name)
		}
		category.entries = append(category.entries, wireRange{start: decoder.offset - len(field.bytes), end: decoder.offset})
	}
	sort.Strings(db.names)
	return db, nil
}

func (db *GeoSiteDB) parseEntry(data []byte, entryIndex int, budget *fieldBudget) (string, int, error) {
	var name string
	records := 0
	decoder := wireDecoder{data: data, budget: budget}
	for {
		field, ok, err := decoder.next()
		if err != nil {
			return "", 0, &RecordError{Record: entryIndex, Err: err}
		}
		if !ok {
			break
		}
		switch field.number {
		case 1:
			if err := expectWire(field, 2); err != nil {
				return "", 0, &RecordError{Record: entryIndex, Err: err}
			}
			name, err = normalizeCategory(field.bytes, db.limits)
			if err != nil {
				return "", 0, &RecordError{Record: entryIndex, Err: err}
			}
		case 2:
			if err := expectWire(field, 2); err != nil {
				return "", 0, &RecordError{Category: name, Record: entryIndex, Err: err}
			}
			records++
			if records > db.limits.MaxRecords-db.records {
				return "", 0, &LimitError{Resource: "GeoSite records", Limit: int64(db.limits.MaxRecords)}
			}
			if _, err := parseDomain(field.bytes, budget, db.limits, true); err != nil {
				return "", 0, &RecordError{Category: name, Record: records, Err: err}
			}
		}
	}
	if name == "" {
		return "", 0, &RecordError{Record: entryIndex, Err: fmt.Errorf("%w: empty category", ErrInvalidRecord)}
	}
	return name, records, nil
}

func parseDomain(data []byte, budget *fieldBudget, limits Limits, validateRegex bool) (Domain, error) {
	var domain Domain
	var value []byte
	attributes := 0
	decoder := wireDecoder{data: data, budget: budget}
	for {
		field, ok, err := decoder.next()
		if err != nil {
			return Domain{}, err
		}
		if !ok {
			break
		}
		switch field.number {
		case 1:
			if err := expectWire(field, 0); err != nil {
				return Domain{}, err
			}
			if field.value > uint64(DomainFull) {
				return Domain{}, fmt.Errorf("%w: %d", ErrUnknownDomainType, field.value)
			}
			domain.Type = DomainType(field.value)
		case 2:
			if err := expectWire(field, 2); err != nil {
				return Domain{}, err
			}
			value = field.bytes
		case 3:
			if err := expectWire(field, 2); err != nil {
				return Domain{}, err
			}
			attributes++
			if attributes > limits.MaxAttributes {
				return Domain{}, &LimitError{Resource: "domain attributes", Limit: int64(limits.MaxAttributes)}
			}
			attribute, err := parseAttribute(field.bytes, budget, limits)
			if err != nil {
				return Domain{}, err
			}
			domain.Attributes = append(domain.Attributes, attribute)
		}
	}
	if len(value) > limits.MaxStringBytes {
		return Domain{}, &LimitError{Resource: "domain value bytes", Limit: int64(limits.MaxStringBytes)}
	}
	if len(value) == 0 || !utf8.Valid(value) {
		return Domain{}, fmt.Errorf("%w: invalid domain value", ErrInvalidRecord)
	}
	domain.Value = string(value)
	if validateRegex && domain.Type == DomainRegex {
		if _, err := syntax.Parse(domain.Value, syntax.Perl); err != nil {
			return Domain{}, fmt.Errorf("%w: %v", ErrInvalidRegex, err)
		}
	}
	sort.Slice(domain.Attributes, func(i, j int) bool {
		return attributeLess(domain.Attributes[i], domain.Attributes[j])
	})
	domain.Attributes = deduplicateAttributes(domain.Attributes)
	return domain, nil
}

func parseAttribute(data []byte, budget *fieldBudget, limits Limits) (Attribute, error) {
	var attribute Attribute
	var key []byte
	decoder := wireDecoder{data: data, budget: budget}
	for {
		field, ok, err := decoder.next()
		if err != nil {
			return Attribute{}, err
		}
		if !ok {
			break
		}
		switch field.number {
		case 1:
			if err := expectWire(field, 2); err != nil {
				return Attribute{}, err
			}
			key = field.bytes
		case 2:
			if err := expectWire(field, 0); err != nil {
				return Attribute{}, err
			}
			attribute.Kind = AttributeBool
			attribute.Bool = field.value != 0
			attribute.Int = 0
		case 3:
			if err := expectWire(field, 0); err != nil {
				return Attribute{}, err
			}
			attribute.Kind = AttributeInt
			attribute.Int = int64(field.value)
			attribute.Bool = false
		}
	}
	if len(key) > limits.MaxStringBytes {
		return Attribute{}, &LimitError{Resource: "attribute key bytes", Limit: int64(limits.MaxStringBytes)}
	}
	if len(key) == 0 || !utf8.Valid(key) {
		return Attribute{}, fmt.Errorf("%w: invalid attribute key", ErrInvalidRecord)
	}
	attribute.Key = string(key)
	return attribute, nil
}

func attributeLess(a, b Attribute) bool {
	if a.Key != b.Key {
		return a.Key < b.Key
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Kind == AttributeBool {
		return !a.Bool && b.Bool
	}
	if a.Kind == AttributeInt {
		return a.Int < b.Int
	}
	return false
}

func sameAttribute(a, b Attribute) bool {
	return a.Key == b.Key && a.Kind == b.Kind && a.Bool == b.Bool && a.Int == b.Int
}

func deduplicateAttributes(attributes []Attribute) []Attribute {
	if len(attributes) < 2 {
		return attributes
	}
	out := attributes[:1]
	for _, attribute := range attributes[1:] {
		if !sameAttribute(out[len(out)-1], attribute) {
			out = append(out, attribute)
		}
	}
	return out
}

func hasAttribute(domain Domain, key string) bool {
	for _, attribute := range domain.Attributes {
		if strings.EqualFold(attribute.Key, key) {
			return true
		}
	}
	return false
}

func matchesFilter(domain Domain, filter AttributeFilter) bool {
	for _, key := range filter.Require {
		if !hasAttribute(domain, key) {
			return false
		}
	}
	for _, key := range filter.Exclude {
		if hasAttribute(domain, key) {
			return false
		}
	}
	return true
}

func appendKeyString(key []byte, value string) []byte {
	key = binary.AppendUvarint(key, uint64(len(value)))
	return append(key, value...)
}

func domainKey(domain Domain) string {
	key := make([]byte, 0, len(domain.Value)+16*len(domain.Attributes)+8)
	key = append(key, byte(domain.Type))
	key = appendKeyString(key, domain.Value)
	for _, attribute := range domain.Attributes {
		key = appendKeyString(key, attribute.Key)
		key = append(key, byte(attribute.Kind))
		var value [8]byte
		binary.BigEndian.PutUint64(value[:], uint64(attribute.Int))
		if attribute.Kind == AttributeBool && attribute.Bool {
			value[7] = 1
		}
		key = append(key, value[:]...)
	}
	return string(key)
}

func ParseGeoSiteSelector(selector string) (GeoSiteSelector, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(selector), "geosite:")
	if !ok {
		return GeoSiteSelector{}, fmt.Errorf("%w: missing geosite: prefix", ErrInvalidSelector)
	}
	limits := DefaultLimits()
	if len(rest) > limits.MaxStringBytes {
		return GeoSiteSelector{}, &LimitError{Resource: "GeoSite selector bytes", Limit: int64(limits.MaxStringBytes)}
	}
	name, rest, more := strings.Cut(rest, "@")
	category, err := normalizeCategory([]byte(name), limits)
	if err != nil {
		return GeoSiteSelector{}, fmt.Errorf("%w: %v", ErrInvalidSelector, err)
	}
	result := GeoSiteSelector{Category: category}
	for more {
		if len(result.Filter.Require) >= limits.MaxAttributes {
			return GeoSiteSelector{}, &LimitError{Resource: "GeoSite selector attributes", Limit: int64(limits.MaxAttributes)}
		}
		var attribute string
		attribute, rest, more = strings.Cut(rest, "@")
		attribute = strings.ToLower(strings.TrimSpace(attribute))
		if attribute == "" || !utf8.ValidString(attribute) {
			return GeoSiteSelector{}, fmt.Errorf("%w: invalid attribute", ErrInvalidSelector)
		}
		result.Filter.Require = append(result.Filter.Require, attribute)
	}
	return result, nil
}

func (db *GeoSiteDB) Metadata() Metadata {
	return metadataCopy(DatabaseGeoSite, len(db.data), db.records, db.names, db.counts)
}

func (db *GeoSiteDB) Categories() []CategoryMetadata {
	return db.Metadata().Categories
}

func (db *GeoSiteDB) Selector(selector string) (GeoSiteCategory, error) {
	parsed, err := ParseGeoSiteSelector(selector)
	if err != nil {
		return GeoSiteCategory{}, err
	}
	return db.Category(parsed.Category, parsed.Filter)
}

func (db *GeoSiteDB) Category(name string, filter AttributeFilter) (GeoSiteCategory, error) {
	return db.CategoryWithLimit(name, filter, db.limits.MaxRecords)
}

// CategoryRecordCount returns the serialized record count before filtering
// and deduplication, for callers that budget category scan work.
func (db *GeoSiteDB) CategoryRecordCount(name string) (int, error) {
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
func (db *GeoSiteDB) CategoryWithLimit(name string, filter AttributeFilter, maxRecords int) (GeoSiteCategory, error) {
	if maxRecords < 0 {
		return GeoSiteCategory{}, ErrInvalidLimits
	}
	normalized, err := normalizeCategory([]byte(name), db.limits)
	if err != nil {
		return GeoSiteCategory{}, err
	}
	raw := db.categories[normalized]
	if raw == nil {
		return GeoSiteCategory{}, &CategoryNotFoundError{Category: normalized}
	}
	result := GeoSiteCategory{Name: normalized}
	seen := make(map[string]struct{})
	for _, entry := range raw.entries {
		budget := fieldBudget{remaining: db.limits.MaxFields, limit: db.limits.MaxFields}
		decoder := wireDecoder{data: db.data[entry.start:entry.end], budget: &budget}
		for {
			field, ok, err := decoder.next()
			if err != nil {
				return GeoSiteCategory{}, err
			}
			if !ok {
				break
			}
			if field.number != 2 {
				continue
			}
			if err := expectWire(field, 2); err != nil {
				return GeoSiteCategory{}, err
			}
			domain, err := parseDomain(field.bytes, &budget, db.limits, false)
			if err != nil {
				return GeoSiteCategory{}, err
			}
			if !matchesFilter(domain, filter) {
				continue
			}
			key := domainKey(domain)
			if _, exists := seen[key]; exists {
				continue
			}
			if len(result.Domains) >= maxRecords {
				return GeoSiteCategory{}, &LimitError{Resource: "GeoSite category result records", Limit: int64(maxRecords)}
			}
			seen[key] = struct{}{}
			result.Domains = append(result.Domains, domain)
		}
	}
	return result, nil
}
