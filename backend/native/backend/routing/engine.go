package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/wgtunnel/backend/geodata"
)

type RuleType string

const (
	RuleGeoIP   RuleType = "geoip"
	RuleGeoSite RuleType = "geosite"
	RuleIP      RuleType = "ip"
	RuleCIDR    RuleType = "cidr"
	RuleDomain  RuleType = "domain"
	RuleFull    RuleType = "full"
	RuleKeyword RuleType = "keyword"
	RuleRegexp  RuleType = "regexp"
)

type RoutingRule struct {
	ID         string
	Enabled    bool
	Type       RuleType
	Value      string
	AssetID    string
	Action     OutboundAction
	Attributes geodata.AttributeFilter
}

type UnknownDomainPolicy string

const (
	UnknownDomainVPN      UnknownDomainPolicy = "VPN"
	UnknownDomainBlock    UnknownDomainPolicy = "BLOCK"
	UnknownDomainContinue UnknownDomainPolicy = "CONTINUE"
)

// InverseMatchMode controls inverse GeoIP matching for an absent IP family.
type InverseMatchMode string

const (
	InverseMatchXray  InverseMatchMode = "xray"
	InverseMatchV2Fly InverseMatchMode = "v2fly"
)

type RoutingProfile struct {
	ID                  string
	Rules               []RoutingRule
	DefaultAction       OutboundAction
	UnknownDomainPolicy UnknownDomainPolicy
	InverseMatchMode    InverseMatchMode
}

type CompileLimits struct {
	MaxRules          int
	MaxRecords        int
	MaxScannedRecords int
	MaxRegexps        int
	MaxPatternBytes   int64
	MaxMatcherBytes   int64
}

func DefaultCompileLimits() CompileLimits {
	return CompileLimits{
		MaxRules:          4096,
		MaxRecords:        2_000_000,
		MaxScannedRecords: 8_000_000,
		MaxRegexps:        4096,
		MaxPatternBytes:   64 << 20,
		MaxMatcherBytes:   512 << 20,
	}
}

func normalizeCompileLimits(limits CompileLimits) (CompileLimits, error) {
	if limits.MaxRules < 0 || limits.MaxRecords < 0 || limits.MaxScannedRecords < 0 || limits.MaxRegexps < 0 ||
		limits.MaxPatternBytes < 0 || limits.MaxMatcherBytes < 0 {
		return CompileLimits{}, fmt.Errorf("%w: negative compile limit", ErrInvalidProfile)
	}
	defaults := DefaultCompileLimits()
	if limits.MaxRules == 0 {
		limits.MaxRules = defaults.MaxRules
	}
	if limits.MaxRecords == 0 {
		limits.MaxRecords = defaults.MaxRecords
	}
	if limits.MaxScannedRecords == 0 {
		limits.MaxScannedRecords = defaults.MaxScannedRecords
	}
	if limits.MaxRegexps == 0 {
		limits.MaxRegexps = defaults.MaxRegexps
	}
	if limits.MaxPatternBytes == 0 {
		limits.MaxPatternBytes = defaults.MaxPatternBytes
	}
	if limits.MaxMatcherBytes == 0 {
		limits.MaxMatcherBytes = defaults.MaxMatcherBytes
	}
	return limits, nil
}

type AssetResolver interface {
	ResolveGeoIP(assetID string) (*geodata.GeoIPDB, error)
	ResolveGeoSite(assetID string) (*geodata.GeoSiteDB, error)
}

type StaticAssets struct {
	GeoIP   map[string]*geodata.GeoIPDB
	GeoSite map[string]*geodata.GeoSiteDB
}

func (a StaticAssets) ResolveGeoIP(assetID string) (*geodata.GeoIPDB, error) {
	if db := a.GeoIP[assetID]; db != nil {
		return db, nil
	}
	return nil, &AssetNotFoundError{AssetID: assetID, Kind: geodata.DatabaseGeoIP}
}

func (a StaticAssets) ResolveGeoSite(assetID string) (*geodata.GeoSiteDB, error) {
	if db := a.GeoSite[assetID]; db != nil {
		return db, nil
	}
	return nil, &AssetNotFoundError{AssetID: assetID, Kind: geodata.DatabaseGeoSite}
}

type ProfileStats struct {
	ActiveRules      int
	Prefixes         int
	CIDRIntervals    int
	CIDRBackingBytes int64
	DomainRecords    int
	FullDomains      int
	RootDomains      int
	Keywords         int
	Regexps          int
	AutomatonStates  int
	MatcherBytes     int64
}

type compiledRule struct {
	id     string
	action OutboundAction
	reason string
}

type CompiledProfile struct {
	id              string
	version         uint64
	defaultAction   OutboundAction
	unknownDomain   UnknownDomainPolicy
	inverseMode     InverseMatchMode
	rules           []compiledRule
	ipRules         []compiledIPRule
	domains         *domainMatcher
	firstDomainRule int
	stats           ProfileStats
}

func (p *CompiledProfile) ID() string                    { return p.id }
func (p *CompiledProfile) Version() uint64               { return p.version }
func (p *CompiledProfile) Stats() ProfileStats           { return p.stats }
func (p *CompiledProfile) DefaultAction() OutboundAction { return p.defaultAction }

func CompileProfile(profile RoutingProfile, resolver AssetResolver, limits CompileLimits) (*CompiledProfile, error) {
	return compileProfile(profile, resolver, limits, 1)
}

type compileBudget struct {
	limits         CompileLimits
	records        int64
	scannedRecords int64
	regexps        int64
	patternBytes   int64
	matcherBytes   int64
}

func (b *compileBudget) add(value *int64, amount int64, resource string, limit int64) error {
	if amount < 0 || *value > limit-amount {
		return &RoutingLimitError{Resource: resource, Limit: limit}
	}
	*value += amount
	return nil
}

func (b *compileBudget) addRecords(amount int) error {
	return b.add(&b.records, int64(amount), "compiled records", int64(b.limits.MaxRecords))
}

func (b *compileBudget) addScannedRecords(count int, err error) error {
	if err != nil {
		return err
	}
	return b.add(&b.scannedRecords, int64(count), "scanned DAT records", int64(b.limits.MaxScannedRecords))
}

func (b *compileBudget) remainingRecords() int {
	return b.limits.MaxRecords - int(b.records)
}

func (b *compileBudget) extractionError(err error) error {
	if errors.Is(err, geodata.ErrResourceLimit) {
		return &RoutingLimitError{Resource: "compiled records", Limit: int64(b.limits.MaxRecords)}
	}
	return err
}

func (b *compileBudget) addRegexp() error {
	return b.add(&b.regexps, 1, "regular expressions", int64(b.limits.MaxRegexps))
}

func (b *compileBudget) addPatternBytes(amount int) error {
	return b.add(&b.patternBytes, int64(amount), "pattern bytes", b.limits.MaxPatternBytes)
}

func (b *compileBudget) addMatcherBytes(amount int64) error {
	return b.add(&b.matcherBytes, amount, "matcher bytes", b.limits.MaxMatcherBytes)
}

func (b *compileBudget) addCIDRs(prefixes []netip.Prefix) error {
	if err := b.addMatcherBytes(64); err != nil {
		return err
	}
	for _, prefix := range prefixes {
		size := int64(32)
		if prefix.Addr().Unmap().Is4() {
			size = 8
		}
		if err := b.addMatcherBytes(size); err != nil {
			return err
		}
	}
	return nil
}

type cachedGeoIP struct {
	set     *cidrSet
	inverse bool
}

type profileCompiler struct {
	resolver      AssetResolver
	budget        compileBudget
	geoIPCache    map[[2]string]cachedGeoIP
	geoSiteCache  map[[3]string]struct{}
	geoIPAssets   map[string]*geodata.GeoIPDB
	geoSiteAssets map[string]*geodata.GeoSiteDB
	domains       *domainMatcher
	stats         ProfileStats
}

func compileProfile(profile RoutingProfile, resolver AssetResolver, limits CompileLimits, version uint64) (*CompiledProfile, error) {
	limits, err := normalizeCompileLimits(limits)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(profile.ID) == "" {
		return nil, fmt.Errorf("%w: empty profile ID", ErrInvalidProfile)
	}
	if len(profile.Rules) > limits.MaxRules {
		return nil, &RoutingLimitError{Resource: "rules", Limit: int64(limits.MaxRules)}
	}
	defaultAction := profile.DefaultAction
	if defaultAction == "" {
		defaultAction = VPN
	}
	if !validAction(defaultAction) {
		return nil, fmt.Errorf("%w: invalid default action %q", ErrInvalidProfile, defaultAction)
	}
	unknownDomain := profile.UnknownDomainPolicy
	if unknownDomain == "" {
		unknownDomain = UnknownDomainVPN
	}
	if unknownDomain != UnknownDomainVPN && unknownDomain != UnknownDomainBlock && unknownDomain != UnknownDomainContinue {
		return nil, fmt.Errorf("%w: invalid unknown-domain policy %q", ErrInvalidProfile, unknownDomain)
	}
	inverseMode := profile.InverseMatchMode
	if inverseMode == "" {
		inverseMode = InverseMatchXray
	}
	if inverseMode != InverseMatchXray && inverseMode != InverseMatchV2Fly {
		return nil, fmt.Errorf("%w: invalid inverse-match mode %q", ErrInvalidProfile, inverseMode)
	}
	compiler := &profileCompiler{
		resolver:      resolver,
		budget:        compileBudget{limits: limits},
		geoIPCache:    make(map[[2]string]cachedGeoIP),
		geoSiteCache:  make(map[[3]string]struct{}),
		geoIPAssets:   make(map[string]*geodata.GeoIPDB),
		geoSiteAssets: make(map[string]*geodata.GeoSiteDB),
		domains:       newDomainMatcher(),
	}
	if err := compiler.budget.addMatcherBytes(int64(len(profile.ID))); err != nil {
		return nil, err
	}
	compiled := &CompiledProfile{
		id:              profile.ID,
		version:         version,
		defaultAction:   defaultAction,
		unknownDomain:   unknownDomain,
		inverseMode:     inverseMode,
		rules:           make([]compiledRule, len(profile.Rules)),
		domains:         compiler.domains,
		firstDomainRule: noRuleMatch,
	}
	ids := make(map[string]struct{}, len(profile.Rules))
	for i, rule := range profile.Rules {
		if strings.TrimSpace(rule.ID) == "" {
			return nil, &RuleCompileError{RuleIndex: i, Err: fmt.Errorf("%w: empty ID", ErrInvalidRule)}
		}
		if _, exists := ids[rule.ID]; exists {
			return nil, &RuleCompileError{RuleID: rule.ID, RuleIndex: i, Err: ErrDuplicateRuleID}
		}
		ids[rule.ID] = struct{}{}
		if !rule.Enabled {
			continue
		}
		if !validAction(rule.Action) {
			return nil, &RuleCompileError{RuleID: rule.ID, RuleIndex: i, Err: fmt.Errorf("%w: invalid action %q", ErrInvalidRule, rule.Action)}
		}
		compiler.stats.ActiveRules++
		if err := compiler.compileRule(compiled, i, rule); err != nil {
			return nil, &RuleCompileError{RuleID: rule.ID, RuleIndex: i, Err: err}
		}
	}
	states, err := compiler.domains.build(&compiler.budget)
	if err != nil {
		return nil, err
	}
	compiler.stats.AutomatonStates = states
	compiler.stats.MatcherBytes = compiler.budget.matcherBytes
	compiled.stats = compiler.stats
	return compiled, nil
}

func validAction(action OutboundAction) bool {
	return action == VPN || action == Direct || action == Block
}

func hasAttributes(filter geodata.AttributeFilter) bool {
	return len(filter.Require) != 0 || len(filter.Exclude) != 0
}

func (c *profileCompiler) compileRule(profile *CompiledProfile, index int, rule RoutingRule) error {
	for _, field := range []string{rule.ID, rule.Value, rule.AssetID} {
		if err := c.budget.addPatternBytes(len(field)); err != nil {
			return err
		}
	}
	kind, value := rule.Type, rule.Value
	if kind == "" {
		prefix, rest, ok := strings.Cut(strings.TrimLeftFunc(value, unicode.IsSpace), ":")
		if !ok {
			return fmt.Errorf("%w: missing rule type", ErrInvalidRule)
		}
		kind, value = RuleType(prefix), rest
	}
	if kind != RuleRegexp && kind != RuleKeyword {
		value = strings.TrimSpace(value)
	}
	if err := c.budget.addMatcherBytes(int64(len(rule.ID)) + int64(len(value)) + 64); err != nil {
		return err
	}
	profile.rules[index] = compiledRule{id: rule.ID, action: rule.Action, reason: string(kind) + ":" + value}
	assetID := strings.TrimSpace(rule.AssetID)
	if assetID == "" {
		assetID = "default"
	}
	if kind != RuleGeoSite && hasAttributes(rule.Attributes) {
		return fmt.Errorf("%w: attributes require a geosite rule", ErrInvalidRule)
	}
	switch kind {
	case RuleGeoIP:
		return c.compileGeoIP(profile, index, assetID, value)
	case RuleGeoSite:
		parsed, err := geodata.ParseGeoSiteSelector("geosite:" + value)
		if err != nil {
			return err
		}
		const maxAttributeKeys = 64
		for _, keys := range [][]string{rule.Attributes.Require, rule.Attributes.Exclude} {
			if len(keys) > maxAttributeKeys {
				return &RoutingLimitError{Resource: "attribute keys per filter", Limit: maxAttributeKeys}
			}
			for _, key := range keys {
				if err := c.budget.addPatternBytes(len(key) + 1); err != nil {
					return err
				}
			}
		}
		filter, err := mergeAttributeFilters(parsed.Filter, rule.Attributes)
		if err != nil {
			return err
		}
		return c.compileGeoSite(profile, index, assetID, parsed.Category, filter)
	case RuleIP:
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("%w: invalid IP address %q", ErrInvalidRule, value)
		}
		return c.compileCustomCIDR(profile, index, netip.PrefixFrom(addr, addr.BitLen()))
	case RuleCIDR:
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidRule, err)
		}
		return c.compileCustomCIDR(profile, index, prefix)
	case RuleDomain, RuleFull, RuleKeyword, RuleRegexp:
		if index < profile.firstDomainRule {
			profile.firstDomainRule = index
		}
		pattern, err := c.customDomainPattern(kind, value)
		if err != nil {
			return err
		}
		if err := c.accountDomainPattern(pattern); err != nil {
			return err
		}
		c.domains.add(pattern, index)
		c.stats.DomainRecords++
		return nil
	default:
		return fmt.Errorf("%w: unknown type %q", ErrInvalidRule, kind)
	}
}

func (c *profileCompiler) compileGeoIP(profile *CompiledProfile, index int, assetID, category string) error {
	if c.resolver == nil {
		return &AssetNotFoundError{AssetID: assetID, Kind: geodata.DatabaseGeoIP}
	}
	category = strings.ToLower(strings.TrimSpace(category))
	if category == "" {
		return fmt.Errorf("%w: empty GeoIP category", ErrInvalidRule)
	}
	key := [2]string{assetID, category}
	cached, ok := c.geoIPCache[key]
	if !ok {
		db := c.geoIPAssets[assetID]
		if db == nil {
			var err error
			db, err = c.resolver.ResolveGeoIP(assetID)
			if err != nil {
				return err
			}
			if db == nil {
				return &AssetNotFoundError{AssetID: assetID, Kind: geodata.DatabaseGeoIP}
			}
			c.geoIPAssets[assetID] = db
		}
		if err := c.budget.addScannedRecords(db.CategoryRecordCount(category)); err != nil {
			return err
		}
		extracted, err := db.CategoryWithLimit(category, c.budget.remainingRecords())
		if err != nil {
			return c.budget.extractionError(err)
		}
		if err := c.budget.addRecords(len(extracted.Prefixes)); err != nil {
			return err
		}
		if err := c.budget.addCIDRs(extracted.Prefixes); err != nil {
			return err
		}
		set, err := newCIDRSet(extracted.Prefixes)
		if err != nil {
			return err
		}
		c.stats.Prefixes += len(extracted.Prefixes)
		c.stats.CIDRIntervals += len(set.ipv4) + len(set.ipv6)
		c.stats.CIDRBackingBytes += int64(cap(set.ipv4))*8 + int64(cap(set.ipv6))*32
		cached = cachedGeoIP{set: set, inverse: extracted.InverseMatch}
		c.geoIPCache[key] = cached
	}
	profile.ipRules = append(profile.ipRules, compiledIPRule{set: cached.set, inverse: cached.inverse, ruleIndex: index})
	return nil
}

func (c *profileCompiler) compileCustomCIDR(profile *CompiledProfile, index int, prefix netip.Prefix) error {
	if err := c.budget.addRecords(1); err != nil {
		return err
	}
	prefixes := []netip.Prefix{prefix}
	if err := c.budget.addCIDRs(prefixes); err != nil {
		return err
	}
	set, err := newCIDRSet(prefixes)
	if err != nil {
		return err
	}
	c.stats.Prefixes++
	c.stats.CIDRIntervals += len(set.ipv4) + len(set.ipv6)
	c.stats.CIDRBackingBytes += int64(cap(set.ipv4))*8 + int64(cap(set.ipv6))*32
	profile.ipRules = append(profile.ipRules, compiledIPRule{set: set, ruleIndex: index})
	return nil
}

func mergeAttributeFilters(filters ...geodata.AttributeFilter) (geodata.AttributeFilter, error) {
	var result geodata.AttributeFilter
	for _, filter := range filters {
		result.Require = append(result.Require, filter.Require...)
		result.Exclude = append(result.Exclude, filter.Exclude...)
	}
	var err error
	result.Require, err = normalizeAttributeKeys(result.Require)
	if err != nil {
		return geodata.AttributeFilter{}, err
	}
	result.Exclude, err = normalizeAttributeKeys(result.Exclude)
	if err != nil {
		return geodata.AttributeFilter{}, err
	}
	return result, nil
}

func normalizeAttributeKeys(keys []string) ([]string, error) {
	result := make([]string, 0, len(keys))
	for _, key := range keys {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" || !utf8.ValidString(key) {
			return nil, fmt.Errorf("%w: empty attribute", geodata.ErrInvalidSelector)
		}
		result = append(result, key)
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

func geoSiteCacheKey(assetID, category string, filter geodata.AttributeFilter) [3]string {
	var key []byte
	for _, group := range [][]string{filter.Require, filter.Exclude} {
		for _, attribute := range group {
			key = strconv.AppendQuote(key, attribute)
		}
		key = append(key, '|')
	}
	return [3]string{assetID, category, string(key)}
}

func (c *profileCompiler) compileGeoSite(profile *CompiledProfile, index int, assetID, category string, filter geodata.AttributeFilter) error {
	key := geoSiteCacheKey(assetID, category, filter)
	if _, exists := c.geoSiteCache[key]; exists {
		// The earlier identical selector always wins.
		return nil
	}
	db := c.geoSiteAssets[assetID]
	if db == nil {
		if c.resolver == nil {
			return &AssetNotFoundError{AssetID: assetID, Kind: geodata.DatabaseGeoSite}
		}
		var err error
		db, err = c.resolver.ResolveGeoSite(assetID)
		if err != nil {
			return err
		}
		if db == nil {
			return &AssetNotFoundError{AssetID: assetID, Kind: geodata.DatabaseGeoSite}
		}
		c.geoSiteAssets[assetID] = db
	}
	if err := c.budget.addScannedRecords(db.CategoryRecordCount(category)); err != nil {
		return err
	}
	extracted, err := db.CategoryWithLimit(category, filter, c.budget.remainingRecords())
	if err != nil {
		return c.budget.extractionError(err)
	}
	if err := c.budget.addRecords(len(extracted.Domains)); err != nil {
		return err
	}
	for _, domain := range extracted.Domains {
		pattern, err := c.datDomainPattern(domain)
		if err != nil {
			return err
		}
		if err := c.accountDomainPattern(pattern); err != nil {
			return err
		}
		c.domains.add(pattern, index)
	}
	c.geoSiteCache[key] = struct{}{}
	c.stats.DomainRecords += len(extracted.Domains)
	if len(extracted.Domains) > 0 && index < profile.firstDomainRule {
		profile.firstDomainRule = index
	}
	return nil
}

func (c *profileCompiler) datDomainPattern(domain geodata.Domain) (domainPattern, error) {
	const maxDomainPatternBytes = 64 << 10
	if len(domain.Value) > maxDomainPatternBytes {
		return domainPattern{}, &RoutingLimitError{Resource: "domain pattern bytes", Limit: maxDomainPatternBytes}
	}
	if domain.Value == "" || !utf8.ValidString(domain.Value) || strings.ContainsRune(domain.Value, 0) {
		return domainPattern{}, fmt.Errorf("%w: invalid domain pattern", ErrInvalidRule)
	}
	if err := c.budget.addPatternBytes(len(domain.Value)); err != nil {
		return domainPattern{}, err
	}
	pattern := domainPattern{kind: domain.Type, value: domain.Value}
	switch domain.Type {
	case geodata.DomainFull, geodata.DomainRootDomain:
		value, err := normalizeDomainName(domain.Value)
		if err != nil {
			return domainPattern{}, fmt.Errorf("%w: %v", ErrInvalidRule, err)
		}
		pattern.value = value
	case geodata.DomainPlain:
		pattern.value = strings.ToLower(domain.Value)
	case geodata.DomainRegex:
		if err := c.budget.addRegexp(); err != nil {
			return domainPattern{}, err
		}
		regex, err := c.compileRegexp(domain.Value)
		if err != nil {
			return domainPattern{}, err
		}
		pattern.regex = regex
	}
	return pattern, nil
}

func (c *profileCompiler) customDomainPattern(kind RuleType, value string) (domainPattern, error) {
	if value == "" || kind == RuleKeyword && strings.TrimSpace(value) == "" {
		return domainPattern{}, fmt.Errorf("%w: empty domain pattern", ErrInvalidRule)
	}
	var domainType geodata.DomainType
	switch kind {
	case RuleDomain:
		domainType = geodata.DomainRootDomain
	case RuleFull:
		domainType = geodata.DomainFull
	case RuleKeyword:
		domainType = geodata.DomainPlain
	case RuleRegexp:
		domainType = geodata.DomainRegex
	}
	return c.datDomainPattern(geodata.Domain{Type: domainType, Value: value})
}

func (c *profileCompiler) accountDomainPattern(pattern domainPattern) error {
	switch pattern.kind {
	case geodata.DomainFull:
		c.stats.FullDomains++
	case geodata.DomainRootDomain:
		c.stats.RootDomains++
	case geodata.DomainPlain:
		c.stats.Keywords++
	case geodata.DomainRegex:
		c.stats.Regexps++
	}
	return c.budget.addMatcherBytes(64 + int64(len(pattern.value)))
}

func (p *CompiledProfile) Decide(flow RoutingContext) RoutingDecision {
	if p == nil || p.defaultAction == "" {
		return RoutingDecision{Action: Block, RuleIndex: -1, Reason: "no valid profile", DomainStatus: DomainUnavailable}
	}
	if !validDestination(flow) {
		return RoutingDecision{Action: Block, RuleIndex: -1, Reason: "invalid destination", ProfileVersion: p.version, DomainStatus: DomainUnavailable}
	}
	status := DomainUnavailable
	domain := ""
	if flow.DomainStatus == DomainAmbiguous || flow.DomainStatus == DomainUntrusted {
		status = flow.DomainStatus
	} else if flow.DomainStatus == DomainAvailable && flow.Domain != "" {
		if normalized, err := normalizeDomainName(flow.Domain); err == nil {
			domain, status = normalized, DomainAvailable
		}
	}
	ipMatch := noRuleMatch
	for _, rule := range p.ipRules {
		if rule.set.matches(flow.Destination.Addr(), rule.inverse, p.inverseMode) {
			ipMatch = rule.ruleIndex
			break
		}
	}
	domainMatch := noRuleMatch
	if status == DomainAvailable {
		domainMatch = p.domains.match(domain)
	}
	best := ipMatch
	if domainMatch < best {
		best = domainMatch
	}
	if status != DomainAvailable && p.firstDomainRule != noRuleMatch && p.firstDomainRule < best && p.unknownDomain != UnknownDomainContinue {
		action := VPN
		if p.unknownDomain == UnknownDomainBlock {
			action = Block
		}
		reason := "domain unavailable"
		if status == DomainAmbiguous {
			reason = "domain ambiguous"
		} else if status == DomainUntrusted {
			reason = "domain untrusted"
		}
		return RoutingDecision{
			Action:         action,
			RuleIndex:      -1,
			Reason:         reason + " (" + string(p.unknownDomain) + " policy)",
			ProfileVersion: p.version,
			DomainStatus:   status,
		}
	}
	if best != noRuleMatch {
		rule := p.rules[best]
		return RoutingDecision{
			Action:         rule.action,
			RuleID:         rule.id,
			RuleIndex:      best,
			Reason:         rule.reason,
			ProfileVersion: p.version,
			DomainStatus:   status,
		}
	}
	return RoutingDecision{
		Action:         p.defaultAction,
		RuleIndex:      -1,
		Reason:         "default",
		UsedDefault:    true,
		ProfileVersion: p.version,
		DomainStatus:   status,
	}
}

func validDestination(flow RoutingContext) bool {
	return flow.Destination.IsValid() && flow.Destination.Port() != 0
}

type Engine struct {
	active   atomic.Pointer[CompiledProfile]
	updateMu sync.Mutex
	version  uint64
}

func NewEngine() *Engine { return new(Engine) }

func (e *Engine) ActiveProfile() *CompiledProfile { return e.active.Load() }

func (e *Engine) Update(profile RoutingProfile, resolver AssetResolver, limits CompileLimits) (*CompiledProfile, error) {
	e.updateMu.Lock()
	defer e.updateMu.Unlock()
	compiled, err := compileProfile(profile, resolver, limits, e.version+1)
	if err != nil {
		return nil, err
	}
	e.version++
	e.active.Store(compiled)
	return compiled, nil
}

func (e *Engine) Decide(flow RoutingContext) RoutingDecision {
	return e.active.Load().Decide(flow)
}

type PinnedRoute struct {
	flow     RoutingContext
	decision RoutingDecision
}

func (e *Engine) Pin(flow RoutingContext) PinnedRoute {
	return e.ActiveProfile().Pin(flow)
}

// Pin lets callers classify multiple destinations with the same profile.
func (p *CompiledProfile) Pin(flow RoutingContext) PinnedRoute {
	return PinnedRoute{flow: flow, decision: p.Decide(flow)}
}

func (r PinnedRoute) Decision() RoutingDecision { return r.decision }

func (r PinnedRoute) Context() RoutingContext { return r.flow }

func IsDomainRule(kind RuleType) bool {
	switch kind {
	case RuleGeoSite, RuleDomain, RuleFull, RuleKeyword, RuleRegexp:
		return true
	default:
		return false
	}
}

var _ Router = (*CompiledProfile)(nil)
var _ Router = (*Engine)(nil)
