// Package georuntime connects the existing DAT, FakeIP and SOCKS backends.
package georuntime

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/wgtunnel/backend/fakeip"
	"github.com/wgtunnel/backend/geodata"
	"github.com/wgtunnel/backend/routing"
)

const MaxConfigBytes = 256 << 10

var (
	service4 = netip.MustParseAddr("198.18.0.2")
	service6 = netip.MustParseAddr("2001:db8::53")
	capture4 = netip.MustParsePrefix("0.0.0.0/0")
	capture6 = netip.MustParsePrefix("::/0")
)

type Asset struct {
	ID     string
	File   string
	Type   routing.RuleType `json:",omitempty"`
	SHA256 string           `json:",omitempty"`
}

type Limits struct {
	MaxMappings, MaxReferences, MaxFlows, MaxCache, MaxQueries int
	MaxTCPClients, MaxTCPQueries, MaxWire                      int
}

type Config struct {
	Version          int
	Enabled          bool
	Profile          routing.RoutingProfile
	GeoIP, GeoSite   Asset   `json:",omitzero"`
	Assets           []Asset `json:",omitempty"`
	IPv4, IPv6       netip.Prefix
	InitializeLedger bool
	AllowUnderlayDNS bool
	PrivateVPN       []netip.Prefix
	PrivateDirect    []netip.Prefix
	Limits           Limits
}

// Environment comes from the established TUN and the resolved tunnel configuration.
type Environment struct {
	AssetsDir, StateDir, ManagedAssetsDir  string
	Captured, AllowedIPs, Conflicts, NAT64 []netip.Prefix
	TunnelAddresses                        []netip.Prefix
	PeerEndpoints                          []netip.AddrPort
	NetworkHandle                          int64
	NetworkGeneration                      uint64
}

func Decode(rawConfig, rawEnvironment []byte) (Config, Environment, error) {
	cfg, err := DecodeConfig(rawConfig)
	if err != nil {
		return cfg, Environment{}, err
	}
	env, err := DecodeEnvironment(cfg, rawEnvironment)
	return cfg, env, err
}

func DecodeEnvironment(cfg Config, raw []byte) (Environment, error) {
	var env Environment
	if err := decode(raw, &env); err != nil {
		return env, fmt.Errorf("runtime environment: %w", err)
	}
	if err := env.validate(); err != nil {
		return env, err
	}
	if cfg.Version == 2 && !filepath.IsAbs(env.ManagedAssetsDir) {
		return env, errors.New("missing private managed DAT directory")
	}
	return env, nil
}

func DecodeConfig(raw []byte) (Config, error) {
	cfg, err := decodeConfig(raw, false)
	if err != nil {
		return cfg, err
	}
	err = cfg.validate()
	return cfg, err
}

func decodeConfig(raw []byte, template bool) (Config, error) {
	var cfg Config
	if err := decode(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("profile JSON: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return cfg, err
	}
	for key, value := range fields {
		switch {
		case strings.EqualFold(key, "assets") && (cfg.Version == 1 || template):
			return cfg, errors.New("unexpected managed asset list")
		case strings.EqualFold(key, "geoIP") || strings.EqualFold(key, "geoSite"):
			if cfg.Version == 2 {
				return cfg, errors.New("unexpected legacy DAT field")
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(value, &fields); err != nil {
				return cfg, err
			}
			for field := range fields {
				if strings.EqualFold(field, "Type") || strings.EqualFold(field, "SHA256") {
					return cfg, errors.New("unexpected managed asset field in schema v1")
				}
			}
		}
	}
	return cfg, nil
}

func decode(raw []byte, target any) error {
	if len(raw) == 0 || len(raw) > MaxConfigBytes || !utf8.Valid(raw) {
		return errors.New("invalid JSON encoding or size")
	}
	if err := scanJSON(json.NewDecoder(bytes.NewReader(raw)), 0); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected a single JSON document")
	}
	return nil
}

// Go accepts case-insensitive struct keys. Reject repeated keys using the same
// equivalence so a second spelling cannot override the first.
func scanJSON(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting limit exceeded")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name := strings.ToUpper(key.(string))
			if seen[name] {
				return errors.New("duplicate JSON field")
			}
			seen[name] = true
			if err := scanJSON(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := scanJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

func (cfg *Config) validate() error {
	if (cfg.Version != 1 && cfg.Version != 2) || !cfg.Enabled || strings.TrimSpace(cfg.Profile.ID) == "" {
		return errors.New("expected enabled Geo Routing schema v1 or v2 and a profile ID")
	}
	assets := cfg.Assets
	if cfg.Version == 1 {
		if assets != nil || cfg.GeoIP.Type != "" || cfg.GeoSite.Type != "" ||
			cfg.GeoIP.SHA256 != "" || cfg.GeoSite.SHA256 != "" {
			return errors.New("unexpected asset fields in schema v1")
		}
		assets = []Asset{cfg.GeoIP, cfg.GeoSite}
	} else if cfg.GeoIP != (Asset{}) || cfg.GeoSite != (Asset{}) || len(assets) > 16 {
		return errors.New("invalid managed asset list")
	}
	ids := make(map[string]routing.RuleType, len(assets))
	for _, asset := range assets {
		if len(asset.ID) == 0 || len(asset.ID) > 128 || len(asset.File) > 128 ||
			!filepath.IsLocal(asset.File) || asset.File != filepath.Base(asset.File) ||
			!strings.HasSuffix(asset.File, ".dat") {
			return errors.New("expected a named .dat asset in the private asset directory")
		}
		if cfg.Version == 2 {
			hash, err := hex.DecodeString(asset.SHA256)
			if err != nil || len(hash) != 32 || (asset.Type != routing.RuleGeoIP && asset.Type != routing.RuleGeoSite) || ids[asset.ID] != "" {
				return errors.New("invalid or duplicate managed asset reference")
			}
			ids[asset.ID] = asset.Type
		}
	}
	if cfg.Version == 2 {
		for _, rule := range cfg.Profile.Rules {
			if rule.Enabled && (rule.Type == routing.RuleGeoIP || rule.Type == routing.RuleGeoSite) && ids[rule.AssetID] != rule.Type {
				return &routing.AssetNotFoundError{AssetID: rule.AssetID, Kind: geodata.DatabaseType(rule.Type)}
			}
		}
	}
	if !cfg.IPv4.IsValid() {
		cfg.IPv4 = netip.MustParsePrefix("198.18.0.0/15")
	}
	if !cfg.IPv6.IsValid() {
		cfg.IPv6 = netip.MustParsePrefix("fd92:47d5:2c3a:5::/64")
	}
	if len(cfg.PrivateVPN) > 128 || len(cfg.PrivateDirect) > 128 {
		return errors.New("too many private network exceptions")
	}
	l := cfg.Limits
	for _, limit := range [][2]int{
		{l.MaxMappings, 16384}, {l.MaxReferences, 4096}, {l.MaxFlows, 256},
		{l.MaxCache, 512}, {l.MaxQueries, 32}, {l.MaxTCPClients, 32},
		{l.MaxTCPQueries, 64}, {l.MaxWire, 16384},
	} {
		if limit[0] < 0 || limit[0] > limit[1] {
			return errors.New("Geo Routing resource limits exceed the debug runtime budget")
		}
	}
	return nil
}

func (env Environment) validate() error {
	if !filepath.IsAbs(env.AssetsDir) || !filepath.IsAbs(env.StateDir) ||
		len(env.PeerEndpoints) != 1 || env.NetworkHandle == 0 ||
		env.NetworkGeneration == 0 {
		return errors.New("missing private directories, physical network or single peer endpoint")
	}
	peer := env.PeerEndpoints[0]
	if !peer.IsValid() || peer.Port() == 0 || peer.Addr().Zone() != "" ||
		peer.Addr().IsUnspecified() || peer.Addr().IsMulticast() ||
		peer.Addr().Is4In6() || fakeip.IsSynthetic(peer.Addr()) || serviceIP(peer.Addr()) {
		return errors.New("invalid peer endpoint")
	}
	for _, routes := range [][]netip.Prefix{env.Captured, env.AllowedIPs} {
		var v4, v6 bool
		for _, route := range routes {
			v4 = v4 || route == capture4
			v6 = v6 || route == capture6
		}
		if !v4 || !v6 {
			return errors.New("dual-stack full capture and peer AllowedIPs are required")
		}
	}
	var v4, v6 bool
	for _, address := range env.TunnelAddresses {
		if !address.IsValid() || address.Addr().Is4In6() || serviceIP(address.Addr()) {
			return errors.New("invalid tunnel interface address")
		}
		v4 = v4 || address.Addr().Is4()
		v6 = v6 || address.Addr().Is6()
	}
	if !v4 || !v6 {
		return errors.New("dual-stack interface addresses are required")
	}
	return nil
}

func (env Environment) pool(cfg Config) (fakeip.PoolConfig, error) {
	pool := fakeip.PoolConfig{
		IPv4: cfg.IPv4, IPv6: cfg.IPv6, Captured: env.Captured,
		Conflicts:         append([]netip.Prefix(nil), env.Conflicts...),
		ResolverAddresses: []netip.Addr{service4, service6},
	}
	for _, prefix := range env.TunnelAddresses {
		pool.InterfaceAddresses = append(pool.InterfaceAddresses, prefix.Addr())
		pool.Conflicts = append(pool.Conflicts, prefix.Masked())
	}
	for _, prefix := range pool.Conflicts {
		if prefix.Contains(service4) || prefix.Contains(service6) {
			return pool, errors.New("virtual DNS conflicts with a connected network")
		}
	}
	for _, peer := range env.PeerEndpoints {
		pool.PeerEndpoints = append(pool.PeerEndpoints, peer.Addr())
	}
	return pool, nil
}

func serviceIP(ip netip.Addr) bool { return ip == service4 || ip == service6 }
