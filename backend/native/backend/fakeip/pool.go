// Package fakeip implements DNS attribution and per-destination flow planning.
package fakeip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"go4.org/netipx"
)

var (
	ErrConfig    = errors.New("fakeip: invalid configuration")
	ErrExhausted = errors.New("fakeip: address or mapping capacity exhausted")
	ErrUnknown   = errors.New("fakeip: unknown or expired synthetic address")
	ErrClosed    = errors.New("fakeip: closed")
	ErrBusy      = errors.New("fakeip: concurrency limit reached")
	ErrState     = errors.New("fakeip: allocation state unavailable")
)

var (
	space4      = netip.MustParsePrefix("198.18.0.0/15")
	space6      = netip.MustParsePrefix("fd92:47d5:2c3a:5::/64")
	virtualDNS4 = netip.MustParseAddr("198.18.0.2")
	virtualDNS6 = netip.MustParseAddr("2001:db8::53")
)

// PoolConfig describes effective routes after exclusions. Conflicts includes
// connected underlay/LAN, other specific routes and tunnel interface networks.
// Captured is OS ingress coverage, independent of the peer's AllowedIPs.
type PoolConfig struct {
	IPv4, IPv6                                           netip.Prefix // An empty prefix disables that family.
	Captured, Conflicts                                  []netip.Prefix
	InterfaceAddresses, PeerEndpoints, ResolverAddresses []netip.Addr
}

// IsSynthetic includes disabled pools and previously issued addresses.
func IsSynthetic(ip netip.Addr) bool {
	ip = ip.Unmap()
	return space4.Contains(ip) || space6.Contains(ip)
}

func serviceAddress(ip netip.Addr) bool { return ip == virtualDNS4 || ip == virtualDNS6 }

func prefixSet(prefixes []netip.Prefix) (*netipx.IPSet, error) {
	if len(prefixes) > 65536 {
		return nil, ErrConfig
	}
	var set netipx.IPSetBuilder
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			return nil, ErrConfig
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, ErrConfig
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		set.AddPrefix(prefix.Masked())
	}
	return set.IPSet()
}

// Validate checks route coverage and namespace conflicts before provisioning.
func (cfg PoolConfig) Validate() error {
	_, err := validatePools(cfg)
	return err
}

type pool struct {
	prefix netip.Prefix
	base   [16]byte
	last   uint64
}

func validatePools(cfg PoolConfig) ([2]pool, error) {
	var pools [2]pool
	captured, err := prefixSet(cfg.Captured)
	if err != nil {
		return pools, err
	}
	conflicts, err := prefixSet(cfg.Conflicts)
	if err != nil {
		return pools, err
	}
	if len(cfg.InterfaceAddresses)+len(cfg.PeerEndpoints)+len(cfg.ResolverAddresses) > 65536 {
		return pools, ErrConfig
	}
	for _, addr := range cfg.PeerEndpoints {
		if !addr.IsValid() || addr.Zone() != "" || IsSynthetic(addr) || serviceAddress(addr.Unmap()) {
			return pools, fmt.Errorf("%w: invalid peer endpoint", ErrConfig)
		}
	}
	for i, prefix := range [2]netip.Prefix{cfg.IPv4, cfg.IPv6} {
		if prefix == (netip.Prefix{}) {
			continue
		}
		space := [2]netip.Prefix{space4, space6}[i]
		if !space.Contains(prefix.Addr()) || prefix != prefix.Masked() || prefix.Bits() < space.Bits() ||
			prefix.Addr().BitLen()-prefix.Bits() < 2 {
			return pools, fmt.Errorf("%w: invalid synthetic prefix", ErrConfig)
		}
		if !captured.ContainsPrefix(prefix) || conflicts.OverlapsPrefix(prefix) {
			return pools, fmt.Errorf("%w: synthetic prefix conflicts or is not fully captured", ErrConfig)
		}
		for _, addr := range cfg.InterfaceAddresses {
			if !addr.IsValid() || prefix.Contains(addr.Unmap().WithZone("")) {
				return pools, fmt.Errorf("%w: synthetic prefix overlaps tunnel interface", ErrConfig)
			}
		}
		last := uint64(1)<<(prefix.Addr().BitLen()-prefix.Bits()) - 1
		pools[i] = pool{prefix: prefix, base: prefix.Addr().As16(), last: last}
	}
	if !pools[0].prefix.IsValid() && !pools[1].prefix.IsValid() {
		return pools, ErrConfig
	}
	for _, addr := range cfg.ResolverAddresses {
		if !addr.IsValid() || addr.Zone() != "" {
			return pools, ErrConfig
		}
	}
	return pools, nil
}

func (p pool) at(offset uint64) netip.Addr {
	b := p.base
	binary.BigEndian.PutUint64(b[8:], binary.BigEndian.Uint64(b[8:])+offset)
	return netip.AddrFrom16(b).Unmap()
}
