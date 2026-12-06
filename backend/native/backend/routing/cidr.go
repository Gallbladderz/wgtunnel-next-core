package routing

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
)

type interval4 struct {
	start uint32
	end   uint32
}

type uint128 struct {
	hi uint64
	lo uint64
}

type interval6 struct {
	start uint128
	end   uint128
}

type cidrSet struct {
	ipv4 []interval4
	ipv6 []interval6
}

func normalizePrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if !prefix.IsValid() {
		return netip.Prefix{}, fmt.Errorf("%w: invalid prefix", ErrInvalidRule)
	}
	addr := prefix.Addr()
	bits := prefix.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, fmt.Errorf("%w: mapped IPv6 prefix is below /96", ErrInvalidRule)
		}
		addr = addr.Unmap()
		bits -= 96
	}
	return netip.PrefixFrom(addr, bits).Masked(), nil
}

func newCIDRSet(prefixes []netip.Prefix) (*cidrSet, error) {
	var count4 int
	for _, prefix := range prefixes {
		if prefix.Addr().Unmap().Is4() {
			count4++
		}
	}
	set := &cidrSet{
		ipv4: make([]interval4, 0, count4),
		ipv6: make([]interval6, 0, len(prefixes)-count4),
	}
	for _, prefix := range prefixes {
		prefix, err := normalizePrefix(prefix)
		if err != nil {
			return nil, err
		}
		if prefix.Addr().Is4() {
			a := prefix.Addr().As4()
			start := binary.BigEndian.Uint32(a[:])
			mask := ^uint32(0) << (32 - prefix.Bits())
			set.ipv4 = append(set.ipv4, interval4{start: start & mask, end: start | ^mask})
			continue
		}
		a := prefix.Addr().As16()
		start := uint128{hi: binary.BigEndian.Uint64(a[:8]), lo: binary.BigEndian.Uint64(a[8:])}
		end := start
		switch bits := prefix.Bits(); {
		case bits < 64:
			mask := ^uint64(0) << (64 - bits)
			end.hi = start.hi | ^mask
			end.lo = ^uint64(0)
		case bits == 64:
			end.lo = ^uint64(0)
		default:
			mask := ^uint64(0) << (128 - bits)
			end.lo = start.lo | ^mask
		}
		set.ipv6 = append(set.ipv6, interval6{start: start, end: end})
	}
	set.ipv4 = compactIntervals(merge4(set.ipv4))
	set.ipv6 = compactIntervals(merge6(set.ipv6))
	return set, nil
}

func compactIntervals[T any](intervals []T) []T {
	if len(intervals) < cap(intervals)/2 {
		return append([]T(nil), intervals...)
	}
	return intervals
}

func merge4(intervals []interval4) []interval4 {
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].start != intervals[j].start {
			return intervals[i].start < intervals[j].start
		}
		return intervals[i].end < intervals[j].end
	})
	if len(intervals) == 0 {
		return intervals
	}
	out := intervals[:1]
	for _, next := range intervals[1:] {
		last := &out[len(out)-1]
		if next.start <= last.end || last.end != ^uint32(0) && next.start == last.end+1 {
			if next.end > last.end {
				last.end = next.end
			}
			continue
		}
		out = append(out, next)
	}
	return out
}

func compare128(a, b uint128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func merge6(intervals []interval6) []interval6 {
	sort.Slice(intervals, func(i, j int) bool {
		if c := compare128(intervals[i].start, intervals[j].start); c != 0 {
			return c < 0
		}
		return compare128(intervals[i].end, intervals[j].end) < 0
	})
	if len(intervals) == 0 {
		return intervals
	}
	out := intervals[:1]
	for _, next := range intervals[1:] {
		last := &out[len(out)-1]
		if compare128(next.start, last.end) <= 0 || adjacent128(last.end, next.start) {
			if compare128(next.end, last.end) > 0 {
				last.end = next.end
			}
			continue
		}
		out = append(out, next)
	}
	return out
}

func adjacent128(end, start uint128) bool {
	if end.lo != ^uint64(0) {
		return start.hi == end.hi && start.lo == end.lo+1
	}
	return end.hi != ^uint64(0) && start.hi == end.hi+1 && start.lo == 0
}

func (s *cidrSet) contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.Is4() {
		a := addr.As4()
		value := binary.BigEndian.Uint32(a[:])
		i := sort.Search(len(s.ipv4), func(i int) bool { return s.ipv4[i].start > value }) - 1
		return i >= 0 && value <= s.ipv4[i].end
	}
	if !addr.Is6() {
		return false
	}
	a := addr.As16()
	value := uint128{hi: binary.BigEndian.Uint64(a[:8]), lo: binary.BigEndian.Uint64(a[8:])}
	i := sort.Search(len(s.ipv6), func(i int) bool { return compare128(s.ipv6[i].start, value) > 0 }) - 1
	return i >= 0 && compare128(value, s.ipv6[i].end) <= 0
}

func (s *cidrSet) matches(addr netip.Addr, inverse bool, mode InverseMatchMode) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if mode != InverseMatchV2Fly && (addr.Is4() && len(s.ipv4) == 0 || addr.Is6() && len(s.ipv6) == 0) {
		return false
	}
	return s.contains(addr) != inverse
}

type compiledIPRule struct {
	set       *cidrSet
	inverse   bool
	ruleIndex int
}
