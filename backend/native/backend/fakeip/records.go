package fakeip

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/routing"
)

var errResponse = errors.New("fakeip: invalid upstream DNS response")
var errResolve = errors.New("fakeip: DNS resolution failed")

type records struct {
	addresses []netip.Addr
	aliases   []*dns.CNAME
	soa       *dns.SOA
	rcode     int
	ttl       uint32
}

func (r *Resolver) readRecords(q dns.Question, msg *dns.Msg, out *records, name string, seen map[string]bool, validate func(netip.Addr) bool) (string, bool, error) {
	out.rcode = msg.Rcode
	if out.rcode != dns.RcodeSuccess && out.rcode != dns.RcodeNameError {
		return "", false, nil
	}

	aliases := make(map[string]*dns.CNAME)
	for _, rr := range msg.Answer {
		if alias, ok := rr.(*dns.CNAME); ok && alias.Hdr.Class == dns.ClassINET {
			owner := dns.CanonicalName(alias.Hdr.Name)
			if prev := aliases[owner]; prev != nil {
				if dns.CanonicalName(prev.Target) != dns.CanonicalName(alias.Target) {
					aliases[owner] = nil
					continue
				}
				if prev.Hdr.Ttl <= alias.Hdr.Ttl {
					continue
				}
			} else if _, ambig := aliases[owner]; ambig {
				continue
			}
			aliases[owner] = alias
		}
	}
	start := name
	for {
		alias, exists := aliases[name]
		if !exists {
			break
		}
		if alias == nil || len(out.aliases) == r.limits.MaxCNAME {
			return "", false, errResponse
		}
		for _, rr := range msg.Answer {
			h := rr.Header()
			if h.Class == dns.ClassINET && h.Rrtype == q.Qtype &&
				h.Rrtype != dns.TypeCNAME && dns.CanonicalName(h.Name) == name {
				return "", false, errResponse
			}
		}
		target, err := routing.NormalizeDomainName(alias.Target)
		if err != nil {
			return "", false, errResponse
		}
		next := dns.Fqdn(target)
		if seen[next] {
			return "", false, errResponse
		}
		out.aliases = append(out.aliases, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: alias.Hdr.Ttl},
			Target: next,
		})
		out.ttl = min(out.ttl, alias.Hdr.Ttl)
		seen[next] = true
		name = next
	}

	if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
		present := false
		for _, rr := range msg.Answer {
			h := rr.Header()
			if h.Rrtype != q.Qtype || h.Class != dns.ClassINET || dns.CanonicalName(h.Name) != name {
				continue
			}
			present = true
			if msg.Rcode != dns.RcodeSuccess {
				return "", false, errResponse
			}
			var addr netip.Addr
			switch a := rr.(type) {
			case *dns.A:
				if q.Qtype != dns.TypeA {
					return "", false, errResponse
				}
				addr, _ = netip.AddrFromSlice(a.A.To4())
			case *dns.AAAA:
				if q.Qtype != dns.TypeAAAA {
					return "", false, errResponse
				}
				addr, _ = netip.AddrFromSlice(a.AAAA)
			}
			if validate != nil && (!validate(addr) || !r.table.usableIP(addr) || standardNAT64(addr)) {
				return "", false, routing.ErrBlocked
			}
			if q.Qtype == dns.TypeAAAA && (!addr.Is6() || addr.Is4In6()) {
				continue
			}
			if !r.table.usableIP(addr) || standardNAT64(addr) {
				continue
			}
			out.ttl = min(out.ttl, h.Ttl)
			if slices.Contains(out.addresses, addr) {
				continue
			}
			if len(out.addresses) == r.limits.MaxAddresses {
				return "", false, errResponse
			}
			out.addresses = append(out.addresses, addr)
		}
		if len(out.addresses) > 0 {
			return "", false, nil
		}
		if present {
			return "", false, errResponse
		}
	}
	if q.Qtype == dns.TypeCNAME && msg.Rcode == dns.RcodeSuccess && len(out.aliases) > 0 {
		return "", false, nil
	}
	for _, rr := range msg.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok || soa.Hdr.Class != dns.ClassINET || !dns.IsSubDomain(dns.CanonicalName(soa.Hdr.Name), name) {
			continue
		}
		if out.soa == nil || dns.CountLabel(soa.Hdr.Name) > dns.CountLabel(out.soa.Hdr.Name) {
			out.soa = dns.Copy(soa).(*dns.SOA)
		}
	}
	if out.soa != nil {
		out.ttl = min(out.ttl, out.soa.Hdr.Ttl, out.soa.Minttl)
		return "", false, nil
	}
	if msg.Rcode == dns.RcodeSuccess && start != name && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) {
		return name, true, nil
	}
	out.ttl = 0
	return "", false, nil
}

func (t *Table) usableIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || IsSynthetic(addr) ||
		addr.IsMulticast() || addr.IsUnspecified() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	_, reserved := t.reserved[addr.Unmap()]
	return !reserved
}
