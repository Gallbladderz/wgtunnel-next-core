package georuntime

import "net/netip"

// Keep this predicate in sync with Android PublicDatDns.allowed. Geo routing's
// private-route exceptions never authorize a DAT destination.
func publicDatIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() ||
		ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || ip.IsMulticast() {
		return false
	}
	b := ip.AsSlice()
	first, second, third := b[0], b[1], b[2]
	if ip.Is4() {
		return first >= 1 && first <= 223 &&
			!(first == 100 && second >= 64 && second <= 127) &&
			!(first == 192 && (second == 0 || second == 88 && third == 99)) &&
			!(first == 198 && (second == 18 || second == 19 || second == 51 && third == 100)) &&
			!(first == 203 && second == 0 && third == 113)
	}
	return first >= 32 && first <= 63 &&
		!(first == 32 && second == 2) &&
		!(first == 32 && second == 1 && (third < 2 || third == 13 && b[3] == 184)) &&
		!(first == 63 && second == 255)
}
