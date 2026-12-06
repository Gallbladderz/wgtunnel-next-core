package georuntime

import (
	"net/netip"
	"testing"
)

func TestPublicDATDestination(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
		"172.16.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.1.1",
		"198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
		"::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "2001::1", "2001:db8::1",
		"2002::1", "3fff::1", "fd00::1", "fe80::1",
	} {
		if publicDatIP(netip.MustParseAddr(address)) {
			t.Errorf("accepted %s", address)
		}
	}
	for _, address := range []string{"1.1.1.1", "93.184.216.34", "100.128.0.1", "2606:4700:4700::1111"} {
		if !publicDatIP(netip.MustParseAddr(address)) {
			t.Errorf("rejected %s", address)
		}
	}
}
