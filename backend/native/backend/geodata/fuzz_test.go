package geodata

import (
	"bytes"
	"testing"
)

func FuzzGeoIP(f *testing.F) {
	for _, seed := range [][]byte{nil, {0}, validGeoIPFixture(), {0x0a, 0x01, 0xff}, bytes.Repeat([]byte{0x80}, 32)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = ReadGeoIP(bytes.NewReader(data), Limits{MaxBytes: 1 << 20})
	})
}

func FuzzGeoSite(f *testing.F) {
	for _, seed := range [][]byte{nil, {0}, validGeoSiteFixture(), {0x0a, 0x01, 0xff}, bytes.Repeat([]byte{0x80}, 32)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = ReadGeoSite(bytes.NewReader(data), Limits{MaxBytes: 1 << 20})
	})
}
