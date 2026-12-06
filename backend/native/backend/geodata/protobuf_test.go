package geodata

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"testing"
)

func TestMalformedProtobuf(t *testing.T) {
	tests := map[string][]byte{
		"zero field":           {0},
		"invalid wire":         {0x0e},
		"truncated varint":     {0x08, 0x80},
		"overflow varint":      {0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02},
		"truncated bytes":      {0x0a, 0x02, 0x01},
		"truncated fixed32":    append(testTag(90, 5), 1, 2, 3),
		"truncated fixed64":    append(testTag(90, 1), 1, 2, 3),
		"unexpected end group": testTag(90, 4),
		"mismatched group":     testMessage(testTag(90, 3), testTag(91, 4)),
		"unterminated group":   testTag(90, 3),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadGeoIP(bytes.NewReader(data), Limits{}); !errors.Is(err, ErrMalformedProtobuf) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestUnknownFieldsAtEveryLevel(t *testing.T) {
	cidr := testMessage(testAddrCIDR("192.0.2.1", 32), testUnknownFields())
	geoIPEntry := testMessage(testGeoIPEntry("unknown", false, cidr), testUnknownFields())
	if _, err := ReadGeoIP(bytes.NewReader(testMessage(testList(geoIPEntry), testUnknownFields())), Limits{}); err != nil {
		t.Fatalf("GeoIP unknown fields: %v", err)
	}
	attribute := testMessage(testAttribute("ads", AttributeBool, 1), testUnknownFields())
	domain := testMessage(testDomain(DomainPlain, "example", attribute), testUnknownFields())
	geoSiteEntry := testMessage(testGeoSiteEntry("unknown", domain), testUnknownFields())
	if _, err := ReadGeoSite(bytes.NewReader(testMessage(testList(geoSiteEntry), testUnknownFields())), Limits{}); err != nil {
		t.Fatalf("GeoSite unknown fields: %v", err)
	}
}

func TestEmptyDatabases(t *testing.T) {
	geoIP, err := ReadGeoIP(bytes.NewReader(nil), Limits{})
	if err != nil || geoIP.Metadata().RecordCount != 0 || len(geoIP.Categories()) != 0 {
		t.Fatalf("empty GeoIP: %+v %v", geoIP, err)
	}
	geoSite, err := ReadGeoSite(bytes.NewReader(nil), Limits{})
	if err != nil || geoSite.Metadata().RecordCount != 0 || len(geoSite.Categories()) != 0 {
		t.Fatalf("empty GeoSite: %+v %v", geoSite, err)
	}
}

func TestArbitraryInputDoesNotPanic(t *testing.T) {
	inputs := [][]byte{
		{0xff}, {0x0a}, {0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f},
		bytes.Repeat([]byte{0x80}, 100), bytes.Repeat([]byte{0x08, 0x00}, 100),
	}
	for _, input := range inputs {
		_, _ = ReadGeoIP(bytes.NewReader(input), Limits{MaxBytes: 1024})
		_, _ = ReadGeoSite(bytes.NewReader(input), Limits{MaxBytes: 1024})
	}
}

func TestVarintAgainstEncodingBinary(t *testing.T) {
	random := rand.New(rand.NewPCG(81, 93))
	for i := range 12_000 {
		data := make([]byte, i%14)
		for j := range data {
			data[j] = byte(random.Uint32())
		}
		if i%2 == 0 {
			data = binary.AppendUvarint(data[:0], random.Uint64())
		}
		want, consumed := binary.Uvarint(data)
		got, n, err := consumeVarint(data)
		if consumed <= 0 {
			if !errors.Is(err, ErrMalformedProtobuf) {
				t.Fatalf("%x: expected malformed varint, got %v", data, err)
			}
		} else if err != nil || n != consumed || got != want {
			t.Fatalf("%x: got (%d, %d, %v), want (%d, %d)", data, got, n, err, want, consumed)
		}
	}
}
