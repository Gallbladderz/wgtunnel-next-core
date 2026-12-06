package geodata

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func validGeoIPFixture() []byte {
	first := testGeoIPEntry(" RU ", false,
		testAddrCIDR("0.0.0.0", 0),
		testAddrCIDR("192.0.2.129", 24),
		testAddrCIDR("203.0.113.9", 32),
		testAddrCIDR("::", 0),
		testAddrCIDR("2001:db8::1", 128),
		testAddrCIDR("192.0.2.1", 24),
		testAddrCIDR("::ffff:192.0.2.129", 120),
	)
	second := testMessage(
		testStringField(1, "ru"),
		testBytesField(2, testAddrCIDR("198.51.100.0", 24)),
		testBytesField(2, testAddrCIDR("203.0.113.9", 32)),
		testBytesField(4, []byte("ignored resource hash")),
		testStringField(5, "ignored-v2ray-code-alias"),
	)
	custom := testMessage(testGeoIPEntry("Custom-Service_1", true, testAddrCIDR("2001:db8:1::", 48)))
	empty := testGeoIPEntry("empty", false)
	return testMessage(testList(first, second, custom, empty), testUnknownFields())
}

func TestGeoIPCategoriesAndPrefixes(t *testing.T) {
	data := validGeoIPFixture()
	db, err := ReadGeoIP(bytes.NewReader(data), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	metadata := db.Metadata()
	if metadata.Type != DatabaseGeoIP || metadata.Size != int64(len(data)) || metadata.RecordCount != 10 {
		t.Fatalf("unexpected metadata: %+v", metadata)
	}
	wantCategories := []CategoryMetadata{
		{Name: "custom-service_1", RecordCount: 1},
		{Name: "empty", RecordCount: 0},
		{Name: "ru", RecordCount: 9},
	}
	if !reflect.DeepEqual(db.Categories(), wantCategories) {
		t.Fatalf("categories: got %+v want %+v", db.Categories(), wantCategories)
	}
	category, err := db.Category(" Ru ")
	if err != nil {
		t.Fatal(err)
	}
	wantPrefixes := []string{
		"0.0.0.0/0", "192.0.2.0/24", "203.0.113.9/32", "::/0",
		"2001:db8::1/128", "198.51.100.0/24",
	}
	if len(category.Prefixes) != len(wantPrefixes) {
		t.Fatalf("got %v", category.Prefixes)
	}
	for i, want := range wantPrefixes {
		if got := category.Prefixes[i].String(); got != want {
			t.Errorf("prefix %d: got %s want %s", i, got, want)
		}
	}
	if category.InverseMatch {
		t.Fatal("ordinary category became inverse")
	}
	inverse, err := db.Category("CUSTOM-SERVICE_1")
	if err != nil {
		t.Fatal(err)
	}
	if !inverse.InverseMatch || len(inverse.Prefixes) != 1 || inverse.Prefixes[0] != netip.MustParsePrefix("2001:db8:1::/48") {
		t.Fatalf("inverse semantics not preserved: %+v", inverse)
	}
	empty, err := db.Category("empty")
	if err != nil || len(empty.Prefixes) != 0 {
		t.Fatalf("empty category: %+v, %v", empty, err)
	}
	if _, err := db.Category("missing"); !errors.Is(err, ErrCategoryNotFound) {
		t.Fatalf("missing category error: %v", err)
	} else {
		var notFound *CategoryNotFoundError
		if !errors.As(err, &notFound) || notFound.Category != "missing" {
			t.Fatalf("typed missing category error: %v", err)
		}
	}
}

func TestGeoIPMappedIPv6Boundaries(t *testing.T) {
	for _, test := range []struct {
		address string
		prefix  int
		want    string
	}{
		{"::ffff:192.0.2.1", 96, "0.0.0.0/0"},
		{"::ffff:192.0.2.1", 128, "192.0.2.1/32"},
		{"::ffff:192.0.2.1", 120, "192.0.2.0/24"},
	} {
		db, err := ReadGeoIP(bytes.NewReader(testList(testGeoIPEntry("mapped", false, testAddrCIDR(test.address, test.prefix)))), Limits{})
		if err != nil {
			t.Fatal(err)
		}
		category, err := db.Category("mapped")
		if err != nil {
			t.Fatal(err)
		}
		if got := category.Prefixes[0].String(); got != test.want {
			t.Errorf("%s/%d: got %s want %s", test.address, test.prefix, got, test.want)
		}
	}
}

func TestGeoIPRejectsInvalidRecords(t *testing.T) {
	tests := map[string][]byte{
		"short IP":        testList(testGeoIPEntry("bad", false, testCIDR([]byte{1, 2, 3}, 24))),
		"long IP":         testList(testGeoIPEntry("bad", false, testCIDR(make([]byte, 17), 24))),
		"IPv4 prefix":     testList(testGeoIPEntry("bad", false, testAddrCIDR("192.0.2.1", 33))),
		"IPv6 prefix":     testList(testGeoIPEntry("bad", false, testAddrCIDR("2001:db8::1", 129))),
		"mapped prefix":   testList(testGeoIPEntry("bad", false, testAddrCIDR("::ffff:192.0.2.1", 95))),
		"empty category":  testList(testGeoIPEntry("", false)),
		"blank category":  testList(testGeoIPEntry("  ", false)),
		"invalid UTF-8":   testList(testMessage(testBytesField(1, []byte{0xff}))),
		"wrong CIDR wire": testMessage(testVarintField(1, 1)),
		"conflicting inverse": testList(
			testGeoIPEntry("same", false, testAddrCIDR("192.0.2.1", 32)),
			testGeoIPEntry("SAME", true, testAddrCIDR("192.0.2.2", 32)),
		),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadGeoIP(bytes.NewReader(data), Limits{}); !errors.Is(err, ErrInvalidRecord) && !errors.Is(err, ErrMalformedProtobuf) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestGeoIPResourceLimits(t *testing.T) {
	data := validGeoIPFixture()
	tests := map[string]Limits{
		"bytes":       {MaxBytes: int64(len(data) - 1)},
		"records":     {MaxRecords: 2},
		"categories":  {MaxCategories: 1},
		"entry bytes": {MaxEntryBytes: 2},
		"strings":     {MaxStringBytes: 2},
		"fields":      {MaxFields: 2},
	}
	for name, limits := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadGeoIP(bytes.NewReader(data), limits); !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("got %v, want resource limit", err)
			}
		})
	}
	if _, err := ReadGeoIP(bytes.NewReader(data), Limits{MaxBytes: -1}); !errors.Is(err, ErrInvalidLimits) {
		t.Fatalf("negative limit: %v", err)
	}
}

func TestGeoIPTruncatedInput(t *testing.T) {
	data := testList(testGeoIPEntry("ru", false,
		testAddrCIDR("192.0.2.1", 32), testAddrCIDR("2001:db8::1", 128)))
	for length := 1; length < len(data); length++ {
		if _, err := ReadGeoIP(bytes.NewReader(data[:length]), Limits{}); !errors.Is(err, ErrMalformedProtobuf) {
			t.Fatalf("truncation at %d/%d: %v", length, len(data), err)
		}
	}
}

func TestGeoIPFileAndConcurrentRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, validGeoIPFixture(), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := ReadGeoIPFile(path, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	const readers = 24
	var wg sync.WaitGroup
	errorsChannel := make(chan error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				category, err := db.Category("ru")
				if err != nil {
					errorsChannel <- err
					return
				}
				if len(category.Prefixes) != 6 {
					errorsChannel <- errors.New("unexpected prefix count")
					return
				}
				category.Prefixes[0] = netip.MustParsePrefix("203.0.113.0/24")
				metadata := db.Metadata()
				metadata.Categories[0].Name = "modified"
			}
		}()
	}
	wg.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		t.Error(err)
	}
	category, err := db.Category("ru")
	if err != nil {
		t.Fatal(err)
	}
	if category.Prefixes[0] != netip.MustParsePrefix("0.0.0.0/0") || db.Categories()[0].Name != "custom-service_1" {
		t.Fatal("caller mutated immutable database metadata or results")
	}
}
