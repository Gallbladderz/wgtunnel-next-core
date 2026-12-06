package geodata

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

type realDAT struct {
	file       string
	size       int
	sha256     string
	categories []string
}

var realGeoIP = []realDAT{
	{file: "v2fly-geoip.dat", size: 23_876_117, sha256: "eedb24b3b9fcba27e06b92c0428dab90d9496083091ae4cf39e11387fd99d0e2", categories: []string{"private", "ru"}},
	{file: "xray-geoip.dat", size: 2_059_713, sha256: "bfe71741a30f75e908ebc59501d5f67fe4be0ec25cf8abc9d7288c7808091bc3", categories: []string{"private", "ru", "google", "telegram", "cloudflare"}},
}

var realGeoSite = []realDAT{
	{file: "v2fly-geosite.dat", size: 2_430_268, sha256: "7147a104390904a88d0b420252174595f37939d1c6f5e0321d979c2414e839a8", categories: []string{"google", "youtube", "category-ads-all"}},
	{file: "xray-geosite.dat", size: 7_740_965, sha256: "d32a15d7a1b2624cb31dff94afa938ba9f8fb8bf4eeb075a212700888cc4567e", categories: []string{"google", "youtube", "category-ads-all"}},
}

func readRealDAT(tb testing.TB, dat realDAT) []byte {
	tb.Helper()
	cache := os.Getenv("GEODATA_TEST_CACHE")
	if cache == "" {
		tb.Skip("set GEODATA_TEST_CACHE to run real DAT integration tests")
	}
	data, err := os.ReadFile(filepath.Join(cache, dat.file))
	if err != nil {
		tb.Fatal(err)
	}
	if len(data) != dat.size {
		tb.Fatalf("%s: size %d, want %d", dat.file, len(data), dat.size)
	}
	digest := sha256.Sum256(data)
	if got := hex.EncodeToString(digest[:]); got != dat.sha256 {
		tb.Fatalf("%s: SHA-256 %s, want %s", dat.file, got, dat.sha256)
	}
	return data
}

func checkCategoryCounts(tb testing.TB, metadata Metadata) {
	tb.Helper()
	total := 0
	seen := make(map[string]struct{}, len(metadata.Categories))
	for _, category := range metadata.Categories {
		if category.Name == "" || category.RecordCount < 0 {
			tb.Fatalf("invalid category metadata: %+v", category)
		}
		if _, exists := seen[category.Name]; exists {
			tb.Fatalf("duplicate normalized category %q", category.Name)
		}
		seen[category.Name] = struct{}{}
		total += category.RecordCount
	}
	if total != metadata.RecordCount {
		tb.Fatalf("category records %d, database records %d", total, metadata.RecordCount)
	}
}

func TestRealGeoIPDatabases(t *testing.T) {
	for _, dat := range realGeoIP {
		t.Run(dat.file, func(t *testing.T) {
			data := readRealDAT(t, dat)
			db, err := ReadGeoIP(bytes.NewReader(data), DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			metadata := db.Metadata()
			if metadata.RecordCount == 0 || len(metadata.Categories) == 0 {
				t.Fatalf("empty real database: %+v", metadata)
			}
			checkCategoryCounts(t, metadata)
			for _, name := range dat.categories {
				category, err := db.Category(name)
				if err != nil {
					t.Fatal(err)
				}
				if len(category.Prefixes) == 0 {
					t.Fatalf("category %q has no prefixes", name)
				}
				for _, prefix := range category.Prefixes {
					if !prefix.IsValid() || !prefix.Addr().IsValid() {
						t.Fatalf("category %q contains invalid prefix %v", name, prefix)
					}
				}
			}
			t.Logf("categories=%d records=%d bytes=%d", len(metadata.Categories), metadata.RecordCount, metadata.Size)
		})
	}
}

func TestRealGeoSiteDatabases(t *testing.T) {
	for _, dat := range realGeoSite {
		t.Run(dat.file, func(t *testing.T) {
			data := readRealDAT(t, dat)
			db, err := ReadGeoSite(bytes.NewReader(data), DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			metadata := db.Metadata()
			if metadata.RecordCount == 0 || len(metadata.Categories) == 0 {
				t.Fatalf("empty real database: %+v", metadata)
			}
			checkCategoryCounts(t, metadata)
			for _, name := range dat.categories {
				category, err := db.Category(name, AttributeFilter{})
				if err != nil {
					t.Fatal(err)
				}
				if len(category.Domains) == 0 {
					t.Fatalf("category %q has no domains", name)
				}
			}
			ads, err := db.Selector("geosite:google@ads")
			if err != nil {
				t.Fatal(err)
			}
			if len(ads.Domains) == 0 {
				t.Fatal("geosite:google@ads is empty")
			}
			t.Logf("categories=%d records=%d google@ads=%d bytes=%d", len(metadata.Categories), metadata.RecordCount, len(ads.Domains), metadata.Size)
		})
	}
}

func BenchmarkRealGeoIP(b *testing.B) {
	for _, dat := range realGeoIP {
		b.Run(dat.file, func(b *testing.B) {
			data := readRealDAT(b, dat)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				db, err := ReadGeoIP(bytes.NewReader(data), DefaultLimits())
				if err != nil {
					b.Fatal(err)
				}
				if i == 0 {
					metadata := db.Metadata()
					b.ReportMetric(float64(len(metadata.Categories)), "categories")
					b.ReportMetric(float64(metadata.RecordCount), "records")
				}
			}
		})
	}
}

func BenchmarkRealGeoSite(b *testing.B) {
	for _, dat := range realGeoSite {
		b.Run(dat.file, func(b *testing.B) {
			data := readRealDAT(b, dat)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				db, err := ReadGeoSite(bytes.NewReader(data), DefaultLimits())
				if err != nil {
					b.Fatal(err)
				}
				if i == 0 {
					metadata := db.Metadata()
					b.ReportMetric(float64(len(metadata.Categories)), "categories")
					b.ReportMetric(float64(metadata.RecordCount), "records")
				}
			}
		})
	}
}

func BenchmarkRealGeoIPCategory(b *testing.B) {
	for _, dat := range realGeoIP {
		b.Run(dat.file+"/ru", func(b *testing.B) {
			data := readRealDAT(b, dat)
			db, err := ReadGeoIP(bytes.NewReader(data), DefaultLimits())
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				category, err := db.Category("ru")
				if err != nil {
					b.Fatal(err)
				}
				if i == 0 {
					b.ReportMetric(float64(len(category.Prefixes)), "unique_prefixes")
				}
			}
		})
	}
}

func BenchmarkRealGeoSiteCategory(b *testing.B) {
	for _, dat := range realGeoSite {
		b.Run(dat.file+"/google", func(b *testing.B) {
			data := readRealDAT(b, dat)
			db, err := ReadGeoSite(bytes.NewReader(data), DefaultLimits())
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				category, err := db.Category("google", AttributeFilter{})
				if err != nil {
					b.Fatal(err)
				}
				if i == 0 {
					b.ReportMetric(float64(len(category.Domains)), "unique_domains")
				}
			}
		})
	}
}
