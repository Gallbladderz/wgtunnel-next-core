package geodata

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestMaxBytesLimitDoesNotOverflow(t *testing.T) {
	data := validGeoIPFixture()
	db, err := ReadGeoIP(bytes.NewReader(data), Limits{MaxBytes: math.MaxInt64})
	if err != nil {
		t.Fatal(err)
	}
	if db.Metadata().RecordCount != 10 {
		t.Fatalf("got %d records, want 10", db.Metadata().RecordCount)
	}
}

func TestCategoryExtractionLimit(t *testing.T) {
	ip, err := ReadGeoIP(bytes.NewReader(validGeoIPFixture()), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if count, err := ip.CategoryRecordCount("RU"); err != nil || count != 9 {
		t.Fatalf("record count = %d, %v", count, err)
	}
	if result, err := ip.CategoryWithLimit("ru", 1); !errors.Is(err, ErrResourceLimit) || len(result.Prefixes) != 0 {
		t.Fatalf("limited GeoIP extract = %+v, %v", result, err)
	}
	dat := testList(testGeoSiteEntry("ads", testDomain(DomainFull, "ads.example")))
	site, err := ReadGeoSite(bytes.NewReader(dat), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := site.CategoryWithLimit("ads", AttributeFilter{}, 0); !errors.Is(err, ErrResourceLimit) || len(result.Domains) != 0 {
		t.Fatalf("limited GeoSite extract = %+v, %v", result, err)
	}
	if result, err := site.CategoryWithLimit("ads", AttributeFilter{Require: []string{"absent"}}, 0); err != nil || len(result.Domains) != 0 {
		t.Fatalf("filtered GeoSite extract = %+v, %v", result, err)
	}
}

func TestSelectorResourceLimits(t *testing.T) {
	for _, selector := range []string{
		"geosite:" + strings.Repeat("x", DefaultLimits().MaxStringBytes+1),
		"geosite:category" + strings.Repeat("@tag", DefaultLimits().MaxAttributes+1),
	} {
		if _, err := ParseGeoSiteSelector(selector); !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("oversized selector: %v", err)
		}
	}
}
