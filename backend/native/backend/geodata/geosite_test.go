package geodata

import (
	"bytes"
	"errors"
	"reflect"
	"sync"
	"testing"
)

func validGeoSiteFixture() []byte {
	negativeWeight := int64(-42)
	plain := testDomain(DomainPlain, "google", testAttribute("ADS", AttributeBool, 1))
	regex := testDomain(DomainRegex, `^ads[0-9]+\.example\.com$`, testAttribute("ads", AttributeBool, 0), testAttribute("weight", AttributeInt, uint64(negativeWeight)))
	root := testDomain(DomainRootDomain, "Example.com", testAttribute("!cn", AttributeUnset, 0))
	full := testDomain(DomainFull, "www.example.com", testAttribute("weight", AttributeInt, 100))
	duplicateDifferentOrder := testDomain(DomainRegex, `^ads[0-9]+\.example\.com$`,
		testAttribute("weight", AttributeInt, uint64(negativeWeight)), testAttribute("ads", AttributeBool, 0), testAttribute("ads", AttributeBool, 0))
	first := testMessage(testGeoSiteEntry(" Google ", plain, regex, root, full, duplicateDifferentOrder), testUnknownFields())
	second := testGeoSiteEntry("google", testDomain(DomainPlain, "google", testAttribute("ADS", AttributeBool, 1)))
	empty := testGeoSiteEntry("empty")
	return testMessage(testList(first, second, empty), testUnknownFields())
}

func TestGeoSiteDomainTypesAndAttributes(t *testing.T) {
	data := validGeoSiteFixture()
	db, err := ReadGeoSite(bytes.NewReader(data), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	metadata := db.Metadata()
	if metadata.Type != DatabaseGeoSite || metadata.Size != int64(len(data)) || metadata.RecordCount != 6 {
		t.Fatalf("metadata: %+v", metadata)
	}
	wantCategories := []CategoryMetadata{{Name: "empty"}, {Name: "google", RecordCount: 6}}
	if !reflect.DeepEqual(db.Categories(), wantCategories) {
		t.Fatalf("categories: got %+v want %+v", db.Categories(), wantCategories)
	}
	category, err := db.Category("GOOGLE", AttributeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(category.Domains) != 4 {
		t.Fatalf("deduplicated domains: got %d want 4: %+v", len(category.Domains), category.Domains)
	}
	wantTypes := []DomainType{DomainPlain, DomainRegex, DomainRootDomain, DomainFull}
	wantValues := []string{"google", `^ads[0-9]+\.example\.com$`, "Example.com", "www.example.com"}
	for i, domain := range category.Domains {
		if domain.Type != wantTypes[i] || domain.Value != wantValues[i] {
			t.Errorf("domain %d changed semantics: %+v", i, domain)
		}
	}
	if got := category.Domains[0].Attributes; len(got) != 1 || got[0].Key != "ADS" || got[0].Kind != AttributeBool || !got[0].Bool {
		t.Fatalf("boolean attribute: %+v", got)
	}
	if got := category.Domains[1].Attributes; len(got) != 2 || got[0].Key != "ads" || got[0].Bool || got[1].Kind != AttributeInt || got[1].Int != -42 {
		t.Fatalf("false and integer attributes: %+v", got)
	}
	if got := category.Domains[2].Attributes; len(got) != 1 || got[0].Kind != AttributeUnset || got[0].Key != "!cn" {
		t.Fatalf("unset attribute: %+v", got)
	}
	empty, err := db.Category("empty", AttributeFilter{})
	if err != nil || len(empty.Domains) != 0 {
		t.Fatalf("empty category: %+v %v", empty, err)
	}
	if _, err := db.Category("missing", AttributeFilter{}); !errors.Is(err, ErrCategoryNotFound) {
		t.Fatalf("missing category: %v", err)
	}
}

func TestGeoSiteAttributeFiltering(t *testing.T) {
	db, err := ReadGeoSite(bytes.NewReader(validGeoSiteFixture()), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		filter AttributeFilter
		want   int
	}{
		{"all", AttributeFilter{}, 4},
		{"case insensitive required", AttributeFilter{Require: []string{"ads"}}, 2},
		{"combined required", AttributeFilter{Require: []string{"ads", "weight"}}, 1},
		{"excluded", AttributeFilter{Exclude: []string{"ads"}}, 2},
		{"combined required and excluded", AttributeFilter{Require: []string{"weight"}, Exclude: []string{"ads"}}, 1},
		{"false boolean still present", AttributeFilter{Require: []string{"ADS"}}, 2},
		{"literal bang attribute", AttributeFilter{Require: []string{"!cn"}}, 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			category, err := db.Category("google", test.filter)
			if err != nil {
				t.Fatal(err)
			}
			if len(category.Domains) != test.want {
				t.Fatalf("got %d domains want %d: %+v", len(category.Domains), test.want, category.Domains)
			}
		})
	}
	selector, err := db.Selector("geosite:GOOGLE@ADS@!CN")
	if err != nil {
		t.Fatal(err)
	}
	if len(selector.Domains) != 0 {
		t.Fatalf("combined selector must require both literal attributes: %+v", selector.Domains)
	}
	parsed, err := ParseGeoSiteSelector("geosite:google@ads")
	if err != nil || parsed.Category != "google" || !reflect.DeepEqual(parsed.Filter.Require, []string{"ads"}) {
		t.Fatalf("selector: %+v %v", parsed, err)
	}
	for _, invalid := range []string{"google", "geosite:", "geosite:google@", "geosite:google@@ads"} {
		if _, err := ParseGeoSiteSelector(invalid); !errors.Is(err, ErrInvalidSelector) {
			t.Errorf("selector %q: %v", invalid, err)
		}
	}
}

func TestGeoSiteRejectsInvalidRecords(t *testing.T) {
	tests := map[string]struct {
		data []byte
		want error
	}{
		"unknown enum":       {testList(testGeoSiteEntry("bad", testDomain(DomainType(4), "example.com"))), ErrUnknownDomainType},
		"unknown large enum": {testList(testGeoSiteEntry("bad", testMessage(testVarintField(1, ^uint64(0)), testStringField(2, "x")))), ErrUnknownDomainType},
		"invalid regex":      {testList(testGeoSiteEntry("bad", testDomain(DomainRegex, "["))), ErrInvalidRegex},
		"empty value":        {testList(testGeoSiteEntry("bad", testDomain(DomainPlain, ""))), ErrInvalidRecord},
		"invalid value UTF8": {testList(testGeoSiteEntry("bad", testMessage(testBytesField(2, []byte{0xff})))), ErrInvalidRecord},
		"empty attribute":    {testList(testGeoSiteEntry("bad", testDomain(DomainPlain, "x", testAttribute("", AttributeBool, 1)))), ErrInvalidRecord},
		"empty category":     {testList(testGeoSiteEntry("")), ErrInvalidRecord},
		"wrong domain wire":  {testList(testMessage(testStringField(1, "bad"), testVarintField(2, 1))), ErrMalformedProtobuf},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadGeoSite(bytes.NewReader(test.data), Limits{}); !errors.Is(err, test.want) {
				t.Fatalf("got %v want %v", err, test.want)
			}
		})
	}
}

func TestGeoSiteResourceLimits(t *testing.T) {
	data := validGeoSiteFixture()
	tests := map[string]Limits{
		"bytes":       {MaxBytes: int64(len(data) - 1)},
		"records":     {MaxRecords: 2},
		"categories":  {MaxCategories: 1},
		"entry bytes": {MaxEntryBytes: 2},
		"strings":     {MaxStringBytes: 2},
		"attributes":  {MaxAttributes: 1},
		"fields":      {MaxFields: 2},
	}
	for name, limits := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadGeoSite(bytes.NewReader(data), limits); !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("got %v, want resource limit", err)
			}
		})
	}
}

func TestGeoSiteTruncatedInput(t *testing.T) {
	data := testList(testGeoSiteEntry("google",
		testDomain(DomainRootDomain, "example.com", testAttribute("ads", AttributeBool, 1)),
		testDomain(DomainRegex, `^www\.example\.com$`)))
	for length := 1; length < len(data); length++ {
		if _, err := ReadGeoSite(bytes.NewReader(data[:length]), Limits{}); !errors.Is(err, ErrMalformedProtobuf) {
			t.Fatalf("truncation at %d/%d: %v", length, len(data), err)
		}
	}
}

func TestGeoSiteConcurrentRead(t *testing.T) {
	db, err := ReadGeoSite(bytes.NewReader(validGeoSiteFixture()), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errorsChannel := make(chan error, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				category, err := db.Category("google", AttributeFilter{Require: []string{"ads"}})
				if err != nil {
					errorsChannel <- err
					return
				}
				if len(category.Domains) != 2 {
					errorsChannel <- errors.New("unexpected domain count")
					return
				}
				category.Domains[0].Value = "modified"
			}
		}()
	}
	wg.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		t.Error(err)
	}
	category, err := db.Category("google", AttributeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if category.Domains[0].Value != "google" {
		t.Fatal("caller mutated immutable database")
	}
}
