package georuntime

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wgtunnel/backend/geodata"
	"github.com/wgtunnel/backend/routing"
)

func TestManagedSnapshot(t *testing.T) {
	dir := t.TempDir()
	const ip = "\x0a\x0f\x0a\x03LAB\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18"
	const ipOther = "\x0a\x0f\x0a\x03LAB\x12\x08\x0a\x04\xc6\x33\x64\x00\x10\x18"
	const site = "\x0a\x17\x0a\x03LAB\x12\x10\x08\x03\x12\x0cyoutube.test"
	const siteOther = "\x0a\x17\x0a\x03LAB\x12\x10\x08\x03\x12\x0cblocked.test"
	assets := []Asset{
		testAsset(t, dir, "ip1", routing.RuleGeoIP, ip),
		testAsset(t, dir, "ip2", routing.RuleGeoIP, ipOther),
		testAsset(t, dir, "site1", routing.RuleGeoSite, site),
		testAsset(t, dir, "site2", routing.RuleGeoSite, siteOther),
		{ID: "unused", Type: routing.RuleGeoIP, File: "missing.dat", SHA256: strings.Repeat("0", 64)},
	}
	template := `{"version":2,"enabled":true,"profile":{"id":"fixture","defaultAction":"VPN","unknownDomainPolicy":"CONTINUE","rules":[
	  {"id":"site2","enabled":true,"type":"geosite","value":"LAB","assetID":"site2","action":"BLOCK"},
	  {"id":"site1","enabled":true,"type":"geosite","value":"LAB","assetID":"site1","action":"VPN"},
	  {"id":"ip1","enabled":true,"type":"geoip","value":"LAB","assetID":"ip1","action":"DIRECT"},
	  {"id":"ip2","enabled":true,"type":"geoip","value":"LAB","assetID":"ip2","action":"BLOCK"},
	  {"id":"disabled","enabled":false,"type":"geoip","value":"missing","assetID":"unused","action":"BLOCK"}
	]}}`
	raw, err := json.Marshal(inspectionRequest{Directory: dir, Template: template, Assets: assets})
	if err != nil {
		t.Fatal(err)
	}
	var result inspectionResult
	if err := json.Unmarshal(InspectDAT(raw), &result); err != nil || result.Error != "" {
		t.Fatalf("snapshot: %+v, %v", result, err)
	}
	if err := CheckProfile([]byte(result.Snapshot), dir); err != nil {
		t.Fatal(err)
	}
	cfg, err := DecodeConfig([]byte(result.Snapshot))
	if err != nil || len(cfg.Assets) != 4 {
		t.Fatalf("snapshot loaded unused DAT: %+v, %v", cfg.Assets, err)
	}
	s := &Session{engine: routing.NewEngine()}
	if err := s.loadProfile(cfg, dir); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, address string
		want          routing.OutboundAction
	}{
		{"blocked.test", "192.0.2.1:443", routing.Block},
		{"youtube.test", "198.51.100.1:443", routing.VPN},
		{"", "192.0.2.1:443", routing.Direct},
		{"", "198.51.100.1:443", routing.Block},
	} {
		decision := s.engine.Decide(routing.RoutingContext{
			Domain: tc.host, Destination: netip.MustParseAddrPort(tc.address),
		})
		if decision.Action != tc.want {
			t.Errorf("%s %s: got %+v, want %s", tc.host, tc.address, decision, tc.want)
		}
	}

	cfg.Assets[0].SHA256 = strings.Repeat("0", 64)
	if err := s.loadProfile(cfg, dir); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected hash mismatch: %v", err)
	}
	decision := s.engine.Decide(routing.RoutingContext{Destination: netip.MustParseAddrPort("192.0.2.1:443")})
	if decision.Action != routing.Direct {
		t.Fatalf("failed update replaced active engine: %+v", decision)
	}
	cfg.Assets[0] = testAsset(t, dir, "ip-new", routing.RuleGeoIP, strings.Replace(ip, "LAB", "NEW", 1))
	cfg.Assets[0].ID = "ip1"
	if err := s.loadProfile(cfg, dir); !errors.Is(err, geodata.ErrCategoryNotFound) {
		t.Fatalf("expected incompatible category: %v", err)
	}
}

func testAsset(t *testing.T, dir, id string, kind routing.RuleType, data string) Asset {
	t.Helper()
	file := id + ".dat"
	if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return Asset{ID: id, File: file, Type: kind, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data)))}
}

func FuzzInspectDAT(f *testing.F) {
	f.Add([]byte(`{"Directory":"/","File":"../invalid.dat","Type":"geosite"}`))
	f.Add([]byte(`{"Directory":"/","Template":"{\"version\":2}","Query":"references"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var request inspectionRequest
		if decode(raw, &request) == nil {
			// Restrict fuzz inputs to an isolated directory and JSON/selector parsing.
			request.Directory = "/nonexistent-dat-fuzz-root"
			raw, _ = json.Marshal(request)
		}
		out := InspectDAT(raw)
		if !json.Valid(out) || len(out) > MaxConfigBytes {
			t.Fatal("invalid bridge response")
		}
	})
}

func BenchmarkManagedCategoryPage(b *testing.B) {
	dir := os.Getenv("GEODATA_TEST_CACHE")
	if dir == "" {
		b.Skip("GEODATA_TEST_CACHE is unavailable")
	}
	for _, file := range []string{"v2fly-geoip.dat", "v2fly-geosite.dat", "xray-geoip.dat", "xray-geosite.dat"} {
		b.Run(file, func(b *testing.B) {
			kind, query := routing.RuleGeoIP, "private"
			if strings.Contains(file, "geosite") {
				kind, query = routing.RuleGeoSite, "youtube"
			}
			request, err := json.Marshal(inspectionRequest{Directory: dir, File: file, Type: kind, Query: query, Limit: 20})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				var response inspectionResult
				if err := json.Unmarshal(InspectDAT(request), &response); err != nil || response.Matches < 1 {
					b.Fatalf("metadata: %+v, %v", response, err)
				}
			}
		})
	}
}

func TestInspectDATReportsRuleError(t *testing.T) {
	dir := t.TempDir()
	template := `{"version":2,"enabled":true,"profile":{"id":"fixture","defaultAction":"VPN","rules":[
		{"id":"disabled","enabled":false,"type":"geosite","value":"missing","assetID":"site","action":"BLOCK"},
		{"id":"bad","enabled":true,"type":"cidr","value":"192.0.2.0/99","action":"DIRECT"}
	]}}`
	inspectRequest := func(request inspectionRequest) inspectionResult {
		t.Helper()
		request.Directory = dir
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var response inspectionResult
		if err := json.Unmarshal(InspectDAT(raw), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	all := inspectRequest(inspectionRequest{Template: template, Query: "references"})
	enabled := inspectRequest(inspectionRequest{Template: template, Query: "enabled-references"})
	if len(all.References) != 1 || all.References[0] != "site" || len(enabled.References) != 0 {
		t.Fatalf("unexpected references: all=%+v enabled=%+v", all, enabled)
	}
	snapshot := inspectRequest(inspectionRequest{Template: template})
	if snapshot.Error != "" {
		t.Fatal(snapshot.Error)
	}
	request := inspectionRequest{Config: json.RawMessage(snapshot.Snapshot)}
	if response := inspectRequest(request); response.Error != "IncompatibleProfile" || response.RuleIndex != nil {
		t.Fatalf("legacy response: %+v", response)
	}
	request.Details = true
	if response := inspectRequest(request); response.Error != "InvalidRequest" || response.RuleID != "bad" ||
		response.RuleIndex == nil || *response.RuleIndex != 1 {
		t.Fatalf("detailed response: %+v", response)
	}
}
