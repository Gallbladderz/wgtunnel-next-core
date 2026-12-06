package georuntime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/wgtunnel/backend/geodata"
	"github.com/wgtunnel/backend/routing"
)

type inspectionRequest struct {
	Directory, File, Query, Selector, SHA256 string
	Details                                  bool
	Type                                     routing.RuleType
	Offset, Limit                            int
	Config                                   json.RawMessage `json:",omitempty"`
	Template                                 string
	Assets                                   []Asset
}

type inspectionResult struct {
	RuleID                              string           `json:",omitempty"`
	RuleIndex                           *int             `json:",omitempty"`
	Error                               string           `json:",omitempty"`
	Type                                routing.RuleType `json:",omitempty"`
	CategoryCount, RecordCount, Matches int
	Categories                          []geodata.CategoryMetadata `json:",omitempty"`
	AttributeKeys                       []string                   `json:",omitempty"`
	SelectedRecords                     *int                       `json:",omitempty"`
	InverseMatch, IPv4, IPv6            bool
	Snapshot                            string   `json:",omitempty"`
	References                          []string `json:",omitempty"`
}

var (
	errInvalidFormat = errors.New("invalid or empty DAT")
	errWrongType     = errors.New("wrong DAT type")
	errChooseType    = errors.New("choose the DAT type")
)

// InspectDAT is the bounded JSON bridge for the Android repository.
func InspectDAT(raw []byte) []byte {
	var request inspectionRequest
	if err := decode(raw, &request); err != nil {
		return []byte(`{"Error":"InvalidRequest"}`)
	}
	result, err := inspect(request)
	if err != nil {
		result = inspectionResult{Error: inspectionError(err)}
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > MaxConfigBytes {
		return []byte(`{"Error":"ResourceLimit"}`)
	}
	return encoded
}

func inspectionError(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "Missing"
	case errors.Is(err, os.ErrPermission):
		return "PermissionDenied"
	case errors.Is(err, ErrHashMismatch):
		return "HashMismatch"
	case errors.Is(err, geodata.ErrResourceLimit):
		return "ResourceLimit"
	case errors.Is(err, geodata.ErrCategoryNotFound):
		return "CategoryNotFound"
	case errors.Is(err, geodata.ErrInvalidSelector):
		return "InvalidSelector"
	case errors.Is(err, geodata.ErrMalformedProtobuf):
		return "MalformedProtobuf"
	case errors.Is(err, errWrongType):
		return "WrongType"
	case errors.Is(err, errChooseType):
		return "ChooseType"
	default:
		return "InvalidFormat"
	}
}

func inspect(request inspectionRequest) (inspectionResult, error) {
	if !filepath.IsAbs(request.Directory) {
		return inspectionResult{}, errInvalidFormat
	}
	if request.Template != "" {
		return prepareSnapshot(request)
	}
	if request.Config != nil {
		if err := CheckProfile(request.Config, request.Directory); err != nil {
			if !request.Details {
				return inspectionResult{Error: "IncompatibleProfile"}, nil
			}
			result := inspectionResult{Error: inspectionError(err)}
			switch {
			case errors.Is(err, routing.ErrInvalidRule), errors.Is(err, routing.ErrInvalidProfile),
				errors.Is(err, routing.ErrDuplicateRuleID):
				result.Error = "InvalidRequest"
			case errors.Is(err, routing.ErrRoutingResourceLimit):
				result.Error = "ResourceLimit"
			case errors.Is(err, routing.ErrAssetNotFound):
				result.Error = "Missing"
			}
			var rule *routing.RuleCompileError
			if errors.As(err, &rule) {
				result.RuleID, result.RuleIndex = rule.RuleID, &rule.RuleIndex
			}
			return result, nil
		}
		return inspectionResult{}, nil
	}
	if !filepath.IsLocal(request.File) || filepath.Base(request.File) != request.File ||
		len(request.File) > 128 || !strings.HasSuffix(request.File, ".dat") ||
		request.Offset < 0 || request.Limit < 0 || request.Limit > 100 ||
		len(request.Query) > 2048 || len(request.Selector) > 2048 {
		return inspectionResult{}, errInvalidFormat
	}
	assetParsing.Lock()
	defer assetParsing.Unlock()
	root, err := privateDATRoot(request.Directory)
	if err != nil {
		return inspectionResult{}, err
	}
	defer root.Close()
	asset := Asset{File: request.File, SHA256: request.SHA256}
	if request.Type == "" {
		_, ipErr := inspectGeoIP(root, asset, request)
		_, siteErr := inspectGeoSite(root, asset, request)
		if (ipErr == nil) == (siteErr == nil) {
			if ipErr == nil {
				return inspectionResult{}, errChooseType
			}
			return inspectionResult{}, ipErr
		}
		if ipErr == nil {
			request.Type = routing.RuleGeoIP
		} else {
			request.Type = routing.RuleGeoSite
		}
	}
	var result inspectionResult
	switch request.Type {
	case routing.RuleGeoIP:
		result, err = inspectGeoIP(root, asset, request)
		if request.Selector == "" && isFormatError(err) {
			if _, other := inspectGeoSite(root, asset, request); other == nil {
				err = errWrongType
			}
		}
	case routing.RuleGeoSite:
		result, err = inspectGeoSite(root, asset, request)
		if request.Selector == "" && isFormatError(err) {
			if _, other := inspectGeoIP(root, asset, request); other == nil {
				err = errWrongType
			}
		}
	default:
		err = errInvalidFormat
	}
	return result, err
}

func isFormatError(err error) bool {
	return errors.Is(err, errInvalidFormat) || errors.Is(err, geodata.ErrInvalidRecord) ||
		errors.Is(err, geodata.ErrMalformedProtobuf) || errors.Is(err, geodata.ErrUnknownDomainType)
}

func summarize(md geodata.Metadata, request inspectionRequest) (inspectionResult, error) {
	if len(md.Categories) == 0 || md.RecordCount == 0 {
		return inspectionResult{}, errInvalidFormat
	}
	result := inspectionResult{
		Type: routing.RuleType(md.Type), CategoryCount: len(md.Categories), RecordCount: md.RecordCount,
	}
	query := strings.ToLower(request.Query)
	for _, category := range md.Categories {
		if !strings.Contains(category.Name, query) {
			continue
		}
		if result.Matches >= request.Offset && len(result.Categories) < request.Limit {
			result.Categories = append(result.Categories, category)
		}
		result.Matches++
	}
	return result, nil
}

func inspectGeoIP(root *os.Root, asset Asset, request inspectionRequest) (inspectionResult, error) {
	db, err := openAsset(root, asset, nil, geodata.ReadGeoIP)
	if err != nil {
		return inspectionResult{}, err
	}
	result, err := summarize(db.Metadata(), request)
	if err != nil || request.Selector == "" {
		return result, err
	}
	category, err := db.CategoryWithLimit(strings.TrimPrefix(request.Selector, "geoip:"), 100_000)
	if err != nil {
		return result, err
	}
	count := len(category.Prefixes)
	result.SelectedRecords = &count
	result.InverseMatch = category.InverseMatch
	for _, prefix := range category.Prefixes {
		result.IPv4 = result.IPv4 || prefix.Addr().Is4()
		result.IPv6 = result.IPv6 || prefix.Addr().Is6()
	}
	return result, nil
}

func inspectGeoSite(root *os.Root, asset Asset, request inspectionRequest) (inspectionResult, error) {
	db, err := openAsset(root, asset, nil, geodata.ReadGeoSite)
	if err != nil {
		return inspectionResult{}, err
	}
	result, err := summarize(db.Metadata(), request)
	if err != nil || request.Selector == "" {
		return result, err
	}
	selector, err := geodata.ParseGeoSiteSelector("geosite:" + strings.TrimPrefix(request.Selector, "geosite:"))
	if err != nil {
		return result, err
	}
	base, err := db.CategoryWithLimit(selector.Category, geodata.AttributeFilter{}, 100_000)
	if err != nil {
		return result, err
	}
	keys := make(map[string]bool)
	size := 0
	for _, record := range base.Domains {
		for _, attribute := range record.Attributes {
			if !keys[attribute.Key] {
				size += len(attribute.Key) + 1
				if size > MaxConfigBytes/4 {
					return result, geodata.ErrResourceLimit
				}
				keys[attribute.Key] = true
				result.AttributeKeys = append(result.AttributeKeys, attribute.Key)
			}
		}
	}
	sort.Strings(result.AttributeKeys)
	count := len(base.Domains)
	if len(selector.Filter.Require)+len(selector.Filter.Exclude) != 0 {
		filtered, err := db.CategoryWithLimit(selector.Category, selector.Filter, 100_000)
		if err != nil {
			return result, err
		}
		count = len(filtered.Domains)
	}
	result.SelectedRecords = &count
	return result, nil
}

func prepareSnapshot(request inspectionRequest) (inspectionResult, error) {
	cfg, err := decodeConfig([]byte(request.Template), true)
	if err != nil || cfg.Version != 2 {
		return inspectionResult{Error: "InvalidRequest"}, nil
	}
	refs := make(map[string]bool)
	required := make(map[string]bool)
	for _, rule := range cfg.Profile.Rules {
		if rule.Type != routing.RuleGeoIP && rule.Type != routing.RuleGeoSite {
			continue
		}
		if rule.AssetID != "" {
			refs[rule.AssetID] = true
		}
		if rule.Enabled {
			required[rule.AssetID] = true
		}
	}
	result := inspectionResult{}
	for ref := range refs {
		result.References = append(result.References, ref)
	}
	sort.Strings(result.References)
	if request.Query == "enabled-references" {
		result.References = nil
		for ref := range required {
			result.References = append(result.References, ref)
		}
		sort.Strings(result.References)
		return result, nil
	}
	if request.Query == "references" {
		return result, nil
	}
	for _, asset := range request.Assets {
		if required[asset.ID] {
			cfg.Assets = append(cfg.Assets, asset)
		}
	}
	if err := cfg.validate(); err != nil {
		return inspectionResult{Error: "IncompatibleProfile"}, nil
	}
	snapshot, err := json.Marshal(cfg)
	if err != nil {
		return inspectionResult{}, err
	}
	result.Snapshot = string(snapshot)
	return result, nil
}
