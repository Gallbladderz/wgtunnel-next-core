package georuntime

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/wgtunnel/backend/geodata"
	"github.com/wgtunnel/backend/routing"
)

const MaxProfileDATBytes = 192 << 20

var (
	assetParsing    sync.Mutex
	ErrHashMismatch = errors.New("DAT hash mismatch")
)

// CheckProfile uses the same asset resolution and compiler limits as startup.
// It opens neither a FakeIP namespace nor any network sockets.
func CheckProfile(raw []byte, path string) error {
	cfg, err := DecodeConfig(raw)
	if err != nil {
		return err
	}
	assetParsing.Lock()
	defer assetParsing.Unlock()
	assets, err := loadAssets(cfg, path)
	if err != nil {
		return err
	}
	_, err = routing.CompileProfile(cfg.Profile, assets, compileLimits(cfg.Version))
	return err
}

func compileLimits(version int) routing.CompileLimits {
	limits := routing.DefaultCompileLimits()
	if version == 2 {
		limits.MaxMatcherBytes = 128 << 20
	}
	return limits
}

func loadAssets(cfg Config, path string) (routing.StaticAssets, error) {
	result := routing.StaticAssets{
		GeoIP:   make(map[string]*geodata.GeoIPDB),
		GeoSite: make(map[string]*geodata.GeoSiteDB),
	}
	assets := cfg.Assets
	if cfg.Version == 1 {
		assets = []Asset{cfg.GeoIP, cfg.GeoSite}
		assets[0].Type = routing.RuleGeoIP
		assets[1].Type = routing.RuleGeoSite
	} else {
		used := make(map[string]bool)
		for _, rule := range cfg.Profile.Rules {
			if rule.Enabled && (rule.Type == routing.RuleGeoIP || rule.Type == routing.RuleGeoSite) {
				used[rule.AssetID] = true
			}
		}
		assets = nil
		for _, asset := range cfg.Assets {
			if used[asset.ID] {
				assets = append(assets, asset)
			}
		}
	}
	if len(assets) == 0 {
		return result, nil
	}
	root, err := privateDATRoot(path)
	if err != nil {
		return result, err
	}
	defer root.Close()
	remaining := int64(MaxProfileDATBytes)
	for _, asset := range assets {
		var budget *int64
		if cfg.Version == 2 {
			budget = &remaining
		}
		switch asset.Type {
		case routing.RuleGeoIP:
			result.GeoIP[asset.ID], err = openAsset(root, asset, budget, geodata.ReadGeoIP)
		case routing.RuleGeoSite:
			result.GeoSite[asset.ID], err = openAsset(root, asset, budget, geodata.ReadGeoSite)
		}
		if err != nil {
			return result, fmt.Errorf("%s DAT: %w", asset.Type, err)
		}
	}
	return result, nil
}

func privateDATRoot(path string) (*os.Root, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("DAT directory is not a private directory")
	}
	return os.OpenRoot(path)
}

func openAsset[T any](root *os.Root, asset Asset, budget *int64, read func(io.Reader, geodata.Limits) (T, error)) (zero T, err error) {
	info, err := root.Lstat(asset.File)
	if err != nil {
		return zero, err
	}
	if !info.Mode().IsRegular() {
		return zero, errors.New("DAT is not a regular file")
	}
	if budget != nil {
		if info.Size() > *budget {
			return zero, geodata.ErrResourceLimit
		}
		*budget -= info.Size()
	}
	f, err := openRegularDAT(root, asset.File)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if !actual.Mode().IsRegular() || !os.SameFile(info, actual) || actual.Size() != info.Size() {
		return zero, errors.New("DAT changed during open")
	}
	if asset.SHA256 == "" {
		return read(f, geodata.Limits{})
	}
	hash := sha256.New()
	db, err := read(io.TeeReader(io.LimitReader(f, info.Size()+1), hash), geodata.Limits{})
	if err == nil && !strings.EqualFold(asset.SHA256, fmt.Sprintf("%x", hash.Sum(nil))) {
		return zero, ErrHashMismatch
	}
	return db, err
}
