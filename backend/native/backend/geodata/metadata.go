package geodata

type DatabaseType string

const (
	DatabaseGeoIP   DatabaseType = "geoip"
	DatabaseGeoSite DatabaseType = "geosite"
)

type CategoryMetadata struct {
	Name        string
	RecordCount int
}

type Metadata struct {
	Type        DatabaseType
	Size        int64
	RecordCount int
	Categories  []CategoryMetadata
}

type wireRange struct {
	start int
	end   int
}

func metadataCopy(kind DatabaseType, size, records int, names []string, counts map[string]int) Metadata {
	categories := make([]CategoryMetadata, len(names))
	for i, name := range names {
		categories[i] = CategoryMetadata{Name: name, RecordCount: counts[name]}
	}
	return Metadata{
		Type:        kind,
		Size:        int64(size),
		RecordCount: records,
		Categories:  categories,
	}
}
