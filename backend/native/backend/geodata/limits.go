package geodata

import (
	"fmt"
	"io"
	"math"
	"os"
)

type Limits struct {
	MaxBytes       int64
	MaxCategories  int
	MaxRecords     int
	MaxFields      int
	MaxEntryBytes  int
	MaxStringBytes int
	MaxAttributes  int
}

func DefaultLimits() Limits {
	return Limits{
		MaxBytes:       128 << 20,
		MaxCategories:  16_384,
		MaxRecords:     2_000_000,
		MaxFields:      16_000_000,
		MaxEntryBytes:  16 << 20,
		MaxStringBytes: 64 << 10,
		MaxAttributes:  64,
	}
}

func normalizeLimits(l Limits) (Limits, error) {
	defaults := DefaultLimits()
	if l.MaxBytes < 0 || l.MaxCategories < 0 || l.MaxRecords < 0 || l.MaxFields < 0 ||
		l.MaxEntryBytes < 0 || l.MaxStringBytes < 0 || l.MaxAttributes < 0 {
		return Limits{}, ErrInvalidLimits
	}
	if l.MaxBytes == 0 {
		l.MaxBytes = defaults.MaxBytes
	}
	if l.MaxCategories == 0 {
		l.MaxCategories = defaults.MaxCategories
	}
	if l.MaxRecords == 0 {
		l.MaxRecords = defaults.MaxRecords
	}
	if l.MaxFields == 0 {
		l.MaxFields = defaults.MaxFields
	}
	if l.MaxEntryBytes == 0 {
		l.MaxEntryBytes = defaults.MaxEntryBytes
	}
	if l.MaxStringBytes == 0 {
		l.MaxStringBytes = defaults.MaxStringBytes
	}
	if l.MaxAttributes == 0 {
		l.MaxAttributes = defaults.MaxAttributes
	}
	return l, nil
}

func readInput(r io.Reader, limits Limits) ([]byte, Limits, error) {
	limits, err := normalizeLimits(limits)
	if err != nil {
		return nil, Limits{}, err
	}
	if r == nil {
		return nil, Limits{}, fmt.Errorf("%w: nil reader", ErrInvalidRecord)
	}
	readLimit := limits.MaxBytes
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(r, readLimit))
	if err != nil {
		return nil, Limits{}, err
	}
	if int64(len(data)) > limits.MaxBytes {
		return nil, Limits{}, &LimitError{Resource: "input bytes", Limit: limits.MaxBytes}
	}
	return data, limits, nil
}

func readFile(path string, limits Limits) ([]byte, Limits, error) {
	limits, err := normalizeLimits(limits)
	if err != nil {
		return nil, Limits{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, Limits{}, err
	}
	defer file.Close()
	if info, statErr := file.Stat(); statErr == nil && info.Size() > limits.MaxBytes {
		return nil, Limits{}, &LimitError{Resource: "input bytes", Limit: limits.MaxBytes}
	}
	return readInput(file, limits)
}
