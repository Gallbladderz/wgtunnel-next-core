package geodata

import (
	"errors"
	"fmt"
)

var (
	ErrMalformedProtobuf = errors.New("malformed protobuf")
	ErrResourceLimit     = errors.New("geodata resource limit exceeded")
	ErrInvalidRecord     = errors.New("invalid geodata record")
	ErrCategoryNotFound  = errors.New("geodata category not found")
	ErrUnknownDomainType = errors.New("unknown geosite domain type")
	ErrInvalidRegex      = errors.New("invalid geosite regular expression")
	ErrInvalidSelector   = errors.New("invalid geosite selector")
	ErrInvalidLimits     = errors.New("invalid geodata limits")
)

type LimitError struct {
	Resource string
	Limit    int64
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("geodata %s exceeds limit %d", e.Resource, e.Limit)
}

func (e *LimitError) Unwrap() error { return ErrResourceLimit }

type RecordError struct {
	Category string
	Record   int
	Err      error
}

func (e *RecordError) Error() string {
	if e.Category == "" {
		return fmt.Sprintf("geodata entry %d: %v", e.Record, e.Err)
	}
	return fmt.Sprintf("geodata category %q record %d: %v", e.Category, e.Record, e.Err)
}

func (e *RecordError) Unwrap() error { return e.Err }

type CategoryNotFoundError struct {
	Category string
}

func (e *CategoryNotFoundError) Error() string {
	return fmt.Sprintf("geodata category %q: %v", e.Category, ErrCategoryNotFound)
}

func (e *CategoryNotFoundError) Unwrap() error { return ErrCategoryNotFound }
