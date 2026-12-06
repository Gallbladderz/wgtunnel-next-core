package routing

import (
	"errors"
	"fmt"

	"github.com/wgtunnel/backend/geodata"
)

var (
	ErrInvalidProfile       = errors.New("invalid routing profile")
	ErrInvalidRule          = errors.New("invalid routing rule")
	ErrDuplicateRuleID      = errors.New("duplicate routing rule ID")
	ErrAssetNotFound        = errors.New("routing asset not found")
	ErrRoutingResourceLimit = errors.New("routing resource limit exceeded")
)

type RuleCompileError struct {
	RuleID    string
	RuleIndex int
	Err       error
}

func (e *RuleCompileError) Error() string {
	if e.RuleID == "" {
		return fmt.Sprintf("routing rule at index %d: %v", e.RuleIndex, e.Err)
	}
	return fmt.Sprintf("routing rule %q at index %d: %v", e.RuleID, e.RuleIndex, e.Err)
}

func (e *RuleCompileError) Unwrap() error { return e.Err }

type AssetNotFoundError struct {
	AssetID string
	Kind    geodata.DatabaseType
}

func (e *AssetNotFoundError) Error() string {
	return fmt.Sprintf("%s asset %q: %v", e.Kind, e.AssetID, ErrAssetNotFound)
}

func (e *AssetNotFoundError) Unwrap() error { return ErrAssetNotFound }

type RoutingLimitError struct {
	Resource string
	Limit    int64
}

func (e *RoutingLimitError) Error() string {
	return fmt.Sprintf("routing %s exceeds limit %d", e.Resource, e.Limit)
}

func (e *RoutingLimitError) Unwrap() error { return ErrRoutingResourceLimit }
