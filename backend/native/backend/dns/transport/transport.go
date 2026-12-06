package transport

import (
	"context"
	"time"

	"github.com/miekg/dns"
)

// Transport is the common interface all DNS transports
type Transport interface {
	Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
	Close() error
}

type exchangeOptionsKey struct{}

type ExchangeOptions struct {
	SuppressLogging bool
	// RawOnly preserves the question, RCODE and TTLs in the selected transport.
	// Local returns an error when the platform only offers a hostname lookup.
	RawOnly bool
}

func WithExchangeOptions(ctx context.Context, opts ExchangeOptions) context.Context {
	return context.WithValue(ctx, exchangeOptionsKey{}, opts)
}

func Options(ctx context.Context) ExchangeOptions {
	opts, _ := ctx.Value(exchangeOptionsKey{}).(ExchangeOptions)
	return opts
}

func QueryLogging(ctx context.Context) bool {
	return !Options(ctx).SuppressLogging
}

// MatchesResponse verifies that a DNS response belongs to its request.
func MatchesResponse(query, response *dns.Msg) bool {
	if response == nil || !response.Response || response.Opcode != query.Opcode ||
		response.Id != query.Id || len(response.Question) != len(query.Question) {
		return false
	}
	for i, question := range query.Question {
		answer := response.Question[i]
		if dns.CanonicalName(question.Name) != dns.CanonicalName(answer.Name) ||
			question.Qtype != answer.Qtype || question.Qclass != answer.Qclass {
			return false
		}
	}
	return true
}

// PerAttemptContext bounds one candidate attempt to a fair share of whatever time remains on ctx,
// splitting evenly across remainingAttempts. Without this, transports that loop over multiple
// upstream addresses using the same shared ctx let a single slow/unreachable
// candidate consume the entire deadline, starving every later fallback
// candidate of any chance to be tried at all.
func PerAttemptContext(ctx context.Context, remainingAttempts int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remainingAttempts <= 1 {
		return context.WithCancel(ctx)
	}
	share := time.Until(deadline) / time.Duration(remainingAttempts)
	if share <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, share)
}

// LocalTransport is an extended interface for transports that talk to
// the platform's underlying network resolver
type LocalTransport interface {
	Transport
	SetNetworkHandleFunc(fn func() int64)
}
