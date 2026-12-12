//go:build capacity

package mailboxstate

import (
	"context"
	"sync/atomic"
)

var capacityReductions atomic.Uint64
var capacityReductionSeals atomic.Uint64
var capacityMessageReadReductions atomic.Uint64

type capacityReductionRouteKey struct{}

// WithCapacityReductionRoute attributes reducer work to an HTTP route.
func WithCapacityReductionRoute(ctx context.Context, route string) context.Context {
	return context.WithValue(ctx, capacityReductionRouteKey{}, route)
}

func capacityReduction(ctx context.Context) {
	capacityReductions.Add(1)
	if ctx.Value(capacityReductionRouteKey{}) == "/v3/messages/read" {
		capacityMessageReadReductions.Add(1)
	}
}
func capacityReductionSeal() { capacityReductionSeals.Add(1) }

// CapacityReductions reports work counts without mailbox contents.
func CapacityReductions(reset bool) map[string]uint64 {
	if reset {
		return map[string]uint64{"message_read_reductions": capacityMessageReadReductions.Swap(0), "reductions": capacityReductions.Swap(0), "seals": capacityReductionSeals.Swap(0)}
	}
	return map[string]uint64{"message_read_reductions": capacityMessageReadReductions.Load(), "reductions": capacityReductions.Load(), "seals": capacityReductionSeals.Load()}
}
