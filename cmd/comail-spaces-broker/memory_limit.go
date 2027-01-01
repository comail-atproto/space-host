package main

import (
	"math"
	"os"
	"runtime/debug"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const (
	minBrokerMemoryLimit = 1 << 30
	brokerMemoryHeadroom = 512 << 20
	maxBrokerMemoryLimit = math.MaxInt64 / 2
)

// configureMemoryLimit applies a default Go soft memory limit when GOMEMLIMIT
// is unset so the broker heap does not grow unbounded under load. Any explicit
// GOMEMLIMIT value, including "off", is left untouched.
func configureMemoryLimit() (int64, bool) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return debug.SetMemoryLimit(-1), false
	}
	limit := defaultBrokerMemoryLimit()
	debug.SetMemoryLimit(limit)
	return limit, true
}

func defaultBrokerMemoryLimit() int64 {
	return brokerMemoryLimitForCaches(
		officialspaces.SnapshotCacheMaxBytes(),
		authorityv3.SummaryCacheMaxBytes(),
		mailboxstate.HotMailboxMaxBytes(),
		mailboxstate.DecodedRecordMaxBytes(),
		authorityv3.InventoryContinuationMaxBytes(),
	)
}

func brokerMemoryLimitForCaches(caches ...int64) int64 {
	var total int64
	for _, size := range caches {
		if size <= 0 {
			continue
		}
		if size > maxBrokerMemoryLimit-total {
			return maxBrokerMemoryLimit
		}
		total += size
	}
	// Leave 1.5x the cache budgets plus fixed headroom for active requests and
	// GC overhead so RSS stays bounded without thrashing live caches.
	extra := total/2 + brokerMemoryHeadroom
	if total > maxBrokerMemoryLimit-extra {
		return maxBrokerMemoryLimit
	}
	return max(minBrokerMemoryLimit, total+extra)
}
