// Package leftout logs how many records of a member's store a reader left out
// because it could not read them. The log has no content, names or addresses.
package leftout

import (
	"log/slog"
	"sync"
)

type store struct{ kind, space string }

var (
	mu       sync.Mutex
	reported = map[store]int{}
)

// Report logs the count for one store when it changes, not on every read.
func Report(kind, space string, count int) {
	key := store{kind, space}
	mu.Lock()
	previous := reported[key]
	if count == 0 {
		delete(reported, key)
	} else {
		reported[key] = count
	}
	mu.Unlock()
	if count != previous {
		slog.Warn("unreadable records left out", "kind", kind, "count", count, "previous", previous)
	}
}
