//go:build capacity

package officialspaces

// CapacitySnapshotCache reports resource counts without repository contents.
func CapacitySnapshotCache() map[string]int {
	c := sourceSnapshots
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]int{
		"entries":            len(c.entries),
		"bytes":              c.bytes,
		"background_entries": c.background.Len(),
		"background_bytes":   c.backgroundBytes,
		"max_entries":        c.maxEntries,
		"max_bytes":          c.maxBytes,
	}
}
