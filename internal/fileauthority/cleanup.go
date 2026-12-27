package fileauthority

import (
	"context"
	"slices"
	"time"
)

// CleanupAge is how long the bytes of an old version or a deleted file stay
// after Space Host first sees that no current version needs them.
const CleanupAge = 30 * 24 * time.Hour

// StoredFile lists what one private-byte reference occupies. Parts are records
// that several references can share.
type StoredFile struct {
	RecordBytes int64
	BlobBytes   int64
	Parts       map[string]int64
}

// CleanupLedger remembers when each unused reference was first seen. File
// records hold no time, so a lost ledger restarts the clock. It returns one
// time for each reference in unused, which maps it to the sorted revisions that
// used it. A changed list of revisions restarts that reference's clock.
type CleanupLedger interface {
	Observe(ctx context.Context, target Target, unused map[string][]string, now time.Time) (map[string]time.Time, error)
}

// CleanupReport says what a cleanup would remove now (Due) and later
// (Waiting). Nothing in this package deletes bytes.
type CleanupReport struct {
	Due, Waiting           int
	DueBytes, WaitingBytes int64
}

type cleanupReporter struct {
	ledger CleanupLedger
	now    func() time.Time
	report func(CleanupReport, error)
}

// ReportCleanup makes each complete file list also report unused bytes. A
// failed report does not fail the list. Call it before the authority is shared.
func (authority *Authority) ReportCleanup(ledger CleanupLedger, now func() time.Time, report func(CleanupReport, error)) {
	authority.cleanup = &cleanupReporter{ledger: ledger, now: now, report: report}
}

func (c *cleanupReporter) run(ctx context.Context, target Target, state State) {
	if state.stored == nil {
		c.report(CleanupReport{}, ErrIntegrity)
		return
	}
	now := c.now()
	since, err := c.ledger.Observe(ctx, target, state.unused, now)
	if err != nil {
		c.report(CleanupReport{}, err)
		return
	}
	due := map[string]bool{}
	for ref := range state.unused {
		first, ok := since[ref]
		if ok && !now.Before(first.Add(CleanupAge)) {
			due[ref] = true
		}
	}
	unused := map[string]bool{}
	for ref := range state.unused {
		unused[ref] = true
	}
	report := CleanupReport{Due: len(due), Waiting: len(unused) - len(due), DueBytes: freedBytes(state.stored, due)}
	report.WaitingBytes = freedBytes(state.stored, unused) - report.DueBytes
	c.report(report, nil)
}

// freedBytes leaves out each part that a reference outside removed still uses.
func freedBytes(stored map[string]StoredFile, removed map[string]bool) int64 {
	kept := map[string]bool{}
	for ref, file := range stored {
		if !removed[ref] {
			for part := range file.Parts {
				kept[part] = true
			}
		}
	}
	var total int64
	for ref := range removed {
		file := stored[ref]
		total += file.RecordBytes + file.BlobBytes
		for part, size := range file.Parts {
			if !kept[part] {
				kept[part] = true
				total += size
			}
		}
	}
	return total
}

// unusedBytes maps each stored reference that no current version needs to the
// revisions that used it. Bytes that no revision names may belong to a save
// that is still running, so they are left out.
func unusedBytes(files map[string]File, live State, stored map[string]StoredFile) map[string][]string {
	unused := map[string][]string{}
	for revision, file := range files {
		if _, ok := stored[file.Blob.CID]; ok {
			unused[file.Blob.CID] = append(unused[file.Blob.CID], revision)
		}
	}
	for _, heads := range live.Heads {
		for _, head := range heads {
			delete(unused, files[head].Blob.CID)
		}
	}
	for _, revisions := range unused {
		slices.Sort(revisions)
	}
	return unused
}
