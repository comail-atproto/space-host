package mailboxstate

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"unicode/utf8"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

// maxPartialHistory bounds the work for one history that does not verify as a
// whole. A longer one is left out.
const maxPartialHistory = 256

type revisionOrder struct {
	claim, rkey, operation string
	height                 uint64
}

// reduceReadable reduces one complete history. If that fails, it keeps each
// revision, parents first, that verifies together with the ones kept before.
// Every result has passed the same checks as a complete history.
func reduceReadable[R, S any](revisions []R, claims map[string]string, reduce func([]R, map[string]string) (S, error), order func(R) revisionOrder) (S, []R, error) {
	state, err := reduce(revisions, cloneStringMap(claims))
	if err == nil {
		return state, revisions, nil
	}
	var none S
	if len(revisions) > maxPartialHistory {
		return none, nil, err
	}
	ordered := slices.Clone(revisions)
	slices.SortFunc(ordered, func(left, right R) int {
		a, b := order(left), order(right)
		return cmp.Or(cmp.Compare(a.height, b.height), compareUTF8(a.operation, b.operation), compareUTF8(a.rkey, b.rkey))
	})
	kept, keptClaims := []R{}, map[string]string{}
	for _, revision := range ordered {
		entry := order(revision)
		if _, used := keptClaims[entry.claim]; used || claims[entry.claim] != entry.rkey {
			continue
		}
		keptClaims[entry.claim] = entry.rkey
		if next, nextErr := reduce(append(slices.Clone(kept), revision), cloneStringMap(keptClaims)); nextErr == nil {
			state, err = next, nil
			kept = append(kept, revision)
		} else {
			delete(keptClaims, entry.claim)
		}
	}
	if err != nil {
		return none, nil, err
	}
	return state, kept, nil
}

// separateFolderNames gives live folders different names. Two saves that
// arrive together, or one that arrives late, can leave two folders with one
// name. The first folder by ID keeps it and the others show a number, without a
// change to any record. States are sorted by folder ID.
func separateFolderNames(repoDID string, states []ReducedFolderState) {
	taken := make(map[string]bool, len(states)+len(standardFolderNames))
	for _, name := range standardFolderNames {
		taken[foldFolderName(name)] = true
	}
	var second []int
	for i, state := range states {
		if _, standard := standardRoleForID(repoDID, state.FolderID); standard || state.Tombstone {
			continue
		}
		if folded := foldFolderName(state.Name); taken[folded] {
			second = append(second, i)
		} else {
			taken[folded] = true
		}
	}
	for _, i := range second {
		for number := 2; ; number++ {
			suffix := fmt.Sprintf(" (%d)", number)
			name := states[i].Name
			for len(name)+len(suffix) > 255 {
				_, size := utf8.DecodeLastRuneInString(name)
				name = name[:len(name)-size]
			}
			name += suffix
			if folded := foldFolderName(name); !taken[folded] {
				taken[folded] = true
				states[i].Name = name
				states[i].StateDigest = digestReducedFolderState(states[i])
				break
			}
		}
	}
}

// imapIdentityPrefix keeps the numbered identities up to the first one that is
// missing or invalid. The numbers after it are in use, so no identity is ever
// given out twice. records are sorted by key.
func imapIdentityPrefix(repoDID string, records []imapuid.Record) []imapuid.Record {
	if _, err := imapuid.ReduceInventory(repoDID, records); err == nil {
		return records
	}
	size := sort.Search(len(records), func(n int) bool {
		_, err := imapuid.ReduceInventory(repoDID, records[:n+1])
		return err != nil
	})
	return records[:size]
}

// reduceSubmissions leaves out each submission that has a record which cannot
// be read. A bad record that names no submission could belong to any of them,
// so then all are left out: a journal with a gap could send mail twice.
func reduceSubmissions(repoDID string, records, bad []submissionstate.SourceRecord) ([]submissionstate.Submission, int) {
	if len(bad) == 0 {
		if submissions, err := submissionstate.ReduceInventory(repoDID, records); err == nil {
			return submissions, 0
		}
	}
	operation := func(record submissionstate.SourceRecord) string {
		var named struct {
			OperationID string `json:"operationId"`
		}
		_ = json.Unmarshal(record.Value, &named)
		return named.OperationID
	}
	byOperation := make(map[string][]submissionstate.SourceRecord)
	for _, record := range records {
		byOperation[operation(record)] = append(byOperation[operation(record)], record)
	}
	leftOut := len(bad)
	for _, record := range bad {
		id := operation(record)
		if id == "" {
			return []submissionstate.Submission{}, len(records) + len(bad)
		}
		leftOut += len(byOperation[id])
		delete(byOperation, id)
	}
	submissions := []submissionstate.Submission{}
	kept := []submissionstate.SourceRecord{}
	for _, id := range sortedOfficialKeys(byOperation) {
		if _, err := submissionstate.ReduceInventory(repoDID, byOperation[id]); err != nil {
			leftOut += len(byOperation[id])
			continue
		}
		kept = append(kept, byOperation[id]...)
	}
	if reduced, err := submissionstate.ReduceInventory(repoDID, kept); err == nil {
		submissions = reduced
	} else {
		leftOut += len(kept)
	}
	return submissions, leftOut
}
