// Package writebudget remembers how many writes a PDS still takes from a member.
//
// A PDS counts all Space writes of one account together: mail, events, contacts,
// files and settings. The reference PDS takes 5,000 points an hour and 35,000 a
// day, with 3 points for a new record. It reports the tightest limit in the
// RateLimit headers of each write. A bulk write asks here first, so that it stops
// early and new mail can still come in.
package writebudget

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CreatePoints is what the reference PDS counts for one new record.
const CreatePoints = 3

// Bulk writes leave one part in freePart of a limit for mail and single saves.
const freePart = 4

// maxAccounts bounds the memory. An entry is only a hint, so dropping one is safe.
const maxAccounts = 10_000

type budget struct {
	limit, left int
	reset       time.Time
}

var (
	mu       sync.Mutex
	accounts = map[string]budget{}
)

// IsWrite reports whether an endpoint counts toward the limit.
func IsWrite(endpoint string) bool {
	switch endpoint {
	case "com.atproto.space.applyWrites", "com.atproto.space.createRecord", "com.atproto.space.putRecord", "com.atproto.space.deleteRecord":
		return true
	}
	return false
}

// Note keeps what the answer to a write says. Without the headers, it forgets
// the account: then only a refusal shows the limit.
func Note(did string, answer http.Header, now time.Time) {
	limit, limitOK := number(answer.Get("RateLimit-Limit"))
	left, leftOK := number(answer.Get("RateLimit-Remaining"))
	reset, resetOK := number(answer.Get("RateLimit-Reset"))
	mu.Lock()
	defer mu.Unlock()
	if !limitOK || !leftOK || !resetOK || limit == 0 {
		delete(accounts, did)
		return
	}
	// The reference PDS sends a date in Unix seconds. The IETF draft has the
	// seconds that are left.
	at := time.Unix(int64(reset), 0)
	if reset < 1_000_000_000 {
		at = now.Add(time.Duration(reset) * time.Second)
	}
	if at.After(now.Add(24 * time.Hour)) {
		at = now.Add(24 * time.Hour)
	}
	if len(accounts) >= maxAccounts {
		for other, known := range accounts {
			if !known.reset.After(now) {
				delete(accounts, other)
			}
		}
		if len(accounts) >= maxAccounts {
			clear(accounts)
		}
	}
	accounts[did] = budget{limit: limit, left: left, reset: at}
}

// Bulk returns how many of the wanted points a bulk write may use now. With
// fewer than wanted, wait is the time until the PDS starts to count again.
func Bulk(did string, wanted int, now time.Time) (points int, wait time.Duration) {
	mu.Lock()
	defer mu.Unlock()
	known, ok := accounts[did]
	if !ok || !known.reset.After(now) {
		return wanted, 0
	}
	points = max(known.left-known.limit/freePart, 0)
	if points >= wanted {
		return wanted, 0
	}
	return points, known.reset.Sub(now)
}

func number(value string) (int, bool) {
	value = strings.TrimSpace(value)
	parsed, err := strconv.ParseInt(value, 10, 64)
	return int(parsed), err == nil && parsed >= 0
}
