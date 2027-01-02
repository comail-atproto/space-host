package writebudget

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func answer(limit, left int, reset int64) http.Header {
	header := http.Header{}
	header.Set("RateLimit-Limit", strconv.Itoa(limit))
	header.Set("RateLimit-Remaining", strconv.Itoa(left))
	header.Set("RateLimit-Reset", strconv.FormatInt(reset, 10))
	return header
}

func TestBulkWritesLeaveAQuarterFree(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	if points, wait := Bulk(did, 300, now); points != 300 || wait != 0 {
		t.Fatal("an unknown limit must not stop a write", points, wait)
	}
	for _, test := range []struct {
		name   string
		header http.Header
		points int
		wait   time.Duration
	}{
		{"plenty", answer(5000, 4000, now.Unix()+1800), 300, 0},
		{"the last part", answer(5000, 1400, now.Unix()+1800), 150, 30 * time.Minute},
		{"only the reserve", answer(5000, 1250, now.Unix()+1800), 0, 30 * time.Minute},
		{"refused", answer(5000, 0, now.Unix()+60), 0, time.Minute},
		{"seconds instead of a date", answer(5000, 0, 90), 0, 90 * time.Second},
		{"far too long", answer(5000, 0, now.Unix()+900_000), 0, 24 * time.Hour},
		{"already over", answer(5000, 0, now.Unix()-1), 300, 0},
		{"no headers", http.Header{}, 300, 0},
		{"broken headers", http.Header{"Ratelimit-Limit": {"many"}}, 300, 0},
	} {
		Note(did, test.header, now)
		if points, wait := Bulk(did, 300, now); points != test.points || wait != test.wait {
			t.Errorf("%s: %d points, wait %s", test.name, points, wait)
		}
	}
	Note(did, answer(5000, 0, now.Unix()+60), now)
	if points, _ := Bulk("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", 300, now); points != 300 {
		t.Fatal("another member was stopped")
	}
}

func TestMemoryStaysBounded(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	for index := range maxAccounts + 10 {
		Note(fmt.Sprint("did:web:", index), answer(5000, 10, now.Unix()+60), now)
	}
	if len(accounts) > maxAccounts {
		t.Fatal(len(accounts))
	}
}
