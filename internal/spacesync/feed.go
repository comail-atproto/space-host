package spacesync

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ChangesPath is the Inbox long poll. It sits beside the mailbox authority
	// routes and uses the same bearer token.
	ChangesPath = "/authority/v3/changes"
	changesWait = 25 * time.Second
)

// Change says that a mailbox changed. It carries no mail data: the reader must
// load the mailbox through the verified authority routes.
type Change struct {
	DID string `json:"did"`
	// Submissions reports a new send request in the mailbox.
	Submissions bool `json:"submissions,omitempty"`
}

// Page holds the changes after a cursor. Reset means that changes may have been
// missed, so the reader must check every mailbox it is showing.
type Page struct {
	Cursor  string   `json:"cursor"`
	Reset   bool     `json:"reset,omitempty"`
	Changes []Change `json:"changes"`
}

type mailboxChange struct{ any, submission uint64 }

// Feed remembers the latest change of each mailbox since the last reset. Its
// size is bounded by the admitted mailboxes. Cursors do not survive a reset or
// a restart; readers recover by checking their mailboxes again.
type Feed struct {
	mu     sync.Mutex
	epoch  string
	seq    uint64
	latest map[string]mailboxChange
	signal chan struct{}
}

func NewFeed() *Feed {
	return &Feed{epoch: rand.Text(), latest: make(map[string]mailboxChange), signal: make(chan struct{})}
}

func (f *Feed) wakeLocked() {
	close(f.signal)
	f.signal = make(chan struct{})
}

func (f *Feed) Changed(did string, submission bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	change := f.latest[did]
	change.any = f.seq
	if submission {
		change.submission = f.seq
	}
	f.latest[did] = change
	f.wakeLocked()
}

// Reset ends every issued cursor.
func (f *Feed) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.epoch, f.seq = rand.Text(), 0
	clear(f.latest)
	f.wakeLocked()
}

// Since returns the changes after cursor, waiting up to limit for the first.
func (f *Feed) Since(ctx context.Context, cursor string, limit time.Duration) Page {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		page, signal := f.read(cursor)
		if limit <= 0 || page.Reset || len(page.Changes) > 0 {
			return page
		}
		select {
		case <-signal:
		case <-timer.C:
			return page
		case <-ctx.Done():
			return page
		}
	}
}

func (f *Feed) read(cursor string) (Page, <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	page := Page{Cursor: f.epoch + "-" + strconv.FormatUint(f.seq, 10), Changes: []Change{}}
	epoch, value, _ := strings.Cut(cursor, "-")
	after, err := strconv.ParseUint(value, 10, 64)
	if err != nil || epoch != f.epoch || after > f.seq {
		page.Reset = true
		return page, f.signal
	}
	if after == f.seq {
		return page, f.signal
	}
	for did, change := range f.latest {
		if change.any > after {
			page.Changes = append(page.Changes, Change{DID: did, Submissions: change.submission > after})
		}
	}
	slices.SortFunc(page.Changes, func(a, b Change) int { return cmp.Compare(a.DID, b.DID) })
	return page, f.signal
}

// NewHandler serves the feed to Inbox until service ends.
func NewHandler(service context.Context, token string, feed *Feed) http.Handler {
	want := sha256.Sum256([]byte("Bearer " + token))
	fail := func(w http.ResponseWriter, status int, name string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": name})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
			return
		}
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if token == "" || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			fail(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		var input struct {
			Cursor string `json:"cursor"`
		}
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		if media != "application/json" || r.URL.RawQuery != "" || decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			fail(w, http.StatusBadRequest, "InvalidRequest")
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		defer context.AfterFunc(service, cancel)()
		_ = json.NewEncoder(w).Encode(feed.Since(ctx, input.Cursor, changesWait))
	})
}
