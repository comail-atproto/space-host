package spacesync

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/jetstream-spaces/appclient"
	"github.com/bluesky-social/jetstream-spaces/jetstream"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	alice      = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	bob        = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	aliceSpace = "at://" + alice + "/space/email.atmos.mailbox/primary"
	aliceWire  = "at:space/" + alice + "/email.atmos.mailbox/primary"
	bobSpace   = "at://" + bob + "/space/email.atmos.mailbox/primary"
	bobWire    = "at:space/" + bob + "/email.atmos.mailbox/primary"
)

type fakeSource struct {
	ready    bool
	readyErr error
	lendErr  error
}

func (s fakeSource) SyncReady(context.Context) (bool, error) { return s.ready, s.readyErr }
func (s fakeSource) LendDelegation(_ context.Context, exclude []string, lend func(string, string) error) error {
	if s.lendErr != nil {
		return s.lendErr
	}
	return lend("grant", "delegation")
}

type fakeMailboxes map[string]authorityv3.SyncSource

func (m fakeMailboxes) SyncSources() map[string]authorityv3.SyncSource { return m }
func (m fakeMailboxes) SyncSource(space string) (authorityv3.SyncSource, bool) {
	source, ok := m[space]
	return source, ok
}

func newTestStream(t *testing.T, mailboxes fakeMailboxes) (*Stream, *Feed) {
	t.Helper()
	feed := NewFeed()
	stream, err := New("http://127.0.0.1:3002", "synthetic-broker-secret", Members{all: true}, mailboxes, feed, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return stream, feed
}

func TestStreamAcceptsOnlyALoopbackService(t *testing.T) {
	for _, address := range []string{"", "https://sync.example.org", "http://10.0.0.4:3002", "http://localhost:3002", "http://127.0.0.1", "http://127.0.0.1:3002/path"} {
		if _, err := New(address, "synthetic-broker-secret", Members{all: true}, fakeMailboxes{}, NewFeed(), prometheus.NewRegistry()); err == nil {
			t.Errorf("accepted %q", address)
		}
	}
}

func TestStreamOffersOnlySignedInMailboxes(t *testing.T) {
	mailboxes := fakeMailboxes{aliceSpace: fakeSource{ready: true}, bobSpace: fakeSource{}}
	stream, _ := newTestStream(t, mailboxes)
	backend := broker{Members{all: true}, mailboxes, stream}
	got, err := backend.ListManagedSpaces(t.Context())
	if err != nil || !reflect.DeepEqual(got, []syntax.SpaceRef{aliceWire}) {
		t.Fatalf("spaces=%v err=%v", got, err)
	}
	mailboxes[bobSpace] = fakeSource{readyErr: errors.New("vault busy")}
	if got, err := backend.ListManagedSpaces(t.Context()); err == nil {
		t.Fatalf("a failed lookup returned a partial list: %v", got)
	}
}

func TestStreamSyncsOnlySelectedMembers(t *testing.T) {
	mailboxes := fakeMailboxes{aliceSpace: fakeSource{ready: true}, bobSpace: fakeSource{ready: true}}
	stream, _ := newTestStream(t, mailboxes)
	for list, want := range map[string]int{"": 0, alice: 1, alice + "," + bob: 2, "*": 2} {
		members, err := ParseMembers(list)
		if err != nil {
			t.Fatal(err)
		}
		backend := broker{members, mailboxes, stream}
		spaces, err := backend.ListManagedSpaces(t.Context())
		if err != nil || len(spaces) != want {
			t.Fatalf("list %q: spaces=%v err=%v", list, spaces, err)
		}
		err = backend.Authorize(t.Context(), appclient.AuthorizationRequest{Space: bobWire}, func(appclient.Authorization) error { return nil })
		if (err == nil) != (want == 2) || err != nil && !errors.Is(err, appclient.ErrSpaceNotManaged) {
			t.Fatalf("list %q: authorization for an unlisted member: %v", list, err)
		}
	}
	for _, list := range []string{"alice", alice + ",", alice + ",*", " " + alice} {
		if _, err := ParseMembers(list); err == nil {
			t.Errorf("accepted %q", list)
		}
	}
}

func TestStreamAuthorizationRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		source fakeSource
		space  string
		want   error
	}{
		"lent":           {fakeSource{}, aliceWire, nil},
		"unknown Space":  {fakeSource{}, bobWire, appclient.ErrSpaceNotManaged},
		"signed out":     {fakeSource{lendErr: oauthclient.ErrReauthorizationRequired}, aliceWire, appclient.ErrNoEligibleGrant},
		"grant excluded": {fakeSource{lendErr: authorityv3.ErrNoSyncGrant}, aliceWire, appclient.ErrNoEligibleGrant},
		"PDS down":       {fakeSource{lendErr: errors.New("secret upstream detail")}, aliceWire, appclient.ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			mailboxes := fakeMailboxes{aliceSpace: tc.source}
			stream, _ := newTestStream(t, mailboxes)
			var sent appclient.Authorization
			err := broker{Members{all: true}, mailboxes, stream}.Authorize(t.Context(), appclient.AuthorizationRequest{Space: syntax.SpaceRef(tc.space)},
				func(a appclient.Authorization) error { sent = a; return nil })
			if !errors.Is(err, tc.want) || (tc.want == nil) != (sent.DelegationToken == "delegation") {
				t.Fatalf("err=%v sent=%+v", err, sent)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal("upstream detail reached the sync service")
			}
		})
	}
}

func TestStreamMapsEventsToMailboxOwners(t *testing.T) {
	stream, feed := newTestStream(t, fakeMailboxes{})
	cursor := feed.Since(t.Context(), "", 0).Cursor
	commit := func(space, did, collection string, op jetstream.Operation) jetstream.Event {
		return jetstream.Event{Space: space, DID: did, Kind: jetstream.KindCommit, Commit: &jetstream.Commit{Collection: collection, Operation: op}}
	}
	stream.apply([]jetstream.Event{
		commit(aliceWire, alice, "email.atmos.submissionIntent", jetstream.OpCreate),
		commit(aliceWire, alice, "email.atmos.message", jetstream.OpCreate),
		commit(bobWire, bob, "email.atmos.submissionIntent", jetstream.OpDelete),
		commit("at:space/"+alice+"/email.atmos.calendar/personal", alice, "email.atmos.calendarEvent", jetstream.OpCreate),
		{DID: alice, Kind: jetstream.KindAccount},
	})
	want := []Change{{DID: alice, Submissions: true}, {DID: bob}}
	page := feed.Since(t.Context(), cursor, 0)
	if !reflect.DeepEqual(page.Changes, want) {
		t.Fatalf("changes = %+v", page.Changes)
	}
	stream.apply([]jetstream.Event{commit(aliceWire, bob, "email.atmos.message", jetstream.OpCreate)})
	if got := feed.Since(t.Context(), page.Cursor, 0); len(got.Changes) != 0 {
		t.Fatalf("another author's record changed the mailbox: %+v", got)
	}
}

func TestStreamSessionResetsTheFeedAndEndsWithItsConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, feed := newTestStream(t, fakeMailboxes{})
		var live atomic.Bool
		done := make(chan bool, 1)
		go func() { done <- stream.watch(t.Context(), live.Load) }()
		cursor := feed.Since(t.Context(), "", 0).Cursor
		time.Sleep(5 * connectionCheck)
		if feed.Since(t.Context(), cursor, 0).Reset {
			t.Fatal("feed was reset before the stream was live")
		}
		live.Store(true)
		time.Sleep(2 * connectionCheck)
		page := feed.Since(t.Context(), cursor, 0)
		if !page.Reset {
			t.Fatal("a new connection kept the old cursor")
		}
		time.Sleep(5 * connectionCheck)
		if feed.Since(t.Context(), page.Cursor, 0).Reset {
			t.Fatal("a steady connection reset the feed again")
		}
		live.Store(false)
		time.Sleep(2 * connectionCheck)
		select {
		case connected := <-done:
			if !connected {
				t.Fatal("a live connection was not reported")
			}
		default:
			t.Fatal("the session outlived its connection")
		}
	})
}
