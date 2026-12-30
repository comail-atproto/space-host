package officialspaces

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	forgetAlice = "did:plc:aliceaaaaaaaaaaaaaaaaaaa"
	forgetBob   = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb"
	forgetOld   = "https://old.example.test"
	forgetNew   = "https://new.example.test"
)

func forgetTarget(origin, owner, member, kind string) Target {
	return Target{Origin: origin, SpaceURI: "at://" + owner + "/space/" + kind + "/key", RepoDID: member, Epoch: PinnedEpoch}
}

type forgetFixture struct {
	keys    map[string]snapshotCacheKey
	reduced map[string]*testSnapshotReduction
}

// newForgetFixture fills a fresh cache with Alice's mailbox at her old and
// new PDS (both read modes), her calendar, a calendar Bob shares with her,
// and Bob's own mailbox.
func newForgetFixture(t *testing.T) *forgetFixture {
	t.Helper()
	previous := sourceSnapshots
	sourceSnapshots = newSnapshotCache()
	t.Cleanup(func() { sourceSnapshots = previous })
	fixture := &forgetFixture{keys: map[string]snapshotCacheKey{}, reduced: map[string]*testSnapshotReduction{}}
	add := func(name string, target Target, reader string, trailing bool) {
		key := snapshotCacheKey{target: target, readerDID: reader, trailingHeadCheck: trailing}
		state := &testSnapshotReduction{bytes: 1}
		fixture.keys[name], fixture.reduced[name] = key, state
		sourceSnapshots.entries[key] = sourceSnapshots.recent.PushFront(cachedSnapshot{key: key, snapshot: &SourceAuthenticatedRepository{}, bytes: 1, reduced: state})
		sourceSnapshots.bytes++
	}
	add("alice old mailbox", forgetTarget(forgetOld, forgetAlice, forgetAlice, "email.atmos.mailbox"), forgetAlice, true)
	add("alice old mailbox, other mode", forgetTarget(forgetOld, forgetAlice, forgetAlice, "email.atmos.mailbox"), forgetAlice, false)
	add("alice new mailbox", forgetTarget(forgetNew, forgetAlice, forgetAlice, "email.atmos.mailbox"), forgetAlice, true)
	add("alice calendar", forgetTarget(forgetNew, forgetAlice, forgetAlice, "calendar"), forgetAlice, false)
	add("bob's calendar shared with alice", forgetTarget(forgetNew, forgetBob, forgetAlice, "calendar"), forgetAlice, false)
	add("bob mailbox", forgetTarget(forgetNew, forgetBob, forgetBob, "email.atmos.mailbox"), forgetBob, true)
	return fixture
}

func (fixture *forgetFixture) left() []string {
	var names []string
	for name, key := range fixture.keys {
		if sourceSnapshots.entries[key] != nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func TestForgetDropsOnlyTheScope(t *testing.T) {
	sharedSpace := forgetTarget(forgetNew, forgetBob, forgetAlice, "calendar").SpaceURI
	for _, test := range []struct {
		name  string
		scope ForgetScope
		left  []string
	}{
		{"access removed or account gone", ForgetScope{DID: forgetAlice}, []string{"bob mailbox"}},
		{"PDS moved", ForgetScope{DID: forgetAlice, Origin: forgetOld}, []string{"alice calendar", "alice new mailbox", "bob mailbox", "bob's calendar shared with alice"}},
		{"shared calendar access removed", ForgetScope{DID: forgetAlice, SpaceURI: sharedSpace}, []string{"alice calendar", "alice new mailbox", "alice old mailbox", "alice old mailbox, other mode", "bob mailbox"}},
		{"no member", ForgetScope{}, []string{"alice calendar", "alice new mailbox", "alice old mailbox", "alice old mailbox, other mode", "bob mailbox", "bob's calendar shared with alice"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newForgetFixture(t)
			Forget(test.scope)
			if got := fixture.left(); !slices.Equal(got, test.left) {
				t.Fatalf("left %v, want %v", got, test.left)
			}
			for name, state := range fixture.reduced {
				if dropped := !slices.Contains(test.left, name); dropped != (state.discarded.Load() == 1) {
					t.Fatalf("%s: unpacked copies discarded %d times", name, state.discarded.Load())
				}
			}
			if sourceSnapshots.bytes != len(test.left) {
				t.Fatalf("cache charges %d bytes for %d entries", sourceSnapshots.bytes, len(test.left))
			}
		})
	}
}

func TestForgetStopsRunningFetchesAndTellsListeners(t *testing.T) {
	fixture := newForgetFixture(t)
	alice, bob := &snapshotFlight{}, &snapshotFlight{}
	sourceSnapshots.flights[fixture.keys["alice new mailbox"]] = alice
	sourceSnapshots.flights[fixture.keys["bob mailbox"]] = bob
	var heard []ForgetScope
	OnForget(func(scope ForgetScope) {
		if scope.DID == forgetAlice || scope.DID == forgetBob {
			heard = append(heard, scope)
		}
	})
	Forget(ForgetScope{DID: forgetAlice})
	if !alice.invalidated || bob.invalidated {
		t.Fatal("running fetches not limited to the forgotten member")
	}
	if !slices.Equal(heard, []ForgetScope{{DID: forgetAlice}}) {
		t.Fatalf("listeners heard %+v", heard)
	}
}

func TestForgottenMemberWarmHintsStayOut(t *testing.T) {
	newForgetFixture(t)
	key := snapshotCacheKey{target: forgetTarget(forgetNew, forgetAlice, forgetAlice, "email.atmos.mailbox"), readerDID: forgetAlice}
	before := time.Now()
	Forget(ForgetScope{DID: forgetAlice})
	if !sourceSnapshots.forgottenSince(key, before) {
		t.Fatal("a hint saved before the forget would come back")
	}
	if sourceSnapshots.forgottenSince(key, time.Now().Add(time.Minute)) {
		t.Fatal("a hint verified after the forget is kept out")
	}
	other := snapshotCacheKey{target: forgetTarget(forgetNew, forgetBob, forgetBob, "email.atmos.mailbox"), readerDID: forgetBob}
	if sourceSnapshots.forgottenSince(other, before) {
		t.Fatal("another member's hint kept out")
	}
}

func TestReadErrorsForgetOnlyWhenAccessEnded(t *testing.T) {
	own := forgetTarget(forgetOld, forgetAlice, forgetAlice, "email.atmos.mailbox")
	shared := forgetTarget(forgetNew, forgetBob, forgetAlice, "calendar")
	for _, test := range []struct {
		name   string
		target Target
		reader string
		err    error
		left   []string
	}{
		{"account closed or deleted", own, forgetAlice, ErrReauthorizationRequired, []string{"bob mailbox"}},
		{"access removed", own, forgetAlice, repository.ErrRevoked, []string{"bob mailbox"}},
		{"shared calendar access removed", shared, forgetAlice, repository.ErrRevoked, []string{"alice calendar", "alice new mailbox", "alice old mailbox", "alice old mailbox, other mode", "bob mailbox"}},
		{"PDS moved", own, forgetAlice, repository.TargetMismatch("repo_pds_origin"), []string{"alice calendar", "alice new mailbox", "bob mailbox", "bob's calendar shared with alice"}},
		{"expired sign-in", own, forgetAlice, repository.ErrUnauthorized, nil},
		{"other failure", own, forgetAlice, errors.New("PDS unavailable"), nil},
		{"uncached read", own, "", ErrReauthorizationRequired, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newForgetFixture(t)
			all := fixture.left()
			forgetAfterReadError(test.target, test.reader, test.err)
			want := test.left
			if want == nil {
				want = all
			}
			if got := fixture.left(); !slices.Equal(got, want) {
				t.Fatalf("left %v, want %v", got, want)
			}
		})
	}
}
