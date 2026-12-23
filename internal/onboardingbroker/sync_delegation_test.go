package onboardingbroker

import (
	"errors"
	"testing"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

func TestSyncDelegationFollowsTheCurrentSignIn(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	member := &fakeMemberDoer{}
	runtime := &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { member = &fakeMemberDoer{}; return member }}
	source, err := newOfficialCredentialSource(account, store, runtime, &fakeReaderIssuer{})
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := source.SyncReady(t.Context()); ready || err != nil {
		t.Fatalf("signed-out mailbox: ready=%t err=%v", ready, err)
	}
	refuse := func(string, string) error { t.Fatal("lent a delegation"); return nil }
	if err := source.LendDelegation(t.Context(), nil, refuse); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatalf("signed-out delegation: %v", err)
	}

	putReadyRecord(t, store, account, "first-session", nil)
	lend := func() (grant string) {
		t.Helper()
		if err := source.LendDelegation(t.Context(), nil, func(id, token string) error {
			if token != "synthetic-delegation" || id == "" || id == "first-session" {
				t.Fatalf("grant=%q token=%q", id, token)
			}
			if member.closed {
				t.Fatal("member session closed before the delegation was sent")
			}
			grant = id
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !member.closed {
			t.Fatal("member session was left open")
		}
		return grant
	}
	first := lend()
	if again := lend(); again != first {
		t.Fatal("the same sign-in changed its grant ID")
	}
	if err := source.LendDelegation(t.Context(), []string{first}, refuse); !errors.Is(err, authorityv3.ErrNoSyncGrant) {
		t.Fatalf("excluded grant: %v", err)
	}
	putReadyRecord(t, store, account, "second-session", nil)
	if second := lend(); second == first {
		t.Fatal("a new sign-in kept the old grant ID")
	}
}
