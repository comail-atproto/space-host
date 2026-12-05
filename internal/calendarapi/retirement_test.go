package calendarapi

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
)

func TestUninstalledCleanupRequiresAbsenceFromPolicyAndACL(t *testing.T) {
	const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const member = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	ownerPolicy := []calendarstate.Member{{DID: owner, Role: "owner"}}
	for _, tc := range []struct {
		name   string
		policy []calendarstate.Member
		acl    []calendarmembership.Member
		absent bool
	}{
		{"absent", ownerPolicy, []calendarmembership.Member{}, true},
		{"other provider member", ownerPolicy, []calendarmembership.Member{{DID: owner, Read: true, Write: true}}, true},
		{"canonical member", append([]calendarstate.Member{{DID: member, Role: "viewer"}}, ownerPolicy...), []calendarmembership.Member{}, false},
		{"partial admission", ownerPolicy, []calendarmembership.Member{{DID: member, Read: true, Write: true}}, false},
		{"provider entry without flags", ownerPolicy, []calendarmembership.Member{{DID: member}}, false},
		{"unknown policy", nil, []calendarmembership.Member{}, false},
		{"unknown ACL", ownerPolicy, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := memberAbsentFromPolicyAndACL(member, tc.policy, tc.acl); got != tc.absent {
				t.Fatalf("retirement permission=%v want=%v", got, tc.absent)
			}
		})
	}
}

type cleanupConsentStub struct {
	*calendarinvite.Coordinator
	unfinished, accepted int
}

func (c *cleanupConsentStub) RetireExpiredInvitations(context.Context) error {
	c.unfinished++
	return nil
}
func (c *cleanupConsentStub) RetireExpiredInvitationsWithoutMembership(context.Context) error {
	c.accepted++
	return nil
}

func TestConsentCleanupDoesNotWaitForAnActiveOwnerOperation(t *testing.T) {
	lock := new(sync.Mutex)
	lock.Lock()
	defer lock.Unlock()
	consent := new(cleanupConsentStub)
	backend := &CanonicalBackend{ownerLock: lock, consent: consent}
	done := make(chan error, 1)
	go func() { done <- backend.RetireExpiredConsent(t.Context()) }()
	select {
	case err := <-done:
		if err != nil || consent.unfinished != 1 || consent.accepted != 0 {
			t.Fatal("busy owner operation did not preserve accepted grants")
		}
	case <-time.After(time.Second):
		t.Fatal("cleanup blocked on the owner lock")
	}
}
