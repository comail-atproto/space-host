package onboardingbroker

import (
	"slices"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// forgotten records every Forget in this test binary. Tests read the scopes
// they caused with forgottenAfter.
var forgotten struct {
	once   sync.Once
	mu     sync.Mutex
	scopes []officialspaces.ForgetScope
}

func watchForgets(t *testing.T) int {
	t.Helper()
	forgotten.once.Do(func() {
		officialspaces.OnForget(func(scope officialspaces.ForgetScope) {
			forgotten.mu.Lock()
			defer forgotten.mu.Unlock()
			forgotten.scopes = append(forgotten.scopes, scope)
		})
	})
	forgotten.mu.Lock()
	defer forgotten.mu.Unlock()
	return len(forgotten.scopes)
}

func forgottenAfter(mark int) []officialspaces.ForgetScope {
	forgotten.mu.Lock()
	defer forgotten.mu.Unlock()
	return slices.Clone(forgotten.scopes[mark:])
}

func TestMovedAwayScope(t *testing.T) {
	from := Account{DID: testDID, PDSOrigin: "https://old.example.test", SpaceKey: "old"}
	moved := from
	moved.PDSOrigin = "https://new.example.test"
	if got := movedAwayScope(from, moved); got != (officialspaces.ForgetScope{DID: testDID, Origin: "https://old.example.test"}) {
		t.Fatalf("PDS move forgot %+v", got)
	}
	replaced := from
	replaced.SpaceKey = "new"
	if got := movedAwayScope(from, replaced); got != (officialspaces.ForgetScope{DID: testDID, SpaceURI: "at://" + testDID + "/space/email.atmos.mailbox/old"}) {
		t.Fatalf("mailbox replacement forgot %+v", got)
	}
}
