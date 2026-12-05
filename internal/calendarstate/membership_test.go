package calendarstate

import (
	"errors"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
)

func ownerOnly(t *testing.T) *State {
	records := roots(t)
	records[0] = entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}}})
	return recoverTest(t, records)
}
func TestPrepareMembershipPinsPolicyAndPreservesRoles(t *testing.T) {
	state := ownerOnly(t)
	create, committed, err := PrepareMembership(state, "policy-one", bob, "viewer")
	if err != nil || committed || create.Collection != calendar.PolicyCollection || ValidateCreate(alice, create.Collection, create.RKey, create.Value) != nil {
		t.Fatal("invalid membership policy")
	}
	var records = roots(t)
	records[0] = entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}}})
	admitted := recoverTest(t, appended(records, create))
	if admitted.PolicyID() != create.RKey || len(admitted.Members()) != 2 || admitted.Members()[1].DID != bob || admitted.Members()[1].Role != "viewer" {
		t.Fatal("membership did not recover")
	}
	retry, committed, err := PrepareMembership(admitted, "policy-one", bob, "viewer")
	if err != nil || !committed || retry.RKey != create.RKey || string(retry.Value) != string(create.Value) {
		t.Fatal("retry changed canonical policy")
	}
	altered := create
	altered.Value = []byte(strings.Replace(string(create.Value), `"role":"viewer"`, `"role":"editor"`, 1))
	changed := recoverTest(t, appended(records, altered))
	if _, _, err := PrepareMembership(changed, "policy-one", bob, "viewer"); !errors.Is(err, ErrConflict) {
		t.Fatal("matching policy identifier concealed different roles")
	}
	if string(admitted.Event()) != string(state.Event()) || admitted.Revision() != state.Revision() {
		t.Fatal("membership mutated event")
	}
	response := proposed(t, "rsvp", bob, map[string]any{"participants": []any{map[string]any{"did": bob, "status": "accepted"}}})
	response["policy"] = admitted.PolicyID()
	if _, err := accept(admitted, response); err != nil {
		t.Fatal("viewer RSVP denied")
	}
	edit := proposed(t, "edit", bob, map[string]any{"title": "Unapproved viewer edit"})
	edit["policy"] = admitted.PolicyID()
	if _, err := accept(admitted, edit); !errors.Is(err, ErrAccess) {
		t.Fatal("viewer edit accepted")
	}
	for _, test := range []struct{ policy, did, role string }{{"policy-other", bob, "viewer"}, {"policy-one", bob, "editor"}, {"policy-one", alice, "viewer"}, {"policy-one", bob, "owner"}, {"policy-one", "invalid", "viewer"}} {
		if _, _, err := PrepareMembership(admitted, test.policy, test.did, test.role); err == nil {
			t.Fatal("changed offer accepted")
		}
	}
	removed := entry(t, calendar.PolicyCollection, map[string]any{"id": "removed", "parent": create.RKey, "members": []any{map[string]any{"did": alice, "role": "owner"}}})
	current := recoverTest(t, append(appended(records, create), removed))
	if _, _, err := PrepareMembership(current, "policy-one", bob, "viewer"); !errors.Is(err, ErrConflict) {
		t.Fatal("old acceptance restores removed member")
	}
	if _, _, err := PrepareMembership(&State{}, "policy-one", bob, "viewer"); err == nil {
		t.Fatal("unvalidated state accepted")
	}
	foreign := ownerOnly(t)
	foreign.target.SpaceURI = strings.Replace(space, "shared", "other", 1)
	other, _, err := PrepareMembership(foreign, "policy-one", bob, "viewer")
	if err != nil || other.RKey == create.RKey {
		t.Fatal("membership identity omits Space")
	}
}
