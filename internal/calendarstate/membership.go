package calendarstate

import (
	"sort"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func (s *State) PolicyID() string {
	if !s.valid() {
		return ""
	}
	return stringValue(s.policy["id"])
}

// PrepareMembership prepares an editor or viewer grant for the offered
// policy. The bool reports that the identical grant is already the current
// policy. A later policy change or removal makes the old offer stale.
//
// The caller checks consent and live authorization, serializes owner writes,
// saves the record and recovers the owner source before acknowledging it.
func PrepareMembership(state *State, expectedPolicy, member, role string) (officialspaces.Create, bool, error) {
	if !state.valid() || !identifier(expectedPolicy) || !validDID(member) || len(member) > 256 || (role != "editor" && role != "viewer") || member == state.target.RepoDID {
		return officialspaces.Create{}, false, ErrInvalid
	}
	var parent map[string]any
	for _, p := range state.policies {
		if p["id"] == expectedPolicy {
			parent = p
			break
		}
	}
	if parent == nil {
		return officialspaces.Create{}, false, ErrConflict
	}
	members := make([]any, 0, len(parent["members"].([]any))+1)
	for _, v := range parent["members"].([]any) {
		m := v.(map[string]any)
		if m["did"] == member {
			return officialspaces.Create{}, false, ErrConflict
		}
		members = append(members, map[string]any{"did": m["did"], "role": m["role"]})
	}
	if len(members) >= 100 {
		return officialspaces.Create{}, false, ErrInvalid
	}
	members = append(members, map[string]any{"did": member, "role": role})
	sort.Slice(members, func(i, j int) bool {
		return stringValue(members[i].(map[string]any)["did"]) < stringValue(members[j].(map[string]any)["did"])
	})
	id := "policy-" + digest(map[string]any{"space": state.target.SpaceURI, "parent": expectedPolicy, "members": members})
	policy := map[string]any{"id": id, "parent": expectedPolicy, "members": members}
	create := officialspaces.Create{Collection: calendar.PolicyCollectionFor(state.target.SpaceURI), RKey: id, Value: encode(map[string]any{"$type": calendar.PolicyCollectionFor(state.target.SpaceURI), "payload": policy})}
	if state.PolicyID() == id && same(state.policy, policy) {
		return create, true, nil
	}
	if state.PolicyID() != expectedPolicy {
		return officialspaces.Create{}, false, ErrConflict
	}
	return create, false, nil
}

// PrepareRemoval appends a deterministic owner policy that removes one exact
// member from the fixed calendar history. Callers remove provider ACL first,
// write this policy, and verify both sides; a failure never restores access.
func PrepareRemoval(state *State, expectedPolicy, member string) (officialspaces.Create, bool, error) {
	if !state.valid() || !identifier(expectedPolicy) || !validDID(member) || member == state.target.RepoDID {
		return officialspaces.Create{}, false, ErrInvalid
	}
	var parent map[string]any
	for _, policy := range state.policies {
		if policy["id"] == expectedPolicy {
			parent = policy
			break
		}
	}
	if parent == nil {
		return officialspaces.Create{}, false, ErrConflict
	}
	members := make([]any, 0, len(parent["members"].([]any)))
	found := false
	for _, value := range parent["members"].([]any) {
		entry := value.(map[string]any)
		if entry["did"] == member {
			found = true
			continue
		}
		members = append(members, map[string]any{"did": entry["did"], "role": entry["role"]})
	}
	if len(members) == 0 {
		return officialspaces.Create{}, false, ErrInvalid
	}
	id := "policy-" + digest(map[string]any{"space": state.target.SpaceURI, "parent": expectedPolicy, "members": members})
	policy := map[string]any{"id": id, "parent": expectedPolicy, "members": members}
	create := officialspaces.Create{Collection: calendar.PolicyCollectionFor(state.target.SpaceURI), RKey: id, Value: encode(map[string]any{"$type": calendar.PolicyCollectionFor(state.target.SpaceURI), "payload": policy})}
	if state.PolicyID() == id && same(state.policy, policy) {
		return create, true, nil
	}
	if state.PolicyID() != expectedPolicy || !found {
		return officialspaces.Create{}, false, ErrConflict
	}
	return create, false, nil
}
