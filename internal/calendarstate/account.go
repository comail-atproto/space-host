package calendarstate

import (
	"sort"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// RecoverAccount validates the complete source inventory before recovering
// each private event's independent policy and revision chain.
func RecoverAccount(source *officialspaces.SourceAuthenticatedRepository) ([]*State, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	records, err := source.LexRecords()
	if err != nil {
		return nil, ErrInvalid
	}
	return recoverAccountInventory(source.Target(), records)
}

func recoverAccountInventory(target officialspaces.Target, records []officialspaces.SourceAuthenticatedRecord) ([]*State, error) {
	owner, err := calendar.ParseSpaceURI(target.SpaceURI)
	if err != nil || owner != target.RepoDID || !officialspaces.ValidCalendarTarget(target) || len(records) > maxRecords {
		return nil, ErrInvalid
	}
	policies := map[string]officialspaces.SourceAuthenticatedRecord{}
	policyParents := map[string]string{}
	events := map[string][]officialspaces.SourceAuthenticatedRecord{}
	references := map[string]map[string]bool{}
	seen := map[string]bool{}
	total := 0
	for _, record := range records {
		total += len(record.Value)
		path := record.Collection + "/" + record.RKey
		if total > maxRecordBytes || seen[path] || !calendar.AllowedCollectionFor(target.SpaceURI, record.Collection) || ValidateCreate(owner, record.Collection, record.RKey, record.Value) != nil {
			return nil, ErrInvalid
		}
		seen[path] = true
		obj, err := decodeObject(record.Value)
		if err != nil {
			return nil, ErrInvalid
		}
		payload := obj["payload"].(map[string]any)
		switch record.Collection {
		case calendar.PolicyCollectionFor(target.SpaceURI):
			members := payload["members"].([]any)
			if len(members) != 1 {
				return nil, ErrAccess
			}
			member := members[0].(map[string]any)
			if member["did"] != owner || member["role"] != "owner" {
				return nil, ErrAccess
			}
			policies[record.RKey] = record
			policyParents[record.RKey] = stringValue(payload["parent"])
		case calendar.RevisionCollectionFor(target.SpaceURI):
			id := stringValue(payload["event"].(map[string]any)["id"])
			events[id] = append(events[id], record)
			if references[id] == nil {
				references[id] = map[string]bool{}
			}
			references[id][stringValue(payload["policy"])] = true
		}
	}
	ids := make([]string, 0, len(events))
	for id := range events {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	states := make([]*State, 0, len(ids))
	usedPolicies := map[string]string{}
	for _, id := range ids {
		selected := events[id]
		selectedPolicies := map[string]bool{}
		for reference := range references[id] {
			for reference != "" && !selectedPolicies[reference] {
				policy, exists := policies[reference]
				if !exists || usedPolicies[reference] != "" && usedPolicies[reference] != id {
					return nil, ErrInvalid
				}
				selected = append(selected, policy)
				selectedPolicies[reference] = true
				usedPolicies[reference] = id
				reference = policyParents[reference]
			}
		}
		state, err := recoverInventory(target, selected)
		if err != nil {
			return nil, err
		}
		states = append(states, state)
	}
	if len(usedPolicies) != len(policies) {
		return nil, ErrInvalid
	}
	// The events share one repository, so each one carries the room of all.
	var room Room
	room.add(records...)
	for _, state := range states {
		room.reserved += state.room.reserved
		room.listed += state.room.listed
	}
	for _, state := range states {
		state.room = room
	}
	return states, nil
}
