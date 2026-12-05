package calendarapi

import "sort"

func apiParticipants(value map[string]any, actor Actor) (map[string]Participant, error) {
	participants := map[string]Participant{}
	if entries, exists := value["participants"]; exists {
		list, ok := entries.([]any)
		if !ok {
			return nil, ErrUnavailable
		}
		for _, item := range list {
			entry, ok := item.(map[string]any)
			if !ok {
				return nil, ErrUnavailable
			}
			did, didOK := entry["did"].(string)
			status, statusOK := entry["status"].(string)
			if !didOK || !statusOK {
				return nil, ErrUnavailable
			}
			participants[did] = Participant{DID: did, ParticipationStatus: status, IsCurrentUser: did == actor.DID}
		}
	}
	return participants, nil
}

func apiOverrides(overrides map[string]any, actor Actor) (map[string]any, error) {
	result := map[string]any{}
	for key, value := range overrides {
		entry, ok := value.(map[string]any)
		if !ok {
			return nil, ErrUnavailable
		}
		mapped := map[string]any{}
		for field, value := range entry {
			mapped[field] = value
		}
		if _, exists := entry["participants"]; exists {
			participants, err := apiParticipants(entry, actor)
			if err != nil {
				return nil, err
			}
			mapped["participants"] = participants
		}
		result[key] = mapped
	}
	return result, nil
}

// The API uses participant maps; immutable prototype records use sorted arrays.
// The reducer still rejects any response change submitted as an ordinary edit.
func canonicalOverridePatch(patch map[string]any) (map[string]any, error) {
	raw, exists := patch["recurrenceOverrides"]
	if !exists {
		return patch, nil
	}
	overrides, ok := raw.(map[string]any)
	if !ok || len(overrides) > 100 {
		return nil, ErrInvalid
	}
	mapped := map[string]any{}
	for key, value := range overrides {
		entry, ok := value.(map[string]any)
		if !ok {
			return nil, ErrInvalid
		}
		copy := map[string]any{}
		for field, value := range entry {
			copy[field] = value
		}
		if raw, exists := entry["participants"]; exists {
			participants, ok := raw.(map[string]any)
			if !ok || len(participants) == 0 || len(participants) > 100 {
				return nil, ErrInvalid
			}
			keys := make([]string, 0, len(participants))
			for did := range participants {
				keys = append(keys, did)
			}
			sort.Strings(keys)
			list := []any{}
			for _, did := range keys {
				participant, ok := participants[did].(map[string]any)
				if !ok || participant["did"] != did {
					return nil, ErrInvalid
				}
				for field := range participant {
					if field != "did" && field != "participationStatus" && field != "isCurrentUser" {
						return nil, ErrInvalid
					}
				}
				list = append(list, map[string]any{"did": did, "status": participant["participationStatus"]})
			}
			copy["participants"] = list
		}
		mapped[key] = copy
	}
	result := map[string]any{}
	for key, value := range patch {
		result[key] = value
	}
	result["recurrenceOverrides"] = mapped
	return result, nil
}
