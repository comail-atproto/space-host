package calendarstate

import "time"

func occurrence(event map[string]any, recurrenceID string) (map[string]any, error) {
	return matchOccurrence(event, recurrenceID, false)
}

func matchOccurrence(event map[string]any, recurrenceID string, legacy bool) (map[string]any, error) {
	overrides, _ := event["recurrenceOverrides"].(map[string]any)
	if value, exists := overrides[recurrenceID]; exists {
		o := value.(map[string]any)
		if o["excluded"] == true {
			return nil, ErrCancelled
		}
		return o, nil
	}
	rules, _ := event["recurrenceRules"].([]any)
	if len(rules) == 0 {
		if len(overrides) > 0 && event["start"] == recurrenceID {
			return map[string]any{}, nil
		}
		return nil, ErrInvalid
	}
	const layout = "2006-01-02T15:04:05"
	start, err := time.Parse(layout, stringValue(event["start"]))
	if err != nil {
		return nil, ErrInvalid
	}
	stamp, err := time.Parse(layout, recurrenceID)
	rule, ok := calendarRule(rules[0], start)
	if err == nil && ok && !stamp.Before(start) {
		if legacy {
			if priorOccurrence(rule, stamp) {
				return map[string]any{}, nil
			}
			return nil, ErrInvalid
		}
		for date := range calendarDates(rule, stamp) {
			if date.Equal(stamp) {
				return map[string]any{}, nil
			}
		}
	}
	return nil, ErrInvalid
}

func occurrenceParticipant(event, override map[string]any, did any) any {
	if participant := findParticipant(override, did); participant != nil {
		return participant
	}
	return findParticipant(event, did)
}

func occurrenceReplies(event map[string]any) map[string]any {
	result := map[string]any{}
	if overrides, ok := event["recurrenceOverrides"].(map[string]any); ok {
		for key, value := range overrides {
			if participants, exists := value.(map[string]any)["participants"]; exists {
				result[key] = participants
			}
		}
	}
	return result
}
