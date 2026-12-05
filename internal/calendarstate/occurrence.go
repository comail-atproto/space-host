package calendarstate

import (
	"encoding/json"
	"time"
)

func occurrence(event map[string]any, recurrenceID string) (map[string]any, error) {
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
	rule := rules[0].(map[string]any)
	count, _ := rule["count"].(json.Number).Int64()
	interval := int64(1)
	if n, exists := rule["interval"].(json.Number); exists {
		interval, _ = n.Int64()
	}
	if rule["frequency"] == "weekly" {
		interval *= 7
	}
	// Recurrence identity is a wall-clock date, independent of moved start times.
	start, _ := time.Parse("2006-01-02T15:04:05", stringValue(event["start"]))
	for i := int64(0); i < count; i++ {
		if start.AddDate(0, 0, int(i*interval)).Format("2006-01-02T15:04:05") == recurrenceID {
			return map[string]any{}, nil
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
