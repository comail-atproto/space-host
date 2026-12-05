package calendarstate

import "github.com/comail-atproto/space-host/internal/calendar"

func publicSource(value any) (*calendar.PublicSource, error) {
	reference, err := object(value, []string{"uri", "cid"}, []string{"uri", "cid"})
	if err != nil {
		return nil, ErrInvalid
	}
	source := &calendar.PublicSource{URI: stringValue(reference["uri"]), CID: stringValue(reference["cid"])}
	if !source.Valid() {
		return nil, ErrInvalid
	}
	return source, nil
}

// PublicSource returns a copy of the source identity retained in the validated
// history. Browser input and display labels do not establish this binding.
func (s *State) PublicSource() *calendar.PublicSource {
	if !s.valid() {
		return nil
	}
	event := s.revisions[len(s.revisions)-1]["event"].(map[string]any)
	if value, exists := event["publicSource"]; exists {
		source, _ := publicSource(value)
		return source
	}
	return nil
}
