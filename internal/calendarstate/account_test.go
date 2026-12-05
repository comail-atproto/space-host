package calendarstate

import (
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestAccountCalendarRecoversMultipleIndependentEvents(t *testing.T) {
	records := []officialspaces.SourceAuthenticatedRecord{}
	input := map[string]any{"title": "Synthetic", "description": "Invented", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false}
	for _, request := range []string{"create-event-one-0001", "create-event-two-0002"} {
		creates, err := Initialize(target(alice), alice, request, input)
		if err != nil {
			t.Fatal(err)
		}
		for _, create := range creates {
			records = appended(records, create)
		}
	}
	states, err := recoverAccountInventory(target(alice), records)
	if err != nil || len(states) != 2 {
		t.Fatal("private calendar lost an event", len(states), err)
	}
	for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
		records[i], records[j] = records[j], records[i]
	}
	recovered, err := recoverAccountInventory(target(alice), records)
	if err != nil || len(recovered) != 2 || recovered[0].Manifest() != states[0].Manifest() || recovered[1].Manifest() != states[1].Manifest() {
		t.Fatal("rebuild depends on record order", err)
	}
	if _, err := recoverAccountInventory(target(alice), roots(t)); err == nil {
		t.Fatal("shared policy admitted as a private calendar")
	}
}
