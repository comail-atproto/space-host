package calendarapi

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEventInRangeIncludesOverlapsAndPreservesRecurringRoots(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		after  string
		before string
		want   bool
	}{
		{
			name:   "timed event overlaps range start",
			value:  `{"start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT2H","showWithoutTime":false}`,
			after:  "2030-03-04T11:30:00-05:00",
			before: "2030-03-04T13:00:00-05:00",
			want:   true,
		},
		{
			name:   "timed event ends at range start",
			value:  `{"start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT2H","showWithoutTime":false}`,
			after:  "2030-03-04T12:00:00-05:00",
			before: "2030-03-04T13:00:00-05:00",
			want:   false,
		},
		{
			name:   "all-day event includes the full local day",
			value:  `{"start":"2030-03-04T00:00:00","timeZone":"America/New_York","duration":"P1D","showWithoutTime":true}`,
			after:  "2030-03-04T18:00:00-05:00",
			before: "2030-03-05T01:00:00-05:00",
			want:   true,
		},
		{
			name:   "recurrence root remains available for later client expansion",
			value:  `{"start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT1H","showWithoutTime":false,"recurrenceRules":[{"frequency":"weekly","count":12}]}`,
			after:  "2030-05-20T00:00:00-04:00",
			before: "2030-05-21T00:00:00-04:00",
			want:   true,
		},
		{
			name:  "extra dates preserve roots without a rule",
			value: `{"start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT1H","recurrenceOverrides":{"2030-05-20T10:00:00":{}}}`,
			after: "2030-05-20T00:00:00-04:00", before: "2030-05-21T00:00:00-04:00", want: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var after, before time.Time
			var err error
			if after, err = time.Parse(time.RFC3339, test.after); err != nil {
				t.Fatal(err)
			}
			if before, err = time.Parse(time.RFC3339, test.before); err != nil {
				t.Fatal(err)
			}
			if got := eventInRange(json.RawMessage(test.value), after, before); got != test.want {
				t.Fatalf("eventInRange()=%v want=%v", got, test.want)
			}
		})
	}
}
