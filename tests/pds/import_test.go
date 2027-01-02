//go:build pdslab

package pds

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/golang-jwt/jwt/v5"
)

// TestImport imports more events than a PDS takes in one hour. The import must
// stop by itself while there is still room for mail, and lose nothing.
func TestImport(t *testing.T) {
	needSpaces(t)
	s := newService(t)
	m := newMember(t, "member")
	target := s.signIn(t, m)
	var at struct{ SpaceURI, CalendarID, Epoch, ProfileID string }
	if err := s.asInbox(m, "calendar", "", "", "", calendarapi.DiscoveryAudience, http.MethodGet, calendarapi.DiscoveryPath, nil, nil, &at); err != nil {
		t.Fatal(err)
	}
	calendar := func(method, target string, input, output any) error {
		return s.asInbox(m, "calendar", "", "", at.Epoch, calendarapi.CalendarAudience, method, target,
			jwt.MapClaims{"calendar_id": at.CalendarID, "space_uri": at.SpaceURI, "profile_id": at.ProfileID}, input, output)
	}
	const events = 900
	saved := 0
	var result calendarapi.ImportResult
	for from := 0; from < events && result.RetryAfter == 0; from += 50 {
		var request calendarapi.ImportRequest
		for index := from; index < from+50; index++ {
			request.Events = append(request.Events, calendarapi.CreateRequest{RequestID: fmt.Sprintf("lab-import-event-%d", index), Event: map[string]any{
				"title": fmt.Sprintf("Event %d", index), "description": "", "start": fmt.Sprintf("%d-%02d-%02dT09:00:00", 2026+index/336, index/28%12+1, index%28+1),
				"timeZone": "America/New_York", "duration": "PT1H", "showWithoutTime": false,
			}})
		}
		if err := calendar(http.MethodPost, "/calendar/api/v1/imports", request, &result); err != nil {
			t.Fatalf("after %d events: %v", saved, err)
		}
		for _, event := range result.Events {
			switch event.Status {
			case "saved":
				saved++
			case "waiting":
			default:
				t.Fatal(event)
			}
		}
	}
	t.Logf("%d of %d events are in, more in %d seconds", saved, events, result.RetryAfter)
	var list struct{ Events []json.RawMessage }
	if err := calendar(http.MethodGet, "/calendar/api/v1/events", nil, &list); err != nil || len(list.Events) != saved {
		t.Fatalf("the calendar has %d events, and %d were reported: %v", len(list.Events), saved, err)
	}
	// A PDS of its makers' choice may have no limit, or not say how much is left.
	if result.RetryAfter == 0 {
		t.Skip("this PDS took everything")
	}
	if err := s.call(http.MethodPost, "/authority/v3/messages/store", mailToken, nil, map[string]any{
		"version": 3, "target": target, "recipientDid": m.did, "message": map[string]any{"raw": []byte(strings.Join([]string{"From: friend@example.com", "To: member@example.com", "Subject: hello", "", "A mail to read.", ""}, "\r\n"))},
		"placement": map[string]any{"sourceKey": "lab-received", "folders": []any{map[string]any{"sourceKey": "role:inbox", "name": "Inbox", "role": "inbox"}}, "keywords": []string{}},
	}, nil); err != nil {
		t.Fatal("an import kept new mail out: ", err)
	}
}
