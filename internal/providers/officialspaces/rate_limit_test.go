package officialspaces

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
)

type rateLimitedOAuthError struct{}

func (rateLimitedOAuthError) Error() string          { return "private upstream text" }
func (rateLimitedOAuthError) HTTPStatus() int        { return 429 }
func (rateLimitedOAuthError) RetryAfterSeconds() int { return 42 }

func TestOAuthRateLimitSurvivesRedaction(t *testing.T) {
	for _, err := range []error{redactAuthError("authenticated request", rateLimitedOAuthError{}), redactReadTransportError(context.Background(), rateLimitedOAuthError{})} {
		var provider *ProviderError
		if !errors.As(err, &provider) || provider.Status != 429 {
			t.Fatalf("rate limit was lost: %v", err)
		}
		seconds, ok := provider.RetryAfterSeconds()
		if !ok || seconds != 42 || strings.Contains(err.Error(), "private") {
			t.Fatalf("unsafe retry response: %v", err)
		}
	}
}

func TestProviderRateLimitKeepsOnlyRetryDelay(t *testing.T) {
	response := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"120"}}, Body: io.NopCloser(strings.NewReader(`{"error":"RateLimitExceeded","message":"private upstream text"}`))}
	err := decodeProviderError(response)
	var limited interface{ RetryAfterSeconds() (int, bool) }
	if !errors.As(err, &limited) {
		t.Fatal("retry delay was lost")
	}
	seconds, ok := limited.RetryAfterSeconds()
	if !ok || seconds != 120 || strings.Contains(err.Error(), "private") {
		t.Fatalf("retry=%d,%t error=%v", seconds, ok, err)
	}
}

func TestCalendarAndContactsPDSReadBudget(t *testing.T) {
	for _, profile := range []struct{ name, spaceType, epoch, collection string }{
		{"calendar", calendar.CanonicalSpaceType, CalendarCanonicalEpoch, calendar.CanonicalSpaceType + ".revision"},
		{"contacts", contacts.SpaceType, contacts.PinnedEpoch, contacts.ContactCollection},
	} {
		t.Run(profile.name, func(t *testing.T) {
			space := "at://" + testDID + "/space/" + profile.spaceType + "/private"
			fixture := newRepoFixtureForTarget(t, space, testDID, []string{profile.collection + "/a", profile.collection + "/middle", profile.collection + "/longer"})
			reader := &snapshotTestReader{id: "did:example:budget-" + profile.name, latest: fixture.latestJSON, car: fixture.car}
			client, err := newClient(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: profile.epoch, RepoSigningKeys: staticRepoKeyResolver{key: fixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, &scriptedWriterSource{}, reader, profile.epoch)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
				t.Fatal(err)
			}
			reader.checkCounts(t, 2, 1)
			t.Log("cold repository sync: 2 heads + 1 export; credentials and ACL are outside this fixture")
			if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
				t.Fatal(err)
			}
			reader.checkCounts(t, 3, 1)
			t.Log("warm repository sync: 1 head")
		})
	}
}
