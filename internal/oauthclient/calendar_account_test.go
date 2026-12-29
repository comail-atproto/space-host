package oauthclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountCalendarGrantCreatesOnlyItsOwnExactSpace(t *testing.T) {
	const did = "did:plc:cccccccccccccccccccccccc"
	scopes, err := CalendarAccountScopes(did, "primary")
	if err != nil || len(scopes) != 2 || !strings.HasSuffix(scopes[1], "&manage=create") {
		t.Fatal(scopes, err)
	}
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "repo:") {
			t.Fatalf("private calendar grant requested a public repository scope: %v", scopes)
		}
	}
	if err := ValidateCalendarAccountGrant(scopes, did, "primary"); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []string{
		strings.Replace(scopes[1], "manage=create", "manage=update", 1),
		strings.Replace(scopes[1], "primary", "other", 1),
		strings.Replace(scopes[1], did, "did:plc:dddddddddddddddddddddddd", 1),
		scopes[1] + "&action=delete",
	} {
		if ValidateCalendarAccountGrant([]string{"atproto", changed}, did, "primary") == nil {
			t.Fatal("widened or substituted calendar grant accepted")
		}
	}
	for i := range scopes {
		missing := append(append([]string{}, scopes[:i]...), scopes[i+1:]...)
		if ValidateCalendarAccountGrant(missing, did, "primary") == nil {
			t.Fatalf("accepted missing private calendar scope %d", i)
		}
	}
	if ValidateCalendarAccountGrant(append(scopes, communityCalendarScopes...), did, "primary") == nil {
		t.Fatal("public repository permissions were accepted as private calendar access")
	}
}

func TestCommunityCalendarGrantIsSeparateAndExact(t *testing.T) {
	scopes := CommunityCalendarScopes()
	if len(scopes) != 3 || scopes[0] != "atproto" || ValidateCommunityCalendarGrant(scopes) != nil {
		t.Fatalf("invalid public-action grant: %v", scopes)
	}
	for _, changed := range [][]string{
		scopes[1:],
		append(append([]string{}, scopes...), "repo:*"),
		{"atproto", communityCalendarRSVPScope},
		{"atproto", communityCalendarEventScope},
		{"atproto", communityCalendarRSVPScope, communityCalendarRSVPScope},
	} {
		if ValidateCommunityCalendarGrant(changed) == nil {
			t.Fatalf("accepted changed public-action grant: %v", changed)
		}
	}
}

func TestCommunityCalendarManagerDoesNotExpandPrivateCalendarGrant(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer provider.Close()
	config := Config{DID: testMemberDID, Origin: provider.URL, SpaceKey: "primary", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}
	public, err := NewCommunityCalendar(config, &testAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	if scopes := strings.Fields(public.ClientMetadata().Scope); ValidateCommunityCalendarGrant(scopes) != nil {
		t.Fatalf("public manager requested a different grant: %v", scopes)
	}
	private, err := NewCalendarAccount(config, &testAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	privateScopes := strings.Fields(private.ClientMetadata().Scope)
	if ValidateCalendarAccountGrant(privateScopes, testMemberDID, "primary") != nil || ValidateCommunityCalendarGrant(privateScopes) == nil {
		t.Fatalf("private manager grant changed: %v", privateScopes)
	}
}

func TestCommunityCalendarPublicGrantRequestBoundary(t *testing.T) {
	valid := []struct {
		endpoint, method, target, body string
	}{
		{"com.atproto.repo.getRecord", http.MethodGet, "?repo=" + testMemberDID + "&collection=community.lexicon.calendar.rsvp&rkey=3m3z2a2b3c4d5", ""},
		{"com.atproto.repo.createRecord", http.MethodPost, "", `{"repo":"` + testMemberDID + `","collection":"community.lexicon.calendar.event","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.event","name":"Public meeting","startsAt":"2030-03-04T15:00:00Z","createdAt":"2030-03-01T10:00:00Z"},"validate":true}`},
		{"com.atproto.repo.putRecord", http.MethodPost, "", `{"repo":"` + testMemberDID + `","collection":"community.lexicon.calendar.rsvp","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.rsvp","subject":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"status":"community.lexicon.calendar.rsvp#going"},"validate":true,"swapRecord":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`},
	}
	for _, tc := range valid {
		req, _ := http.NewRequest(tc.method, "https://pds.example/xrpc/"+tc.endpoint+tc.target, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if !validCommunityCalendarRequest(req, tc.endpoint, testMemberDID) {
			t.Fatalf("public-action grant rejected exact request: %s", tc.endpoint)
		}
	}
	for _, body := range []string{
		`{"repo":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","collection":"community.lexicon.calendar.event","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.event","name":"Wrong actor","startsAt":"2030-03-04T15:00:00Z","createdAt":"2030-03-01T10:00:00Z"},"validate":true}`,
		`{"repo":"` + testMemberDID + `","collection":"app.bsky.feed.post","rkey":"3m3z2a2b3c4d5","record":{"$type":"app.bsky.feed.post"},"validate":true}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.repo.createRecord", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if validCommunityCalendarRequest(req, "com.atproto.repo.createRecord", testMemberDID) {
			t.Fatal("public-action grant accepted an escaped write")
		}
	}
}
