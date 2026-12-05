package spacecredential

import (
	"encoding/json"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"

	"github.com/comail-atproto/space-host/internal/calendar"
)

func TestPersonalCalendarCredentialRejectsSharedAndForeignAudiences(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + calendar.PersonalSpaceType + "/private"
	c := &Credential{spaceURI: space, repoDID: testSpaceDID, personalOnly: true}
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {calendar.PersonalPropertiesCollection}}
	req, _ := http.NewRequest(http.MethodGet, "https://spaces.example/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
	if did, err := c.requestAudience(req, "com.atproto.space.listRecords"); err != nil || did != testSpaceDID {
		t.Fatal("personal source audience rejected", err)
	}
	for _, change := range []func(url.Values){
		func(q url.Values) { q.Set("repo", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb") },
		func(q url.Values) {
			q.Set("space", spaceuri.Wire("at://"+testSpaceDID+"/space/"+calendar.SpaceType+"/private"))
		},
		func(q url.Values) { q.Set("collection", calendar.ProposalCollection) },
		func(q url.Values) { q.Add("space", space) },
		func(q url.Values) { q.Set("other", "ignored") },
	} {
		copy := req.Clone(t.Context())
		copy.URL = new(url.URL)
		*copy.URL = *req.URL
		q := copy.URL.Query()
		change(q)
		copy.URL.RawQuery = q.Encode()
		if _, err := c.requestAudience(copy, "com.atproto.space.listRecords"); err == nil {
			t.Fatal("personal credential allowed retarget")
		}
	}
	for _, endpoint := range []string{"com.atproto.space.getBlob", "com.atproto.space.listWriters", "com.atproto.memberspace.putMembers"} {
		if _, err := c.requestAudience(req, endpoint); err == nil {
			t.Fatal("personal credential allowed another capability")
		}
	}
}

func TestPersonalSourcesCredentialPinsOnlySourcesCollection(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + calendar.PersonalSpaceType + "/private"
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {calendar.PersonalSourcesCollection}}
	request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
	credential := &Credential{spaceURI: space, repoDID: testSpaceDID, personalOnly: true, personalCollection: calendar.PersonalSourcesCollection}
	if _, err := credential.personalCalendarAudience(request, "com.atproto.space.listRecords"); err != nil {
		t.Fatal("source-preference collection rejected", err)
	}
	query.Set("collection", calendar.PersonalPropertiesCollection)
	request.URL.RawQuery = query.Encode()
	if _, err := credential.personalCalendarAudience(request, "com.atproto.space.listRecords"); err == nil {
		t.Fatal("source-preference reader accepted reminder collection")
	}
}

func TestPersonalCalendarExchangePinsActorHostAndSignedAudience(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + calendar.PersonalSpaceType + "/private"
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := key.PublicKey()
	var bound string
	var exchanges, reads int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/com.atproto.space.authorizeSpaceSync" {
			exchanges++
			bound = verifyTestExchangeSignature(t, r)
			var body struct{ Space string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Space != spaceuri.Wire(space) {
				t.Error("personal exchange selected another audience")
			}
			token := signTestCredential(t, key, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(600 * time.Second).Unix(), JWTID: "personal-credential"})
			json.NewEncoder(w).Encode(map[string]string{"credential": token})
			return
		}
		reads++
		verifyTestSpaceSignature(t, r.Header, bound, testSpaceDID)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"records":[]}`))
	}))
	defer server.Close()
	signing := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}
	repos := &calendarRepoResolver{origin: server.URL}
	cfg := CalendarConfig{Config: Config{SpaceURI: space, SpaceHostOrigin: server.URL, SigningKeys: signing, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}, RepoDID: testSpaceDID, RepoOrigin: server.URL, RepoSigningKeys: repos}
	if _, err := NewCalendar(cfg); err == nil {
		t.Fatal("shared exchanger accepted personal audience")
	}
	x, err := NewCalendarPersonal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-personal-delegation"}})
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Close()
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {calendar.PersonalPropertiesCollection}}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
	response, err := credential.Do(t.Context(), req, "com.atproto.space.listRecords")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if reads != 1 || exchanges != 1 {
		t.Fatal("personal exchange did not bind operation")
	}
	for _, change := range []func(*CalendarConfig){
		func(c *CalendarConfig) { c.RepoDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb" },
		func(c *CalendarConfig) { c.RepoOrigin = "https://other.example" },
		func(c *CalendarConfig) {
			c.SpaceURI = "at://" + testSpaceDID + "/space/" + calendar.SpaceType + "/private"
		},
	} {
		copy := cfg
		change(&copy)
		if _, err := NewCalendarPersonal(copy); err == nil {
			t.Fatal("private exchanger accepted another actor, origin or profile")
		}
	}
	repos.origin = "https://other.example"
	if _, err := x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-personal-delegation"}}); err == nil || exchanges != 1 {
		t.Fatal("moved actor host reached private exchange")
	}
}
