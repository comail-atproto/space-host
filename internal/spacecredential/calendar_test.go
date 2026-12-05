package spacecredential

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

type calendarRepoResolver struct {
	origin string
	calls  int
}

func (r *calendarRepoResolver) ResolveRepoSource(_ context.Context, _ syntax.DID, force bool) (string, atcrypto.PublicKey, error) {
	if !force {
		return "", nil, errors.New("fresh resolution required")
	}
	r.calls++
	return r.origin, nil, nil
}

func TestCalendarCredentialSeparatesAuthorityExchangeFromPinnedMemberReads(t *testing.T) {
	const bob = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	space := "at://" + testSpaceDID + "/space/" + calendar.SpaceType + "/shared"
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := key.PublicKey()
	var bound string
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verifyTestSpaceSignature(t, r.Header, bound, bob)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"records":[]}`))
	}))
	defer repo.Close()
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bound = verifyTestExchangeSignature(t, r)
		token := signTestCredential(t, key, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(600 * time.Second).Unix(), JWTID: "calendar-credential"})
		json.NewEncoder(w).Encode(map[string]string{"credential": token})
	}))
	defer authority.Close()
	signing := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: authority.URL}
	repos := &calendarRepoResolver{origin: repo.URL}
	config := Config{SpaceURI: space, SpaceHostOrigin: authority.URL, SigningKeys: signing, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}
	if _, err := New(config); err == nil {
		t.Fatal("mailbox exchanger accepted calendar")
	}
	x, err := NewCalendar(CalendarConfig{Config: config, RepoDID: bob, RepoOrigin: repo.URL, RepoSigningKeys: repos})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := x.Acquire(context.Background(), &fakeDelegationSource{tokens: []string{"synthetic-delegation"}})
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Close()
	request, _ := http.NewRequest(http.MethodGet, repo.URL+"/xrpc/com.atproto.space.listRecords?"+url.Values{"space": {spaceuri.Wire(space)}, "repo": {bob}, "collection": {calendar.ProposalCollection}}.Encode(), nil)
	response, err := credential.Do(context.Background(), request, "com.atproto.space.listRecords")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	for _, altered := range []func(*http.Request){
		func(r *http.Request) { q := r.URL.Query(); q.Set("repo", testSpaceDID); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) {
			q := r.URL.Query()
			q.Set("collection", "email.atmos.message")
			r.URL.RawQuery = q.Encode()
		},
		func(r *http.Request) { q := r.URL.Query(); q.Add("space", space); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) { u, _ := url.Parse(authority.URL); r.URL.Host = u.Host },
		func(r *http.Request) { r.URL.Path = "/xrpc/com.atproto.space.getBlob" },
		func(r *http.Request) {
			r.URL.Path = "/xrpc/com.atproto.space.listWriters"
			r.URL.RawQuery = url.Values{"space": {spaceuri.Wire(space)}, "limit": {"100"}}.Encode()
		},
	} {
		copy := request.Clone(context.Background())
		copy.URL = new(url.URL)
		*copy.URL = *request.URL
		altered(copy)
		if _, err := credential.Do(context.Background(), copy, strings.TrimPrefix(copy.URL.Path, "/xrpc/")); !errors.Is(err, repository.ErrTarget) {
			t.Fatalf("retarget accepted: %v", err)
		}
	}
	repos.origin = authority.URL
	if _, err := x.Acquire(context.Background(), &fakeDelegationSource{tokens: []string{"synthetic-delegation"}}); err == nil {
		t.Fatal("moved repo host accepted")
	}
	if repos.calls != 2 {
		t.Fatal("repo host not freshly resolved per acquisition")
	}
}
