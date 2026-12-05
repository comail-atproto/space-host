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
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestCalendarAuthorityCredentialOnlyReadsExactWriterInventory(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + calendar.SpaceType + "/shared"
	issuer, e := atcrypto.GeneratePrivateKeyP256()
	if e != nil {
		t.Fatal(e)
	}
	public, _ := issuer.PublicKey()
	bound := ""
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xrpc/" + credentialEndpoint:
			bound = verifyTestExchangeSignature(t, r)
			token := signTestCredential(t, issuer, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(600 * time.Second).Unix(), JWTID: "authority-credential"})
			json.NewEncoder(w).Encode(map[string]string{"credential": token})
		case "/xrpc/com.atproto.space.listWriters":
			reads++
			verifyTestSpaceSignature(t, r.Header, bound, testSpaceDID)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"repos":[]}`))
		default:
			t.Error("unsafe authority request reached host")
		}
	}))
	defer server.Close()
	config := Config{SpaceURI: space, SpaceHostOrigin: server.URL, SigningKeys: &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}
	x, e := NewCalendarAuthority(config)
	if e != nil {
		t.Fatal(e)
	}
	credential, e := x.Acquire(context.Background(), &fakeDelegationSource{tokens: []string{"synthetic-delegation"}})
	if e != nil {
		t.Fatal(e)
	}
	defer credential.Close()
	query := url.Values{"space": {spaceuri.Wire(space)}, "limit": {"100"}}
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listWriters?"+query.Encode(), nil)
	response, e := credential.Do(context.Background(), request, "com.atproto.space.listWriters")
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	for _, alter := range []func(*http.Request){
		func(r *http.Request) { q := r.URL.Query(); q.Add("repo", testSpaceDID); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) { q := r.URL.Query(); q.Add("space", space); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) { q := r.URL.Query(); q.Set("space", space+"-other"); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) { q := r.URL.Query(); q.Set("limit", "101"); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) { q := r.URL.Query(); q.Add("cursor", "bad"); r.URL.RawQuery = q.Encode() },
		func(r *http.Request) { r.Method = http.MethodPost },
		func(r *http.Request) { r.URL.Path = "/xrpc/com.atproto.space.getRepo" },
		func(r *http.Request) { r.URL.Path = "/xrpc/com.atproto.memberspace.listMembers" },
		func(r *http.Request) { r.URL.Path = "/xrpc/com.atproto.space.getBlob" },
		func(r *http.Request) { r.URL.Host = "127.0.0.1:1" },
	} {
		copy := request.Clone(context.Background())
		copy.URL = new(url.URL)
		*copy.URL = *request.URL
		alter(copy)
		if _, e := credential.Do(context.Background(), copy, strings.TrimPrefix(copy.URL.Path, "/xrpc/")); !errors.Is(e, repository.ErrTarget) {
			t.Fatalf("unsafe discovery request: %v", e)
		}
	}
	if reads != 1 {
		t.Fatal("unsafe inventory request reached provider")
	}
	config.SpaceURI = testSpaceURI
	if _, e := NewCalendarAuthority(config); e == nil {
		t.Fatal("mailbox target accepted for calendar discovery")
	}
}
