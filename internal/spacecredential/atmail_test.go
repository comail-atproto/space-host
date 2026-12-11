package spacecredential

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func TestAtmailCredentialLanes(t *testing.T) {
	const writer = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	space := "at://" + testSpaceDID + "/space/" + atmail.MailboxSpaceType + "/inbox"
	issuer, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := issuer.PublicKey()
	var bound string
	var reads int
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		verifyTestSpaceSignature(t, r.Header, bound, writer)
		w.Write([]byte(`{"records":[]}`))
	}))
	defer repo.Close()
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/"+credentialEndpoint {
			bound = verifyTestExchangeSignature(t, r)
			token := signTestCredential(t, issuer, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(600 * time.Second).Unix(), JWTID: "atmail-credential"})
			json.NewEncoder(w).Encode(map[string]string{"credential": token})
			return
		}
		reads++
		verifyTestSpaceSignature(t, r.Header, bound, testSpaceDID)
		w.Write([]byte(`{"repos":[]}`))
	}))
	defer authority.Close()
	keys := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: authority.URL}
	config := Config{SpaceURI: space, SpaceHostOrigin: authority.URL, SigningKeys: keys, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}
	repos := &calendarRepoResolver{origin: repo.URL}
	for _, lane := range []string{"authority", "repository"} {
		t.Run(lane, func(t *testing.T) {
			var x *Exchanger
			var err error
			origin, endpoint := authority.URL, "com.atproto.space.listWriters"
			query := url.Values{"space": {spaceuri.Wire(space)}, "limit": {"100"}}
			if lane == "authority" {
				x, err = NewAtmailAuthority(config)
			} else {
				x, err = NewAtmail(AtmailConfig{Config: config, RepoDID: writer, RepoOrigin: repo.URL, RepoSigningKeys: repos})
				origin, endpoint = repo.URL, "com.atproto.space.listRecords"
				query.Set("repo", writer)
				query.Set("collection", atmail.DeliveryCollection)
			}
			if err != nil {
				t.Fatal(err)
			}
			credential, err := x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic"}})
			if err != nil {
				t.Fatal(err)
			}
			defer credential.Close()
			request, _ := http.NewRequest(http.MethodGet, origin+"/xrpc/"+endpoint+"?"+query.Encode(), nil)
			response, err := credential.Do(t.Context(), request, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			before := reads
			for _, alter := range []func(*http.Request){
				func(r *http.Request) {
					q := r.URL.Query()
					q.Set("space", spaceuri.Wire(space+"-other"))
					r.URL.RawQuery = q.Encode()
				},
				func(r *http.Request) {
					q := r.URL.Query()
					q.Set("collection", "network.atmail.mail")
					r.URL.RawQuery = q.Encode()
				},
				func(r *http.Request) { q := r.URL.Query(); q.Set("repo", testSpaceDID); r.URL.RawQuery = q.Encode() },
				func(r *http.Request) {
					q := r.URL.Query()
					q.Add("space", spaceuri.Wire(space))
					r.URL.RawQuery = q.Encode()
				},
				func(r *http.Request) { r.Method = http.MethodPost },
				func(r *http.Request) { r.URL.Path = "/xrpc/com.atproto.space.getBlob" },
				func(r *http.Request) { r.URL.Path = "/xrpc/com.atproto.memberspace.listMembers" },
				func(r *http.Request) { r.URL.Host = "127.0.0.1:1" },
			} {
				copy := request.Clone(context.Background())
				alter(copy)
				if _, err := credential.Do(t.Context(), copy, strings.TrimPrefix(copy.URL.Path, "/xrpc/")); !errors.Is(err, repository.ErrTarget) {
					t.Fatalf("unsafe request accepted: %v", err)
				}
			}
			if reads != before {
				t.Fatal("refused request reached PDS")
			}
		})
	}
	if _, err := New(config); err == nil {
		t.Fatal("mailbox profile accepted Atmail")
	}
	repos.origin = authority.URL
	x, err := NewAtmail(AtmailConfig{Config: config, RepoDID: writer, RepoOrigin: repo.URL, RepoSigningKeys: repos})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic"}}); err == nil {
		t.Fatal("moved writer host accepted")
	}
	if repos.calls != 2 {
		t.Fatal("writer host was not freshly resolved")
	}
}

func TestAtmailAudienceBoundaries(t *testing.T) {
	const writer = "did:example:writer"
	space := "at://" + testSpaceDID + "/space/" + atmail.MailboxSpaceType + "/inbox"
	credential := &Credential{atmailOnly: true, spaceURI: space, repoDID: writer}
	for _, endpoint := range []string{"com.atproto.space.listRecords", "com.atproto.space.getRecord", "com.atproto.space.getRepo", "com.atproto.space.getLatestCommit"} {
		query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {writer}}
		if strings.HasSuffix(endpoint, "Records") || strings.HasSuffix(endpoint, "Record") {
			query.Set("collection", atmail.DeliveryCollection)
		}
		request, _ := http.NewRequest(http.MethodGet, "https://writer.example/xrpc/"+endpoint+"?"+query.Encode(), nil)
		audience, err := credential.requestAudience(request, endpoint)
		if err != nil || audience != writer {
			t.Fatalf("delivery read refused: %v", err)
		}
		for _, field := range []string{"space", "repo"} {
			copy := request.Clone(t.Context())
			q := copy.URL.Query()
			if field == "space" {
				q.Set(field, spaceuri.Wire(space+"-other"))
			} else {
				q.Set(field, testSpaceDID)
			}
			copy.URL.RawQuery = q.Encode()
			if _, err := credential.requestAudience(copy, endpoint); !errors.Is(err, repository.ErrTarget) {
				t.Fatal("another Space or writer accepted")
			}
		}
		for _, collection := range []string{"network.atmail.mail", "email.atmos.message", "network.atmail.draft", ""} {
			copy := request.Clone(t.Context())
			q := copy.URL.Query()
			q.Set("collection", collection)
			copy.URL.RawQuery = q.Encode()
			if endpoint == "com.atproto.space.listRecords" || endpoint == "com.atproto.space.getRecord" {
				if _, err := credential.requestAudience(copy, endpoint); !errors.Is(err, repository.ErrTarget) {
					t.Fatal("other collection accepted")
				}
			}
		}
	}
	for _, raw := range []string{space + "/extra", strings.Replace(space, "/inbox", "/*", 1), strings.Replace(space, atmail.MailboxSpaceType, "network.atmail.store", 1), space + "?repo=other", spaceuri.Wire(space)} {
		if _, err := ParseAtmailSpaceURI(raw); err == nil {
			t.Fatal("inexact internal mailbox URI accepted")
		}
	}
	credential.authorityOnly = true
	for _, endpoint := range []string{"com.atproto.space.getRecord", "com.atproto.space.getRepo", "com.atproto.space.getLatestCommit", "com.atproto.space.getBlob"} {
		request, _ := http.NewRequest(http.MethodGet, "https://authority.example/xrpc/"+endpoint+"?"+url.Values{"space": {spaceuri.Wire(space)}, "repo": {writer}, "collection": {atmail.DeliveryCollection}}.Encode(), nil)
		if _, err := credential.requestAudience(request, endpoint); !errors.Is(err, repository.ErrTarget) {
			t.Fatal("authority lane accepted repository read")
		}
	}
}
