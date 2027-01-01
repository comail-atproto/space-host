package spacecredential

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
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

func TestCalendarAndContactsPersonalUsePrivateFixtureClient(t *testing.T) {
	const pds = "https://alpha.fixture.example"
	const plc = "https://plc.fixture.example"
	dir, err := os.MkdirTemp("/tmp", "spacecred-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "provider.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := key.PublicKey()
	calendarSpace := "at://" + testSpaceDID + "/space/" + calendar.CanonicalSpaceType + "/primary"
	contactsSpace := "at://" + testSpaceDID + "/space/" + contacts.SpaceType + "/personal"
	var bound string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.authorizeSpaceSync":
			bound = verifyTestExchangeSignature(t, r)
			var input struct{ Space string }
			if json.NewDecoder(r.Body).Decode(&input) != nil {
				t.Error("invalid exchange payload")
			}
			token := signTestCredential(t, key, credentialClaims{
				Issuer: testSpaceDID, Subject: input.Space, Confirmation: confirmationClaim{KeyID: bound},
				IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(10 * time.Minute).Unix(), JWTID: "fixture-credential",
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"credential": token})
		case "/xrpc/com.atproto.space.listRecords":
			verifyTestSpaceSignature(t, r.Header, bound, testSpaceDID)
			_, _ = w.Write([]byte(`{"records":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	server.Listener = listener
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"alpha.fixture.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsKey}}}
	server.StartTLS()
	defer server.Close()

	fixture := &oauthclient.PrivateFixture{PDSOrigin: pds, PLCOrigin: plc, SocketPath: socket, CAFile: caFile}
	signing := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: pds}
	repos := &calendarRepoResolver{origin: pds}

	calExchanger, err := NewCalendar(CalendarConfig{
		Config:          Config{SpaceURI: calendarSpace, SpaceHostOrigin: pds, SigningKeys: signing, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }, PrivateFixture: fixture},
		RepoDID:         testSpaceDID,
		RepoOrigin:      pds,
		RepoSigningKeys: repos,
	})
	if err != nil {
		t.Fatalf("NewCalendar with PrivateFixture failed: %v", err)
	}
	calCred, err := calExchanger.Acquire(context.Background(), &fakeDelegationSource{tokens: []string{"synthetic-cal-delegation"}})
	if err != nil {
		t.Fatalf("calendar Acquire with PrivateFixture failed: %v", err)
	}
	calReq, _ := http.NewRequest(http.MethodGet, pds+"/xrpc/com.atproto.space.listRecords?"+url.Values{"space": {spaceuri.Wire(calendarSpace)}, "repo": {testSpaceDID}, "collection": {calendar.ProposalCollectionFor(calendarSpace)}}.Encode(), nil)
	calResp, err := calCred.Do(context.Background(), calReq, "com.atproto.space.listRecords")
	if err != nil || calResp.StatusCode != http.StatusOK {
		t.Fatalf("calendar Do with PrivateFixture failed: %v", err)
	}
	calResp.Body.Close()
	calCred.Close()

	contactsExchanger, err := NewContactsPersonal(CalendarConfig{
		Config:          Config{SpaceURI: contactsSpace, SpaceHostOrigin: pds, SigningKeys: signing, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }, PrivateFixture: fixture},
		RepoDID:         testSpaceDID,
		RepoOrigin:      pds,
		RepoSigningKeys: repos,
	})
	if err != nil {
		t.Fatalf("NewContactsPersonal with PrivateFixture failed: %v", err)
	}
	contactsCred, err := contactsExchanger.Acquire(context.Background(), &fakeDelegationSource{tokens: []string{"synthetic-contacts-delegation"}})
	if err != nil {
		t.Fatalf("contacts Acquire with PrivateFixture failed: %v", err)
	}
	contactsReq, _ := http.NewRequest(http.MethodGet, pds+"/xrpc/com.atproto.space.listRecords?"+url.Values{"space": {spaceuri.Wire(contactsSpace)}, "repo": {testSpaceDID}, "collection": {contacts.ContactCollection}}.Encode(), nil)
	contactsResp, err := contactsCred.Do(context.Background(), contactsReq, "com.atproto.space.listRecords")
	if err != nil || contactsResp.StatusCode != http.StatusOK {
		t.Fatalf("contacts Do with PrivateFixture failed: %v", err)
	}
	contactsResp.Body.Close()
	contactsCred.Close()

	if _, err := NewCalendar(CalendarConfig{
		Config:          Config{SpaceURI: calendarSpace, SpaceHostOrigin: pds, SigningKeys: signing, AppAccess: AppAccessOpen, PrivateFixture: fixture},
		RepoDID:         testSpaceDID,
		RepoOrigin:      "https://other.example",
		RepoSigningKeys: repos,
	}); err == nil {
		t.Fatal("NewCalendar accepted RepoOrigin outside PrivateFixture")
	}
	if _, err := NewContactsPersonal(CalendarConfig{
		Config:          Config{SpaceURI: contactsSpace, SpaceHostOrigin: pds, SigningKeys: signing, AppAccess: AppAccessOpen, PrivateFixture: fixture},
		RepoDID:         testSpaceDID,
		RepoOrigin:      "https://other.example",
		RepoSigningKeys: repos,
	}); err == nil {
		t.Fatal("NewContactsPersonal accepted RepoOrigin outside PrivateFixture")
	}
}
