package spacecredential

import (
	"encoding/json"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

func TestPersonalAcquireForcesOneIdentityFetchWhenRepoAndSpaceShareIt(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bound := verifyTestExchangeSignature(t, r)
		token := signTestCredential(t, key, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(10 * time.Minute).Unix(), JWTID: "file-credential"})
		_ = json.NewEncoder(w).Encode(map[string]string{"credential": token})
	}))
	defer server.Close()
	var fetches atomic.Int32
	var host atomic.Value
	host.Store(server.URL)
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		_ = json.NewEncoder(w).Encode(testDIDDocument(testSpaceDID, public.Multibase(), host.Load().(string), ""))
	}))
	defer plc.Close()
	// The broker hands the same resolver to the repository and space checks.
	resolver, err := NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	exchanger, err := NewFilePersonal(FilePersonalConfig{Config: Config{SpaceURI: space, SpaceHostOrigin: server.URL, SigningKeys: resolver, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}, RepoDID: testSpaceDID, RepoOrigin: server.URL, RepoSigningKeys: resolver})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := exchanger.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-file-delegation"}})
	if err != nil {
		t.Fatal(err)
	}
	credential.Close()
	if got := fetches.Load(); got != 1 {
		t.Fatalf("same DID fetched %d times for one acquisition", got)
	}

	// A moved host found by that one fresh fetch still stops the exchange
	// before a delegation is minted.
	fetches.Store(0)
	host.Store("https://moved.example")
	source := &fakeDelegationSource{tokens: []string{"must-not-be-used"}}
	if _, err := exchanger.Acquire(t.Context(), source); err == nil || source.calls != 0 || fetches.Load() != 1 {
		t.Fatalf("moved host accepted or delegation minted: err=%v delegations=%d fetches=%d", err, source.calls, fetches.Load())
	}
}

func TestPersonalAcquireStillChecksASeparateSpaceHostResolver(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	signing := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: "https://moved.example"}
	repos := &calendarRepoResolver{origin: server.URL}
	exchanger, err := NewFilePersonal(FilePersonalConfig{Config: Config{SpaceURI: space, SpaceHostOrigin: server.URL, SigningKeys: signing, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}, RepoDID: testSpaceDID, RepoOrigin: server.URL, RepoSigningKeys: repos})
	if err != nil {
		t.Fatal(err)
	}
	source := &fakeDelegationSource{tokens: []string{"must-not-be-used"}}
	if _, err := exchanger.Acquire(t.Context(), source); err == nil || source.calls != 0 || signing.force != 1 {
		t.Fatalf("separate space-host resolver skipped: err=%v delegations=%d forced=%d", err, source.calls, signing.force)
	}
}
