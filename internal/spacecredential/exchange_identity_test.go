package spacecredential

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"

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

// lateHostResolver answers only after the PDS was asked for the delegation.
type lateHostResolver struct {
	staticSigningResolver
	asked chan struct{}
}

func (r *lateHostResolver) ResolveSpaceHost(ctx context.Context, did syntax.DID, force bool) (string, error) {
	select {
	case <-r.asked:
	case <-time.After(5 * time.Second):
		return "", errors.New("the delegation waited for the host check")
	}
	return r.staticSigningResolver.ResolveSpaceHost(ctx, did, force)
}

func TestSignInChecksTheHostWhileTheDelegationIsMade(t *testing.T) {
	const space = "at://" + testSpaceDID + "/space/email.atmos.mailbox/primary"
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	var exchanges atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		bound := verifyTestExchangeSignature(t, r)
		token := signTestCredential(t, key, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(10 * time.Minute).Unix(), JWTID: "sign-in-credential"})
		_ = json.NewEncoder(w).Encode(map[string]string{"credential": token})
	}))
	defer server.Close()
	acquire := func(origin string, source *fakeDelegationSource) (*Credential, error) {
		resolver := &lateHostResolver{staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: origin}, make(chan struct{})}
		exchanger, err := New(Config{SpaceURI: space, SpaceHostOrigin: server.URL, SigningKeys: resolver, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }})
		if err != nil {
			t.Fatal(err)
		}
		source.before = func() { close(resolver.asked) }
		return exchanger.AcquireAtSignIn(t.Context(), source)
	}
	credential, err := acquire(server.URL, &fakeDelegationSource{tokens: []string{"synthetic-delegation"}})
	if err != nil {
		t.Fatal(err)
	}
	credential.Close()

	// The delegation of a moved host never leaves this process.
	exchanges.Store(0)
	_, err = acquire("https://moved.example", &fakeDelegationSource{tokens: []string{"must-not-be-sent"}})
	var failure *AcquisitionError
	if !errors.As(err, &failure) || failure.Stage() != "credential_identity" || exchanges.Load() != 0 {
		t.Fatalf("moved host: err=%v exchanges=%d", err, exchanges.Load())
	}
}
