package spacecredential

import (
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	cidlib "github.com/ipfs/go-cid"
)

const certificationRawCID = "bafkreibm6jg4df3h2c2szxktmuxyhcuufvdu7z63kmmvsk5z67xqngck7i"

func TestCertificationProbeSendsCredentialOnlyToDerivedSpaceOnPinnedHost(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	space := strings.TrimSuffix(testSpaceURI, "/primary") + "/comail-cert-v3-test-run"
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls++
		query := request.URL.Query()
		if request.Method != http.MethodGet || request.URL.Path != "/xrpc/com.atproto.space.getBlob" || len(query) != 3 ||
			query.Get("space") != spaceuri.Wire(space)+"-wrong-space" || query.Get("repo") != testSpaceDID || query.Get("cid") != certificationRawCID ||
			request.Header.Get("Accept") != mailbox.MessageMIMEType || request.Header.Get("Cache-Control") != "no-store" ||
			request.Header.Get("Authorization") != "Atproto-Space-Credential synthetic-credential" || request.Header.Get("Cookie") != "" || request.Header.Get("DPoP") != "" {
			t.Error("probe changed its fixed target, profile or credential transport")
		}
		verifyTestSpaceSignature(t, request.Header, public.DIDKey(), testSpaceDID)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"InvalidCredential","message":"wrong space"}`))
	}))
	defer server.Close()
	credential := &Credential{token: "synthetic-credential", key: key, spaceURI: space, origin: server.URL,
		client: server.Client(), now: func() time.Time { return testNow }, expiresAt: testNow.Add(time.Hour)}
	query := url.Values{"space": {spaceuri.Wire(space) + "-wrong-space"}, "repo": {testSpaceDID}, "cid": {certificationRawCID}}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.getBlob?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credential.Do(t.Context(), request, "com.atproto.space.getBlob"); !errors.Is(err, repository.ErrTarget) || calls != 0 {
		t.Fatalf("ordinary reads lost their exact target guard: err=%v calls=%d", err, calls)
	}
	response, err := credential.ProbeWrongSpaceCredential(t.Context(), certificationRawCID)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || response.Request.URL.String() != request.URL.String() || calls != 1 {
		t.Fatalf("probe response changed: status=%d calls=%d", response.StatusCode, calls)
	}
}

func TestCertificationProbeRejectsUnsafeTargetsAndInvalidCredentialsBeforeHTTP(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer server.Close()
	space := strings.TrimSuffix(testSpaceURI, "/primary") + "/comail-cert-v3-test-run"
	parsedCID, err := cidlib.Decode(certificationRawCID)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Credential, *string){
		"primary mailbox":  func(c *Credential, _ *string) { c.spaceURI = testSpaceURI },
		"empty run":        func(c *Credential, _ *string) { c.spaceURI = strings.TrimSuffix(space, "test-run") },
		"malformed target": func(c *Credential, _ *string) { c.spaceURI += "?space=other" },
		"oversized sibling": func(c *Credential, _ *string) {
			c.spaceURI = strings.TrimSuffix(space, "test-run") + strings.Repeat("a", 500)
		},
		"invalid CID":   func(_ *Credential, cid *string) { *cid = "not-a-cid&space=primary" },
		"oversized CID": func(_ *Credential, cid *string) { *cid = strings.Repeat("a", 257) },
		"record CID":    func(_ *Credential, cid *string) { *cid = cidlib.NewCidV1(cidlib.DagCBOR, parsedCID.Hash()).String() },
		"closed":        func(c *Credential, _ *string) { c.Close() },
		"revoked":       func(c *Credential, _ *string) { c.revoked = true },
		"expired":       func(c *Credential, _ *string) { c.expiresAt = testNow.Add(-time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			credential := &Credential{token: "synthetic", key: key, spaceURI: space, origin: server.URL,
				client: server.Client(), now: func() time.Time { return testNow }, expiresAt: testNow.Add(time.Hour)}
			cid := certificationRawCID
			mutate(credential, &cid)
			if response, err := credential.ProbeWrongSpaceCredential(t.Context(), cid); err == nil || response != nil || calls != 0 {
				t.Fatalf("unsafe probe reached HTTP: response=%v err=%v calls=%d", response != nil, err, calls)
			}
		})
	}
}

func TestCertificationProbeCannotFollowCredentialRedirect(t *testing.T) {
	destinationCalls := 0
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { destinationCalls++ }))
	defer destination.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		http.Redirect(w, request, destination.URL, http.StatusFound)
	}))
	defer server.Close()
	client, origin, err := oauthclient.NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	credential := &Credential{token: "synthetic", key: key,
		spaceURI: strings.TrimSuffix(testSpaceURI, "/primary") + "/comail-cert-v3-test-run",
		origin:   origin, client: client, now: func() time.Time { return testNow }, expiresAt: testNow.Add(time.Hour)}
	response, err := credential.ProbeWrongSpaceCredential(t.Context(), certificationRawCID)
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
	if err == nil || destinationCalls != 0 {
		t.Fatalf("probe followed credential redirect: err=%v calls=%d", err, destinationCalls)
	}
}
