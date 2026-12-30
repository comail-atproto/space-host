package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmospheremail"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// atmosphereMailPDS plays the host of one member.
type atmosphereMailPDS struct {
	open, declared bool
	fail, failAlso string
	steps          []string
}

func (p *atmosphereMailPDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	endpoint := r.URL.Path[strings.LastIndexAny(r.URL.Path, "./")+1:]
	p.steps = append(p.steps, endpoint)
	w.Header().Set("DPoP-Nonce", "synthetic-nonce")
	space := spaceuri.Wire(incoming.SpaceURI(testAccountDID))
	body, _ := io.ReadAll(r.Body)
	switch {
	case endpoint == p.fail || endpoint == p.failAlso:
		w.WriteHeader(http.StatusBadGateway)
	case endpoint == "createSpace" && p.open:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"SpaceAlreadyExists"}`))
	case endpoint == "createSpace":
		p.open = true
		_, _ = w.Write([]byte(`{"space":"` + space + `"}`))
	case endpoint == "updateSpace":
		p.open = strings.Contains(string(body), `"publicWrite":true`)
		_, _ = w.Write([]byte(`{}`))
	case endpoint == "getSpace" && p.open:
		_, _ = w.Write([]byte(`{"space":"` + space + `","policy":{"$type":"com.atproto.memberspace.policy","publicWrite":true}}`))
	case endpoint == "getSpace":
		_, _ = w.Write([]byte(`{"space":"` + space + `","policy":{"$type":"com.atproto.memberspace.policy"}}`))
	case endpoint == "listMembers":
		_, _ = w.Write([]byte(`{"members":[]}`))
	case endpoint == "putRecord":
		p.declared = true
		_, _ = w.Write([]byte(`{"uri":"at://` + testAccountDID + `/email.atmos.declaration/self","cid":"bafyreietzndxxutrhpjdi5okdjejpm6yigatzomjb3pjyukv5iktqqrp6u"}`))
	case endpoint == "deleteRecord":
		p.declared = false
		_, _ = w.Write([]byte(`{}`))
	case endpoint == "getRecord":
		_, _ = w.Write([]byte(`{"uri":"at://` + testAccountDID + `/email.atmos.declaration/self","value":{"$type":"email.atmos.declaration","mailbox":"` + space + `"}}`))
	case endpoint == "revoke":
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// allowingManager is the real manager, apart from the visit to the consent page.
type allowingManager struct {
	atmosphereMailManager
	allow func(url.Values) (*oauth.ClientSession, error)
}

func (m allowingManager) Finish(_ context.Context, values url.Values) (*oauth.ClientSession, error) {
	return m.allow(values)
}

func newAtmosphereMailFixture(t *testing.T) (*atmosphereMailRuntime, *atmosphereMailPDS) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pds := new(atmosphereMailPDS)
	server := httptest.NewServer(pds)
	t.Cleanup(server.Close)
	files := filesConfig{VaultFile: filepath.Join(dir, "files.vault"), VaultKeyFile: filepath.Join(dir, "files.key")}
	accounts, closeRuntime := newAtmosphereMailAccountsRuntime(dropbatBroker, files, nil, contactBuildOptions{allowHTTP: true})
	t.Cleanup(closeRuntime)
	runtime := accounts.build(onboardingbroker.Account{DID: testAccountDID, PDSOrigin: server.URL}).(*atmosphereMailRuntime)
	services, err := runtime.load()
	if err != nil {
		t.Fatal(err)
	}
	services.manager = allowingManager{services.manager, func(values url.Values) (*oauth.ClientSession, error) {
		if values.Get("error") != "" {
			return nil, oauthclient.ErrInvalidCallback
		}
		key, err := atcrypto.GeneratePrivateKeyP256()
		if err != nil {
			return nil, err
		}
		data := oauth.ClientSessionData{AccountDID: syntax.DID(testAccountDID), SessionID: values.Get("state"), HostURL: server.URL, AuthServerURL: server.URL,
			AuthServerTokenEndpoint: server.URL + "/oauth/token", AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
			Scopes: []string{"atproto", oauthclient.AtmosphereMailScope}, DPoPPrivateKeyMultibase: key.Multibase()}
		return &oauth.ClientSession{Data: &data}, services.store.SaveSession(t.Context(), data)
	}}
	return runtime, pds
}

func atmosphereMailSession(name byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{name}, 16))
}

func TestAtmosphereMailJoinsAndLeaves(t *testing.T) {
	runtime, pds := newAtmosphereMailFixture(t)
	check := func(joined bool) {
		t.Helper()
		if got, err := runtime.Joined(t.Context()); err != nil || got != joined || pds.open != joined || pds.declared != joined {
			t.Fatalf("joined %v %v, open %v, declared %v, want %v", got, err, pds.open, pds.declared, joined)
		}
	}
	kept := func(name byte) bool {
		_, err := runtime.services.store.GetSession(t.Context(), syntax.DID(testAccountDID), atmosphereMailSession(name))
		return err == nil
	}
	check(false)
	if len(pds.steps) != 0 {
		t.Fatal("asking for the state changed something", pds.steps)
	}
	if err := runtime.Finish(t.Context(), url.Values{"state": {"x"}, "error": {"access_denied"}}); !errors.Is(err, atmospheremail.ErrDeclined) {
		t.Fatal(err)
	}
	if err := runtime.Leave(t.Context()); !errors.Is(err, atmospheremail.ErrNotJoined) {
		t.Fatal(err)
	}
	if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err != nil {
		t.Fatal(err)
	}
	check(true)
	// The Space is open and the permission is kept before anyone can see the record.
	if last := pds.steps[len(pds.steps)-1]; last != "putRecord" {
		t.Fatal(pds.steps)
	}
	// Allowing it again ends the permission from before.
	if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('b')}}); err != nil || kept('a') || !kept('b') {
		t.Fatal(err, kept('a'), kept('b'))
	}
	check(true)
	// If a third one goes wrong, the member stays joined with the second.
	pds.fail = "putRecord"
	if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('c')}}); err == nil || kept('c') || !kept('b') {
		t.Fatal(err, kept('c'), kept('b'))
	}
	pds.fail = ""
	check(true)
	// While the record is still public, Comail keeps the permission to remove it.
	pds.fail = "deleteRecord"
	if err := runtime.Leave(t.Context()); err == nil || !kept('b') {
		t.Fatal("a record that is still public was left behind", err)
	}
	pds.fail = ""
	pds.steps = nil
	if err := runtime.Leave(t.Context()); err != nil || kept('b') {
		t.Fatal(err)
	}
	check(false)
	if !slices.Contains(pds.steps, "revoke") {
		t.Fatal("the permission was not given back", pds.steps)
	}
}

func TestAtmosphereMailJoinThatFailsKeepsNothing(t *testing.T) {
	for _, fail := range []string{"createSpace", "putRecord"} {
		runtime, pds := newAtmosphereMailFixture(t)
		pds.fail = fail
		if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err == nil {
			t.Fatal(fail, "was not noticed")
		}
		if joined, err := runtime.Joined(t.Context()); joined || err != nil || pds.declared || pds.open || !slices.Contains(pds.steps, "revoke") {
			t.Fatal(fail, joined, err, pds.steps)
		}
		pds.fail = ""
		if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('b')}}); err != nil {
			t.Fatal("cannot try again", err)
		}
		if joined, _ := runtime.Joined(t.Context()); !joined || !pds.declared {
			t.Fatal("the second try did not join")
		}
	}
}

// The answer to the record can get lost. While it may be public, the member can
// still leave.
func TestAtmosphereMailKeepsWhatItNeedsToCleanUp(t *testing.T) {
	runtime, pds := newAtmosphereMailFixture(t)
	pds.fail, pds.failAlso = "putRecord", "deleteRecord"
	if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err == nil {
		t.Fatal("the lost answer was not noticed")
	}
	pds.fail, pds.failAlso, pds.declared = "", "", true
	if err := runtime.Leave(t.Context()); err != nil || pds.declared {
		t.Fatal("cannot clean up", err)
	}
	if joined, err := runtime.Joined(t.Context()); joined || err != nil {
		t.Fatal(joined, err)
	}
}

type oneHost string

func (h oneHost) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return string(h), nil, nil
}

func (oneHost) ResolveRepoSigningKey(context.Context, syntax.DID, bool) (atcrypto.PublicKey, error) {
	return nil, errors.New("not used")
}

func TestAtmosphereMailSaysWhichSignInEnded(t *testing.T) {
	runtime, pds := newAtmosphereMailFixture(t)
	if err := runtime.Finish(t.Context(), url.Values{"state": {atmosphereMailSession('a')}}); err != nil {
		t.Fatal(err)
	}
	runtime.options.repoKeys = oneHost(runtime.pdsOrigin)
	email := atmospheremail.Delivery{Recipient: testAccountDID, Key: "k", CreatedAt: "2026-12-30T01:00:00Z", Message: []byte("Subject: x\r\n\r\n")}
	// The normal sign-in uploads. Without one, joining again would not help.
	if err := runtime.Send(t.Context(), email); !errors.Is(err, atmospheremail.ErrSignIn) {
		t.Fatal(err)
	}
	if slices.Contains(pds.steps, "createRecord") {
		t.Fatal("left an email without its file")
	}
}

func TestAtmosphereMailUsesThePDSOfTheMembersDID(t *testing.T) {
	accounts, closeRuntime := newAtmosphereMailAccountsRuntime(dropbatBroker, filesConfig{}, nil, contactBuildOptions{})
	defer closeRuntime()
	account := onboardingbroker.Account{DID: testAccountDID, PDSOrigin: "https://new.example", PreviousPDSOrigin: "https://old.example", MailboxReplacementID: "x"}
	if got := accounts.accountForResource(account).PDSOrigin; got != "https://new.example" {
		t.Fatal(got)
	}
}

func TestAtmosphereMailNeedsAMemberWhoJoined(t *testing.T) {
	runtime, pds := newAtmosphereMailFixture(t)
	_, _, senders := runtime.Senders(t.Context(), "")
	_, _, deliveries := runtime.Deliveries(t.Context(), testAccountDID, "")
	sent := runtime.Send(t.Context(), atmospheremail.Delivery{Recipient: testAccountDID, Key: "k"})
	for _, err := range []error{senders, deliveries, sent} {
		if !errors.Is(err, atmospheremail.ErrNotJoined) {
			t.Error(err)
		}
	}
	if len(pds.steps) != 0 {
		t.Error("the host was asked", pds.steps)
	}
	// Outside tests, joining uses the application key of the member's sign-in.
	runtime = &atmosphereMailRuntime{did: testAccountDID, pdsOrigin: "https://pds.example", vault: runtime.vault}
	if _, err := runtime.Start(t.Context()); err == nil {
		t.Error("started without the application key")
	}
	if atmosphereMailProfile("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa") != "4gP_hgLghpxnbKOTLA51bJtAi-TCPjieN4JOL7g4eAI" {
		t.Error("profile contract changed:", atmosphereMailProfile("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"))
	}
}
