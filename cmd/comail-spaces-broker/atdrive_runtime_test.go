package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atdrive"
	"github.com/comail-atproto/space-host/internal/atdriveapi"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/golang-jwt/jwt/v5"
)

// atdrivePDS has one private document, and its public copy when shared is set.
type atdrivePDS struct {
	refuse, shared bool
	writes         []string
}

func (p *atdrivePDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("DPoP-Nonce", "synthetic-nonce")
	collection := r.URL.Query().Get("collection")
	private := strings.HasPrefix(r.URL.Path, "/xrpc/com.atproto.space.")
	if r.Method != http.MethodGet && r.URL.Path != "/oauth/revoke" {
		p.writes = append(p.writes, r.URL.Path)
	}
	switch {
	case r.URL.Path == "/oauth/revoke":
	case private && r.Header.Get("Authorization") != "DPoP synthetic-access", !private && r.Header.Get("Authorization") != "":
		w.WriteHeader(http.StatusUnauthorized)
	case private && p.refuse:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"ScopeMissingError"}`))
	case strings.HasSuffix(r.URL.Path, "space.listRecords") && collection == atdrive.DocumentCollection:
		_, _ = w.Write([]byte(`{"records":[{"collection":"` + collection + `","rkey":"a","cid":"x","value":{"title":"Plan"}}]}`))
	case strings.HasSuffix(r.URL.Path, "repo.listRecords") && p.shared:
		_, _ = w.Write([]byte(`{"records":[{"uri":"at://` + testAccountDID + `/` + collection + `/a","cid":"x","value":{}}]}`))
	case strings.HasSuffix(r.URL.Path, "listRecords"):
		_, _ = w.Write([]byte(`{"records":[]}`))
	case strings.HasSuffix(r.URL.Path, "repo.getRecord") && p.shared, strings.HasSuffix(r.URL.Path, "space.getRecord") && collection == atdrive.DocumentCollection:
		_, _ = w.Write([]byte(`{"value":{}}`))
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"RecordNotFound"}`))
	}
}

func TestAtdriveConnectionListsDocumentsAndWhoCanOpenThem(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pds := new(atdrivePDS)
	server := httptest.NewServer(pds)
	t.Cleanup(server.Close)
	files := *configuredFiles()
	files.PerAccount, files.ActorDID, files.PDSOrigin, files.SpaceKey, files.ProfileID = true, "", "", "", ""
	files.InboxAssertionKeyFile, files.VaultFile, files.VaultKeyFile = filepath.Join(dir, "assertion.pub"), filepath.Join(dir, "files.vault"), filepath.Join(dir, "files.key")
	if err := os.WriteFile(files.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	account := onboardingbroker.Account{DID: testAccountDID, PDSOrigin: "https://owner.example", SpaceKey: "primary"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	accounts, closeRuntime := newAtdriveAccountsRuntime(dropbatBroker, files, directory, contactBuildOptions{allowHTTP: true})
	t.Cleanup(closeRuntime)
	// The directory takes only public hosts, so the test host is set here.
	build := accounts.build
	accounts.build = func(account onboardingbroker.Account) groupwareRuntime {
		account.PDSOrigin = server.URL
		return build(account)
	}
	send := func(route, body string, code int, want string) {
		t.Helper()
		path, digest, now := atdriveapi.Prefix+route, sha256.Sum256([]byte(body)), time.Now()
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, fileapi.ActorClaims{SpaceURI: atdrive.SpaceURI(testAccountDID), OwnerDID: testAccountDID, Epoch: atdriveapi.Epoch, ProfileID: atdriveProfile(testAccountDID),
			Method: "POST", RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: files.InboxIssuer, Subject: testAccountDID, Audience: jwt.ClaimStrings{atdriveapi.Audience},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-atdrive-request"}}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest("POST", dropbatBroker+path, strings.NewReader(body))
		request.RequestURI = path
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		accounts.ServeHTTP(response, request)
		if response.Code != code || !strings.Contains(response.Body.String(), want) {
			t.Fatal(route, response.Code, response.Body.String())
		}
	}
	const one = `{"kind":"document","key":"a"}`
	send("documents", "{}", 200, `"connected":false,"entries":[]`)
	send("access", one, 409, "authorization_required")
	send("authorization", "{}", 200, `"ticket":"`)

	services, err := accounts.handlers[account.DID+"\x00"+account.PDSOrigin].(*atdriveRuntime).load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	connect := func(letter string) string {
		scopes, _ := oauthclient.AtdriveScopes(testAccountDID)
		id, dpop := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte(letter), 16)), newTestKey(t)
		if err := services.store.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(testAccountDID), SessionID: id, HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token",
			AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", Scopes: scopes, DPoPPrivateKeyMultibase: dpop}); err != nil {
			t.Fatal(err)
		}
		if err := calendarprofile.Promote(t.Context(), services.store, services.profile, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	gone := func(id string) {
		t.Helper()
		if _, err := services.store.GetSession(t.Context(), syntax.DID(testAccountDID), id); err == nil {
			t.Fatal("the session was kept")
		}
	}
	first := connect("d")
	send("documents", "{}", 200, `"connected":true,"entries":[{"kind":"document","key":"a","title":"Plan","access":"private"}]`)
	send("access", one, 200, `"private"`)
	pds.shared = true
	send("documents", "{}", 200, `"access":"link"`)
	send("access", one, 200, `"link"`)

	// A permission that the member's server no longer accepts can be renewed.
	pds.refuse = true
	send("documents", "{}", 200, `"connected":false`)
	send("authorization", "{}", 200, `"ticket":"`)
	gone(first)
	pds.refuse = false
	second := connect("e")
	send("documents", "{}", 200, `"connected":true`)
	send("disconnect", "{}", 200, `"disconnected":true`)
	send("documents", "{}", 200, `"connected":false`)
	gone(second)
	if len(pds.writes) != 0 {
		t.Fatal("listing documents wrote to the PDS:", pds.writes)
	}

	profile := atdriveProfile(testAccountDID)
	for path, want := range map[string]int{
		"/oauth/atdrive/client/" + profile + "/metadata.json":                                            200,
		"/oauth/atdrive/client/" + dropbatProfile(testAccountDID) + "/metadata.json":                     404,
		"/oauth/atdrive/tickets/" + strings.Repeat("a", 43):                                              404,
		"/oauth/atdrive/callback/" + profile + "?error=access_denied&state=AAAAAAAAAAAAAAAAAAAAAA&iss=x": 303,
	} {
		response := httptest.NewRecorder()
		accounts.ServeHTTP(response, httptest.NewRequest("GET", dropbatBroker+path, nil))
		if response.Code != want || want == 200 && (!strings.Contains(response.Body.String(), "action=read_self") || strings.Contains(response.Body.String(), "at.dropb")) ||
			want == 303 && !strings.HasSuffix(response.Header().Get("Location"), "/en/files?atdrive=failed") {
			t.Fatal(path, response.Code, response.Header().Get("Location"), response.Body.String())
		}
	}
	// Inbox derives the same profile. Its test has the same pair.
	if got := atdriveProfile("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"); got != "F6qYskhmLqrTRCbtalf3aJ4NLJgNtgpsqv7GGOSNlO4" {
		t.Fatal("profile contract changed", got)
	}
}

func newTestKey(t *testing.T) string {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	return key.Multibase()
}
