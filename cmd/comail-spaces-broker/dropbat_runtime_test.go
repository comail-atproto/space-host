package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/dropbat"
	"github.com/comail-atproto/space-host/internal/dropbatapi"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/golang-jwt/jwt/v5"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

// dropbatPDS holds one private file and records every request.
type dropbatPDS struct {
	did, data    string
	refuse       bool
	refuseRevoke bool
	requests     []string
}

func (p *dropbatPDS) cid() string {
	digest := sha256.Sum256([]byte(p.data))
	hash, _ := multihash.Encode(digest[:], multihash.SHA2_256)
	return cid.NewCidV1(cid.Raw, hash).String()
}

func (p *dropbatPDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.requests = append(p.requests, r.Method+" "+r.URL.Path)
	w.Header().Set("DPoP-Nonce", "synthetic-nonce")
	private := strings.HasPrefix(r.URL.Path, "/xrpc/com.atproto.space.")
	if private && (r.Header.Get("Authorization") != "DPoP synthetic-access" || r.Header.Get("DPoP") == "") || !private && r.Header.Get("Authorization") != "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	value := fmt.Sprintf(`{"$type":"at.dropb.file","name":"plan.txt","blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"text/plain","size":%d}}`, p.cid(), len(p.data))
	switch {
	case private && p.refuse:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"ScopeMissingError"}`))
	case strings.HasSuffix(r.URL.Path, "/com.atproto.space.listRecords") && r.URL.Query().Get("collection") == dropbat.FileCollection:
		_, _ = fmt.Fprintf(w, `{"records":[{"collection":"at.dropb.file","rkey":"3aaaaaaaaaaa2","cid":"x","value":%s}]}`, value)
	case strings.HasSuffix(r.URL.Path, "listSpaces"):
		_, _ = w.Write([]byte(`{"spaces":[]}`))
	case strings.HasSuffix(r.URL.Path, "applyWrites"):
		_, _ = w.Write([]byte(`{}`))
	case strings.HasSuffix(r.URL.Path, "listRecords"):
		_, _ = w.Write([]byte(`{"records":[]}`))
	case strings.HasSuffix(r.URL.Path, "getRecord") && r.URL.Query().Get("collection") != dropbat.FileCollection:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"RecordNotFound"}`))
	case strings.HasSuffix(r.URL.Path, "getRecord"):
		_, _ = fmt.Fprintf(w, `{"cid":"x","value":%s}`, value)
	case strings.HasSuffix(r.URL.Path, "getBlob"):
		_, _ = w.Write([]byte(p.data))
	case r.URL.Path == "/oauth/revoke" && p.refuseRevoke:
		w.WriteHeader(http.StatusBadGateway)
	case r.URL.Path == "/oauth/revoke":
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type dropbatFixture struct {
	pds     *dropbatPDS
	runtime *groupwareAccountsRuntime
	files   filesConfig
	account onboardingbroker.Account
	key     ed25519.PrivateKey
	origin  string
}

const dropbatBroker = "https://spaces.comail.at"

func newDropbatFixture(t *testing.T) *dropbatFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &dropbatFixture{pds: &dropbatPDS{did: testAccountDID, data: "a private plan"}, key: private}
	server := httptest.NewServer(f.pds)
	t.Cleanup(server.Close)
	f.files = *configuredFiles()
	f.files.PerAccount, f.files.ActorDID, f.files.PDSOrigin, f.files.SpaceKey, f.files.ProfileID = true, "", "", "", ""
	f.files.InboxAssertionKeyFile = filepath.Join(dir, "assertion.pub")
	if err := os.WriteFile(f.files.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	f.files.VaultFile, f.files.VaultKeyFile = filepath.Join(dir, "files.vault"), filepath.Join(dir, "files.key")
	f.account = onboardingbroker.Account{DID: testAccountDID, PDSOrigin: "https://owner.example", SpaceKey: "primary"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{f.account})
	if err != nil {
		t.Fatal(err)
	}
	runtime, closeRuntime := newDropbatAccountsRuntime(dropbatBroker, f.files, directory, contactBuildOptions{allowHTTP: true})
	t.Cleanup(closeRuntime)
	// The directory takes only public hosts, so the test host is set here.
	f.origin = server.URL
	build := runtime.build
	runtime.build = func(account onboardingbroker.Account) groupwareRuntime {
		account.PDSOrigin = server.URL
		return build(account)
	}
	f.runtime = runtime
	return f
}

func (f *dropbatFixture) send(t *testing.T, route, body string, mutate func(*fileapi.ActorClaims)) *httptest.ResponseRecorder {
	t.Helper()
	path := dropbatapi.Prefix + route
	digest := sha256.Sum256([]byte(body))
	now := time.Now()
	claims := fileapi.ActorClaims{SpaceURI: dropbat.SpaceURI(testAccountDID), OwnerDID: testAccountDID, Epoch: dropbatapi.Epoch, ProfileID: dropbatProfile(testAccountDID), Method: "POST", RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
		RegisteredClaims: jwt.RegisteredClaims{Issuer: f.files.InboxIssuer, Subject: testAccountDID, Audience: jwt.ClaimStrings{dropbatapi.Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-dropbat-request"}}
	if mutate != nil {
		mutate(&claims)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(f.key)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", dropbatBroker+path, strings.NewReader(body))
	request.RequestURI = path
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	f.runtime.ServeHTTP(response, request)
	return response
}

func (f *dropbatFixture) inventory(t *testing.T) dropbat.Inventory {
	t.Helper()
	response := f.send(t, "inventory", "{}", nil)
	var inventory dropbat.Inventory
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &inventory) != nil {
		t.Fatal("inventory", response.Code, response.Body.String())
	}
	return inventory
}

func (f *dropbatFixture) services(t *testing.T) *dropbatServices {
	t.Helper()
	runtime := f.runtime.handlers[f.account.DID+"\x00"+f.account.PDSOrigin].(*dropbatRuntime)
	services, err := runtime.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return services
}

func (f *dropbatFixture) connect(t *testing.T, id string) {
	t.Helper()
	f.connectWith(t, id, "/oauth/revoke")
}

func (f *dropbatFixture) connectWith(t *testing.T, id, revoke string) {
	t.Helper()
	scopes, err := oauthclient.DropbatScopes(testAccountDID)
	if err != nil {
		t.Fatal(err)
	}
	f.connectAs(t, id, revoke, scopes)
}

func (f *dropbatFixture) connectAs(t *testing.T, id, revoke string, scopes []string) {
	t.Helper()
	services := f.services(t)
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	origin := f.origin
	if revoke != "" {
		revoke = origin + revoke
	}
	if err := services.store.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(testAccountDID), SessionID: id, HostURL: origin, AuthServerURL: origin,
		AuthServerTokenEndpoint: origin + "/oauth/token", AuthServerRevocationEndpoint: revoke, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", Scopes: scopes, DPoPPrivateKeyMultibase: key.Multibase()}); err != nil {
		t.Fatal(err)
	}
	if err := calendarprofile.Promote(t.Context(), services.store, services.profile, id); err != nil {
		t.Fatal(err)
	}
}

func TestDropbatConnectionShowsAndDownloadsPrivateFiles(t *testing.T) {
	f := newDropbatFixture(t)
	if inventory := f.inventory(t); inventory.Connected || len(inventory.Entries) != 0 {
		t.Fatalf("not connected yet: %+v", inventory)
	}
	if response := f.send(t, "download", `{"id":"private:3aaaaaaaaaaa2"}`, nil); response.Code != http.StatusConflict {
		t.Fatal("download without a permission", response.Code)
	}
	response := f.send(t, "authorization", "{}", nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ticket":"`) {
		t.Fatal("authorization", response.Code, response.Body.String())
	}
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16))
	f.connect(t, id)
	inventory := f.inventory(t)
	if !inventory.Connected || len(inventory.Entries) != 1 || inventory.Entries[0].Name != "plan.txt" {
		t.Fatalf("connected: %+v", inventory)
	}
	if response := f.send(t, "download", `{"id":"`+inventory.Entries[0].ID+`"}`, nil); response.Code != http.StatusOK || response.Body.String() != f.pds.data {
		t.Fatal("download", response.Code, response.Body.String())
	}
	for _, request := range f.pds.requests {
		if !strings.HasPrefix(request, "GET ") {
			t.Fatal("reading files wrote to the PDS:", request)
		}
	}
	f.pds.refuseRevoke = true
	if response := f.send(t, "disconnect", "{}", nil); response.Code != http.StatusServiceUnavailable || !f.inventory(t).Connected {
		t.Fatal("an unconfirmed disconnect must be tried again", response.Code)
	}
	f.pds.refuseRevoke = false
	if response := f.send(t, "disconnect", "{}", nil); response.Code != http.StatusOK || f.inventory(t).Connected {
		t.Fatal("disconnect", response.Code)
	}
	if _, err := f.services(t).store.GetSession(t.Context(), syntax.DID(testAccountDID), id); err == nil {
		t.Fatal("disconnect kept the session")
	}
	if response := f.send(t, "disconnect", "{}", nil); response.Code != http.StatusOK {
		t.Fatal("second disconnect", response.Code)
	}
}

func TestDropbatChangesNeedTheirOwnPermission(t *testing.T) {
	f := newDropbatFixture(t)
	const change = `{"id":"private:3aaaaaaaaaaa2","revision":"x"}`
	if response := f.send(t, "delete", change, nil); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "authorization_required") {
		t.Fatal("change without a connection", response.Code)
	}
	read, _ := oauthclient.DropbatScopes(testAccountDID)
	all, _ := oauthclient.DropbatChangeScopes(testAccountDID)
	f.connectAs(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16)), "/oauth/revoke", read)
	if response := f.send(t, "delete", change, nil); response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "read_only") {
		t.Fatal("change with a read-only permission", response.Code, response.Body.String())
	}
	if response := f.send(t, "inventory", `{"changes":true}`, nil); response.Code != 200 || strings.Contains(response.Body.String(), `"changes"`) {
		t.Fatal(response.Body.String())
	}
	f.connectAs(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("e"), 16)), "/oauth/revoke", all)
	services, replaced := f.services(t), base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16))
	for _, refuse := range []bool{true, false} {
		f.pds.refuseRevoke = refuse
		if response := f.send(t, "inventory", `{"changes":true}`, nil); response.Code != 200 || !strings.Contains(response.Body.String(), `"changes":true`) || !strings.Contains(response.Body.String(), `"revision":"x"`) {
			t.Fatal(response.Body.String())
		}
		// The permission before this one ends as soon as the server confirms it.
		ref, err := calendarprofile.Read(t.Context(), services.store, services.profile)
		if _, lost := services.store.GetSession(t.Context(), syntax.DID(testAccountDID), replaced); err != nil || (len(ref.Retained) == 1) != refuse || (lost == nil) != refuse {
			t.Fatal(refuse, ref, err, lost)
		}
	}
	// Inbox builds from before changes do not know the new fields.
	if response := f.send(t, "inventory", `{}`, nil); response.Code != 200 || strings.Contains(response.Body.String(), "changes") || strings.Contains(response.Body.String(), "revision") {
		t.Fatal(response.Body.String())
	}
	f.pds.requests = nil
	if response := f.send(t, "delete", strings.Replace(change, `"x"`, `"older"`, 1), nil); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "conflict") {
		t.Fatal("change of a newer version", response.Code, response.Body.String())
	}
	if response := f.send(t, "delete", change, nil); response.Code != 200 || !strings.Contains(response.Body.String(), `"changed":true`) {
		t.Fatal("delete", response.Code, response.Body.String())
	}
	if last := f.pds.requests[len(f.pds.requests)-1]; last != "POST /xrpc/com.atproto.space.applyWrites" {
		t.Fatal(f.pds.requests)
	}
	if response := f.send(t, "authorization", `{"changes":true}`, nil); response.Code != 200 {
		t.Fatal(response.Code)
	}
}

func TestDropbatEndedPermissionCanBeRenewed(t *testing.T) {
	f := newDropbatFixture(t)
	f.inventory(t)
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16))
	f.connect(t, id)
	f.pds.refuse = true
	if f.inventory(t).Connected {
		t.Fatal("a refused permission still reads as connected")
	}
	if response := f.send(t, "authorization", "{}", nil); response.Code != http.StatusOK {
		t.Fatal("cannot connect again", response.Code)
	}
	if _, err := f.services(t).store.GetSession(t.Context(), syntax.DID(testAccountDID), id); err == nil {
		t.Fatal("the ended session was kept")
	}
}

func TestDropbatDisconnectsWhereTheServerCannotRevoke(t *testing.T) {
	f := newDropbatFixture(t)
	f.inventory(t)
	f.connectWith(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16)), "")
	if !f.inventory(t).Connected {
		t.Fatal("not connected")
	}
	if response := f.send(t, "disconnect", "{}", nil); response.Code != http.StatusOK || f.inventory(t).Connected {
		t.Fatal("disconnect", response.Code)
	}
}

func TestDropbatDisconnectKeepsANewerSignIn(t *testing.T) {
	f := newDropbatFixture(t)
	f.inventory(t)
	f.connect(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("d"), 16)))
	services := f.services(t)
	ref, err := calendarprofile.Read(t.Context(), services.store, services.profile)
	if err != nil {
		t.Fatal(err)
	}
	f.connect(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("e"), 16)))
	if err := calendarprofile.Forget(t.Context(), services.store, services.profile, ref); err != nil || !f.inventory(t).Connected {
		t.Fatal("a sign-in that finished meanwhile was lost", err)
	}
}

func TestDropbatRuntimeKeepsAccountsAndKindsApart(t *testing.T) {
	f := newDropbatFixture(t)
	for name, mutate := range map[string]func(*fileapi.ActorClaims){
		"unknown member": func(c *fileapi.ActorClaims) { c.Subject = "did:plc:cccccccccccccccccccccccc" },
		"files request":  func(c *fileapi.ActorClaims) { c.Audience = jwt.ClaimStrings{fileapi.FilesAudience} },
		"files profile":  func(c *fileapi.ActorClaims) { c.ProfileID = filesAccountConfig(f.files, f.account).ProfileID },
	} {
		if response := f.send(t, "inventory", "{}", mutate); response.Code != http.StatusUnauthorized && response.Code != http.StatusNotFound {
			t.Fatal(name, response.Code)
		}
	}
	if _, err := os.Stat(f.files.VaultFile); !os.IsNotExist(err) || len(f.pds.requests) != 0 {
		t.Fatal("a rejected request opened the vault or reached the PDS")
	}
	// Inbox derives the same profile. Its test has the same pair.
	if dropbatProfile("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa") != "UAC3A0U969-mGhUwn-v5xhaMaiZKd7T5NpmllaUN5P0" {
		t.Fatal("profile contract changed")
	}
	profile := dropbatProfile(testAccountDID)
	for path, want := range map[string]int{
		"/oauth/dropbat/client/" + profile + "/metadata.json":                                            200,
		"/oauth/dropbat/client/" + filesAccountConfig(f.files, f.account).ProfileID + "/metadata.json":   404,
		"/oauth/dropbat/tickets/" + strings.Repeat("a", 43):                                              404,
		"/oauth/dropbat/callback/" + profile + "?error=access_denied&state=AAAAAAAAAAAAAAAAAAAAAA&iss=x": 303,
	} {
		response := httptest.NewRecorder()
		f.runtime.ServeHTTP(response, httptest.NewRequest("GET", dropbatBroker+path, nil))
		if response.Code != want {
			t.Fatal(path, response.Code, want)
		}
		if want == 200 && (!strings.Contains(response.Body.String(), "action=read_self") || !strings.Contains(response.Body.String(), `"token_endpoint_auth_method":"private_key_jwt"`) || strings.Contains(response.Body.String(), "email.atmos")) {
			t.Fatal("metadata", response.Body.String())
		}
	}
	// The files runtime keeps every other path.
	var hits []string
	mark := func(name string) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits = append(hits, name) })
	}
	split := withFilesNeighbors(mark("files"), mark("dropbat"), mark("atdrive"), mark("settings"), mark("atmosphere-mail"))
	for _, path := range []string{"/files/api/v1/inventory", "/files/api/v1/dropbat/inventory", "/oauth/files/tickets/x", "/oauth/dropbat/tickets/x", "/files/api/v1/atdrive/documents", "/oauth/atdrive/tickets/x", "/files/api/v1/settings/read", "/files/api/v1/atmosphere-mail/status"} {
		split.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	if strings.Join(hits, " ") != "files dropbat files dropbat atdrive atdrive settings atmosphere-mail" {
		t.Fatal(hits)
	}
}
