package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
)

func TestAccountFilesDoNotInheritUnboundProviderQualification(t *testing.T) {
	configured := *configuredFiles()
	configured.PerAccount = true
	configured.PrivateByteTransportQualified = true
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://unqualified.example", SpaceKey: "primary"}
	if filesAccountConfig(configured, account).PrivateByteTransportQualified {
		t.Fatal("an unqualified PDS inherited the global private-byte gate")
	}
	configured.PrivateByteQualifications = []filesProviderQualification{{Origin: "https://qualified.example", Epoch: configured.Epoch}}
	for _, origin := range []string{"https://unqualified.example", "https://qualified.example.foreign", "https://qualified.example"} {
		account.PDSOrigin = origin
		selected := filesAccountConfig(configured, account)
		if selected.PrivateByteTransportQualified != (origin == "https://qualified.example") {
			t.Fatal("file qualification escaped the exact provider origin")
		}
	}
	configured.PrivateByteQualifications[0].Epoch = "stale-epoch"
	if filesAccountConfig(configured, account).PrivateByteTransportQualified {
		t.Fatal("a different epoch inherited provider qualification")
	}
	configured.PrivateByteQualifications[0].Epoch = configured.Epoch
	configured.PrivateByteTransportQualified = false
	if filesAccountConfig(configured, account).PrivateByteTransportQualified {
		t.Fatal("qualified origin bypassed the disabled global gate")
	}
}

func TestFileBlobWritesNeedTheirOwnProviderSetting(t *testing.T) {
	configured := *configuredFiles()
	configured.PerAccount = true
	configured.PrivateByteTransportQualified = true
	configured.PrivateByteQualifications = []filesProviderQualification{
		{Origin: "https://chunks.example", Epoch: configured.Epoch},
		{Origin: "https://blobs.example", Epoch: configured.Epoch, BlobWrites: true},
	}
	for origin, want := range map[string]bool{"https://chunks.example": false, "https://blobs.example": true, "https://other.example": false} {
		account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: origin, SpaceKey: "primary"}
		if filesAccountConfig(configured, account).blobWrites != want {
			t.Fatal("blob writes escaped the exact provider setting", origin)
		}
		disabled := configured
		disabled.PrivateByteTransportQualified = false
		if filesAccountConfig(disabled, account).blobWrites {
			t.Fatal("blob writes bypassed the private-byte gate", origin)
		}
	}
}

func TestGroupwareAccountsExposeSeparateExactProfilesWithoutOpeningVaults(t *testing.T) {
	_, _, fixtureOptions, calls, _, _ := calendarBuildFixture(t)
	options := contactBuildOptions{network: testIPResolver{}, signingKeys: fixtureOptions.signingKeys, repoKeys: fixtureOptions.repoKeys}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "assertion.pub")
	if err := os.WriteFile(key, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	accounts := []onboardingbroker.Account{
		{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://alice.example", SpaceKey: "primary"},
		{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", PDSOrigin: "https://bob.example", SpaceKey: "primary"},
	}
	directory, err := onboardingbroker.NewAccountDirectory(accounts)
	if err != nil {
		t.Fatal(err)
	}
	contacts := *configuredContacts()
	contacts.PerAccount, contacts.ActorDID, contacts.PDSOrigin, contacts.SpaceKey, contacts.ProfileID, contacts.AddressBookID, contacts.SessionIDFile = true, "", "", "", "", "", ""
	contacts.InboxAssertionKeyFile = key
	contacts.ReturnURL = "https://inbox.comail.at/en/contacts"
	contacts.VaultFile, contacts.VaultKeyFile = filepath.Join(dir, "contacts.vault"), filepath.Join(dir, "contacts.key")
	files := *configuredFiles()
	files.PerAccount, files.ActorDID, files.PDSOrigin, files.SpaceKey, files.ProfileID = true, "", "", "", ""
	files.InboxAssertionKeyFile = key
	files.VaultFile, files.VaultKeyFile = filepath.Join(dir, "files.vault"), filepath.Join(dir, "files.key")
	contactRuntime := newContactsAccountsRuntime("https://spaces.comail.at", contacts, directory, options)
	fileRuntime := newFilesAccountsRuntime("https://spaces.comail.at", files, directory, options)
	defer contactRuntime.Close()
	defer fileRuntime.Close()
	if contactsAccountConfig(contacts, accounts[0]).ProfileID != "62KuNKsnMM29wM0hpvtaddkDiyYXJ6iRc_o8_y9RPPQ" || filesAccountConfig(files, accounts[0]).ProfileID != "asUd0vZPjNNZfWZ76nt6XzxAYhk_-DZnmahrEV0kE7k" {
		t.Fatal("profile contract changed")
	}
	for _, account := range accounts {
		for _, runtime := range []*groupwareAccountsRuntime{contactRuntime, fileRuntime} {
			path := "/oauth/" + runtime.kind + "/client/" + runtime.profile(account) + "/metadata.json"
			response := httptest.NewRecorder()
			runtime.ServeHTTP(response, httptest.NewRequest("GET", "https://spaces.comail.at"+path, nil))
			if response.Code != 200 || !strings.Contains(response.Body.String(), account.DID) {
				t.Fatalf("account metadata: %s %d", runtime.kind, response.Code)
			}
		}
	}
	// A signed request for Alice cannot choose Bob's Space or create a vault.
	selected := filesAccountConfig(files, accounts[0])
	selected.ActorDID = accounts[1].DID
	response := filesRuntimeRequest(t, fileRuntime, private, &selected, "GET", "/files/api/v1/inventory", "")
	if response.Code != 401 {
		t.Fatalf("cross-account profile accepted: %d", response.Code)
	}
	for _, vault := range []string{contacts.VaultFile, files.VaultFile} {
		if _, err := os.Stat(vault); !os.IsNotExist(err) {
			t.Fatal("metadata or rejected assertion opened a vault")
		}
	}
	for _, account := range accounts {
		selected := filesAccountConfig(files, account)
		response := filesRuntimeRequest(t, fileRuntime, private, &selected, "POST", "/files/api/v1/authorization", "{}")
		if response.Code != 200 || !strings.Contains(response.Body.String(), `"ticket":`) {
			t.Fatalf("account file consent: %d %s", response.Code, response.Body.String())
		}
		contact := contactsAccountConfig(contacts, account)
		request := httptest.NewRequest("POST", "https://spaces.comail.at/contacts/api/v1/authorization", strings.NewReader("{}"))
		request.RequestURI = "/contacts/api/v1/authorization"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+contactsToken(t, private, &contact, "POST", request.RequestURI, []byte("{}")))
		result := httptest.NewRecorder()
		contactRuntime.ServeHTTP(result, request)
		if result.Code != 200 || !strings.Contains(result.Body.String(), `"ticket":`) {
			t.Fatalf("account contacts consent: %d %s", result.Code, result.Body.String())
		}
	}
	if calls.Load() != 0 {
		t.Fatal("consent preparation contacted the PDS before browser authorization")
	}
}

func TestInboxContactsReplacementAsksForItsOwnConsent(t *testing.T) {
	_, _, fixture, calls, _, _ := calendarBuildFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const broker = "https://spaces.example"
	moved := onboardingbroker.Account{
		DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", SpaceKey: "primary",
		PDSOrigin: "https://new.example", PreviousPDSOrigin: "https://old.example",
		MailboxReplacementID: "0123456789abcdef0123456789abcdef", ReplaceContacts: true,
	}
	mailOnly := onboardingbroker.Account{
		DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", SpaceKey: "primary",
		PDSOrigin: "https://other-new.example", PreviousPDSOrigin: "https://other-old.example",
		MailboxReplacementID: "123456789abcdef0123456789abcdef0",
	}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{moved, mailOnly})
	if err != nil {
		t.Fatal(err)
	}
	config := *configuredContacts()
	config.InboxAssertionKeyFile = filepath.Join(dir, "assertion.pub")
	if err := os.WriteFile(config.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	config.ReturnURL = "https://inbox.comail.at/en/contacts"
	config.VaultFile, config.VaultKeyFile = filepath.Join(dir, "contacts.vault"), filepath.Join(dir, "contacts.key")
	keys := fixture.signingKeys.(calendarKeys)
	keys.origin = moved.PreviousPDSOrigin
	options := contactBuildOptions{inbox: &inboxLoginRuntime{directory: directory}, network: testIPResolver{}, signingKeys: &keys, repoKeys: &keys}
	runtime := newContactsAccountsRuntime(broker, config, directory, options)
	defer runtime.Close()

	send := func(method, path, body string, binding *contactsConfig) *httptest.ResponseRecorder {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		request := httptest.NewRequest(method, broker+path, reader)
		request.RequestURI = path
		if binding != nil {
			request.Header.Set("Authorization", "Bearer "+contactsToken(t, private, binding, method, path, []byte(body)))
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, request)
		return response
	}

	original := contactsAccountConfig(config, moved.GroupwareAccount())
	profile := sha256.Sum256([]byte("contacts-replacement-v1\x00" + original.ProfileID + "\x00" + moved.MailboxReplacementID))
	recoveryProfile := base64.RawURLEncoding.EncodeToString(profile[:])
	metadataPath := func(profile string) string { return "/oauth/contacts/client/" + profile + "/metadata.json" }
	if response := send(http.MethodGet, metadataPath(recoveryProfile), "", nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), contacts.SpaceType) {
		t.Fatalf("replacement did not offer Contacts consent: %d %s", response.Code, response.Body)
	}
	if response := send(http.MethodGet, metadataPath(original.ProfileID), "", nil); response.Code != http.StatusNotFound {
		t.Fatalf("offered pre-replacement consent for a Contacts replacement profile: %d", response.Code)
	}
	if response := send(http.MethodGet, metadataPath(contactsAccountConfig(config, mailOnly).ProfileID), "", nil); response.Code != http.StatusOK {
		t.Fatalf("mail-only move lost incremental Contacts consent: %d", response.Code)
	}
	if response := send(http.MethodGet, "/contacts/api/v1/book", "", &original); response.Code != http.StatusConflict {
		t.Fatalf("Contacts opened before consent: %d %s", response.Code, response.Body)
	}
	response := send(http.MethodPost, "/contacts/api/v1/authorization", "{}", &original)
	var consent struct {
		Ticket string `json:"ticket"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &consent) != nil || consent.Ticket == "" {
		t.Fatalf("replacement did not issue a Contacts ticket: %d %s", response.Code, response.Body)
	}
	vault, err := authvault.Open(config.VaultFile, config.VaultKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := calendaroauth.TicketOwner(t.Context(), vault, "calendar", consent.Ticket, time.Now()); err == nil {
		t.Error("a Contacts ticket was accepted in the Calendar namespace")
	}
	_ = vault.Close()
	for _, path := range []string{"/oauth/contacts/tickets/" + consent.Ticket, "/oauth/contacts/callback/" + recoveryProfile} {
		if response := send(http.MethodGet, path, "", nil); response.Code != http.StatusServiceUnavailable {
			t.Fatalf("consent proceeded after the account moved again: %d", response.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("Contacts contacted a PDS before verifying the approved server")
	}
	if selected := runtime.accountForResource(mailOnly); selected.PDSOrigin != mailOnly.PreviousPDSOrigin || selected.ReplaceContacts {
		t.Fatal("a mail-only move changed Contacts")
	}
}

func TestOnlyBlobProvidersOfferTheUploadPermission(t *testing.T) {
	configured := configuredFiles()
	configured.PerAccount = true
	configured.PrivateByteTransportQualified = true
	configured.PrivateByteQualifications = []filesProviderQualification{
		{Origin: "https://chunks.example", Epoch: configured.Epoch},
		{Origin: "https://stale.example", Epoch: "stale-epoch", BlobWrites: true},
		{Origin: "https://blobs.example", Epoch: configured.Epoch, BlobWrites: true},
	}
	if got := fileBlobOrigins(configured); len(got) != 1 || got[0] != "https://blobs.example" {
		t.Fatal("wrong providers offer file uploads", got)
	}
	configured.PrivateByteTransportQualified = false
	if fileBlobOrigins(configured) != nil || fileBlobOrigins(nil) != nil {
		t.Fatal("file uploads bypassed the private-byte gate")
	}
}

func TestFilesCleanupReportConfig(t *testing.T) {
	configured := configuredFiles()
	configured.CleanupLedgerFile = "/var/lib/comail/files-cleanup.db"
	if validateFilesConfig(config{AuthorityEnabled: true, Files: configured}) == nil {
		t.Fatal("cleanup report accepted one fixed account")
	}
	configured.PerAccount = true
	configured.ActorDID, configured.PDSOrigin, configured.SpaceKey, configured.ProfileID = "", "", "", ""
	if err := validateFilesConfig(config{AuthorityEnabled: true, Files: configured}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"relative.db", configured.VaultFile} {
		configured.CleanupLedgerFile = path
		if validateFilesConfig(config{AuthorityEnabled: true, Files: configured}) == nil {
			t.Fatal("cleanup report accepted ledger path", path)
		}
	}
}

func TestFilesCleanupLogNamesOnlyTotals(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	report := logFilesCleanup()
	report(fileauthority.CleanupReport{}, nil)
	for range 3 {
		report(fileauthority.CleanupReport{Due: 1, DueBytes: 2, Waiting: 3, WaitingBytes: 4}, nil)
	}
	for range 3 {
		report(fileauthority.CleanupReport{}, errors.New("did:plc:private"))
	}
	if got := output.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, "nothing deleted: due=1 due_bytes=2 waiting=3 waiting_bytes=4") || strings.Contains(got, "did:") {
		t.Fatal("wrong cleanup log", got)
	}
}
