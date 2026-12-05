package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
