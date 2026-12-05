package main

import (
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

func configuredFiles() *filesConfig {
	return &filesConfig{Enabled: true, Epoch: officialspaces.FilePersonalPinnedEpoch, ActorDID: testAccountDID, PDSOrigin: "https://owner.example", SpaceKey: "private", ProfileID: opaqueContactsID('f'), InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: "/run/credentials/files-key", ReturnURL: "https://comail.at/en/files", VaultFile: "/var/lib/comail/files.vault", VaultKeyFile: "/var/lib/comail/files.key"}
}

func TestFilesConfigurationDefaultsOffAndIsolatesAllCredentials(t *testing.T) {
	for _, mode := range []string{"valid", "epoch", "missing return", "contacts key", "calendar vault", "mail bearer", "shared vault", "missing key"} {
		t.Run(mode, func(t *testing.T) {
			c := validTestConfig()
			c.Files = configuredFiles()
			c.Contacts = configuredContacts()
			switch mode {
			case "epoch":
				c.Files.Epoch = "spaces-alpha-20261012-file-personal-record-chunks-prototype-v1"
			case "missing return":
				c.Files.ReturnURL = ""
			case "contacts key":
				c.Files.InboxAssertionKeyFile = c.Contacts.InboxAssertionKeyFile
			case "calendar vault":
				c.Calendar = configuredCalendar()
				c.Files.VaultFile = c.Calendar.VaultFile
			case "mail bearer":
				c.Files.InboxAssertionKeyFile = c.RelayTokenFile
			case "shared vault":
				c.Files.VaultKeyFile = c.Files.VaultFile
			case "missing key":
				c.Files.InboxAssertionKeyFile = ""
			}
			if (validateConfig(c) == nil) != (mode == "valid") {
				t.Fatal("incorrect files configuration decision", mode)
			}
		})
	}
	c := validTestConfig()
	if c.Files != nil || validateConfig(c) != nil {
		t.Fatal("files enabled by default")
	}
}

func TestGroupwareAccountConfigUsesAdmittedAccountsWithoutFixedIdentities(t *testing.T) {
	c := validTestConfig()
	c.AuthorityEnabled = true
	c.AuthorityTokenFile = "/run/credentials/authority"
	c.Contacts = configuredContacts()
	c.Contacts.PerAccount = true
	c.Contacts.ReturnURL = "https://inbox.comail.at/en/contacts"
	c.Contacts.ActorDID, c.Contacts.PDSOrigin, c.Contacts.SpaceKey, c.Contacts.ProfileID, c.Contacts.AddressBookID, c.Contacts.SessionIDFile = "", "", "", "", "", ""
	c.Files = configuredFiles()
	c.Files.PerAccount = true
	c.Files.ActorDID, c.Files.PDSOrigin, c.Files.SpaceKey, c.Files.ProfileID = "", "", "", ""
	if err := validateContactsConfig(c); err != nil {
		t.Fatal(err)
	}
	if err := validateFilesConfig(c); err != nil {
		t.Fatal(err)
	}
	c.Files.PrivateByteTransportQualified = true
	if validateFilesConfig(c) == nil {
		t.Fatal("per-account activation accepted no qualified provider binding")
	}
	for _, origins := range [][]string{{"https://qualified.example"}, {"https://qualified.example/"}, {"https://qualified.example", "https://qualified.example"}, {"http://qualified.example"}} {
		c.Files.PrivateByteQualifications = nil
		for _, origin := range origins {
			c.Files.PrivateByteQualifications = append(c.Files.PrivateByteQualifications, filesProviderQualification{Origin: origin, Epoch: c.Files.Epoch})
		}
		if (validateFilesConfig(c) == nil) != (len(origins) == 1 && origins[0] == "https://qualified.example") {
			t.Fatal("incorrect qualified provider origin decision", origins)
		}
	}
	c.Files.PrivateByteQualifications = []filesProviderQualification{{Origin: "https://qualified.example", Epoch: "stale-epoch"}}
	if validateFilesConfig(c) == nil {
		t.Fatal("accepted qualification from a different provider epoch")
	}
	c.Files.PrivateByteQualifications[0].Epoch = c.Files.Epoch
	c.Files.ActorDID = testAccountDID
	if validateFilesConfig(c) == nil {
		t.Fatal("account files accepted a fixed actor")
	}
	c.Files.ActorDID = ""
	c.AuthorityEnabled = false
	if validateContactsConfig(c) == nil || validateFilesConfig(c) == nil {
		t.Fatal("account resources accepted without the admitted Spaces directory")
	}
}

func TestFilesConsentAuthenticatesBeforeVaultAndKeepsPrivacyGate(t *testing.T) {
	base, _, options, calls, _, _ := calendarBuildFixture(t)
	for _, qualified := range []bool{false, true} {
		t.Run(map[bool]string{false: "unqualified", true: "qualified"}[qualified], func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			c := configuredFiles()
			c.PrivateByteTransportQualified = qualified
			c.PDSOrigin = base.OwnerPDSOrigin
			c.VaultFile = filepath.Join(dir, "files.vault")
			c.VaultKeyFile = filepath.Join(dir, "files.key")
			c.InboxAssertionKeyFile = filepath.Join(dir, "assertion.pub")
			if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
				t.Fatal(err)
			}
			runtime := newFilesRuntime("https://spaces.comail.at", c, contactBuildOptions{allowHTTP: options.allowHTTP, signingKeys: options.signingKeys, repoKeys: options.repoKeys})
			defer runtime.Close()
			req := httptest.NewRequest("POST", "https://spaces.comail.at/files/api/v1/authorization", strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer invalid")
			denied := httptest.NewRecorder()
			runtime.ServeHTTP(denied, req)
			if denied.Code != 401 {
				t.Fatal("invalid assertion accepted", denied.Code)
			}
			if _, err := os.Stat(c.VaultFile); !os.IsNotExist(err) {
				t.Fatal("invalid assertion opened vault")
			}
			start := filesRuntimeRequest(t, runtime, private, c, "POST", "/files/api/v1/authorization", `{}`)
			if start.Code != 200 || !strings.Contains(start.Body.String(), `"ticket":`) {
				t.Fatal("consent not issued", start.Code, start.Body.String())
			}
			inventory := filesRuntimeRequest(t, runtime, private, c, "GET", "/files/api/v1/inventory", "")
			wantStatus, wantError := http.StatusNotImplemented, `"provider_unsupported"`
			if qualified {
				wantStatus, wantError = http.StatusConflict, `"authorization_required"`
			}
			if inventory.Code != wantStatus || !strings.Contains(inventory.Body.String(), wantError) {
				t.Fatal("incorrect privacy or consent gate", inventory.Code, inventory.Body.String())
			}
			if calls.Load() != 0 {
				t.Fatal("consent or missing grant contacted provider")
			}
		})
	}
}

func filesRuntimeRequest(t *testing.T, h http.Handler, key ed25519.PrivateKey, c *filesConfig, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	digest := sha256.Sum256([]byte(body))
	now := time.Now()
	claims := fileapi.ActorClaims{SpaceURI: "at://" + c.ActorDID + "/space/email.atmos.filePersonal/" + c.SpaceKey, OwnerDID: c.ActorDID, Epoch: c.Epoch, ProfileID: c.ProfileID, Method: method, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: c.InboxIssuer, Subject: c.ActorDID, Audience: jwt.ClaimStrings{fileapi.FilesAudience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-files-request-001"}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, "https://spaces.comail.at"+path, strings.NewReader(body))
	req.RequestURI = path
	req.Header.Set("Authorization", "Bearer "+token)
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
