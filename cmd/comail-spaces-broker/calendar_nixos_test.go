package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNixCalendarBrokerConfiguration(t *testing.T) {
	path := os.Getenv("COMAIL_CALENDAR_MODULE_TEST_FILE")
	if path == "" {
		t.Skip("run the Nix module evaluation before this integration test")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Launcher             string            `json:"launcher"`
		FilesJSON            json.RawMessage   `json:"filesJson"`
		ContactsJSON         json.RawMessage   `json:"contactsJson"`
		Passed               bool              `json:"passed"`
		VaultManagedJSON     json.RawMessage   `json:"vaultManagedJson"`
		OwnerLegacyJSON      json.RawMessage   `json:"ownerLegacyJson"`
		MembershipLegacyJSON json.RawMessage   `json:"membershipLegacyJson"`
		EnabledJSON          json.RawMessage   `json:"json"`
		DisabledJSON         json.RawMessage   `json:"disabledJson"`
		AccountJSON          json.RawMessage   `json:"accountJson"`
		InboxLoginJSON       json.RawMessage   `json:"inboxLoginJson"`
		PermanentJSON        json.RawMessage   `json:"permanentJson"`
		InvalidPermanentJSON json.RawMessage   `json:"invalidPermanentJson"`
		WriterJSON           json.RawMessage   `json:"writerJson"`
		PersonalJSON         json.RawMessage   `json:"personalJson"`
		SourcesJSON          json.RawMessage   `json:"sourcesJson"`
		InvalidJSON          []json.RawMessage `json:"invalidPersonalJson"`
	}
	if err := json.Unmarshal(data, &result); err != nil || !result.Passed {
		t.Fatalf("Nix module evaluation did not pass: %v", err)
	}
	for _, version := range []string{"v1.2.3", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb", "v01.2.3"} {
		t.Run(version, func(t *testing.T) {
			root := t.TempDir()
			release := filepath.Join("releases", version)
			dist := filepath.Join(release, "dist")
			if err := os.MkdirAll(filepath.Join(root, dist, "bin"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, release, ".complete"), nil, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, dist, "bin", "comail-spaces-broker"), []byte("#!/bin/sh\nprintenv COMAIL_RELEASE_IDENTITY\n"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dist, filepath.Join(root, "current")); err != nil {
				t.Fatal(err)
			}
			command := exec.Command("bash", "-c", result.Launcher)
			command.Dir = root
			output, err := command.CombinedOutput()
			if version == "v01.2.3" {
				if err == nil {
					t.Fatal("launcher accepted an invalid version")
				}
			} else if err != nil || string(output) != version+"\n" {
				t.Fatalf("launcher output %q: %v", output, err)
			}
		})
	}
	for name, content := range map[string]json.RawMessage{
		"files": result.FilesJSON, "contacts": result.ContactsJSON, "enabled": result.EnabledJSON, "disabled": result.DisabledJSON, "writers": result.WriterJSON,
		"personal": result.PersonalJSON, "sources": result.SourcesJSON,
		"accounts": result.AccountJSON, "permanent": result.PermanentJSON,
		"inbox":         result.InboxLoginJSON,
		"vault-managed": result.VaultManagedJSON, "owner-legacy": result.OwnerLegacyJSON, "membership-legacy": result.MembershipLegacyJSON,
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "broker.json")
			if err := os.WriteFile(file, content, 0600); err != nil {
				t.Fatal(err)
			}
			configured, err := loadConfig(file)
			if err != nil {
				t.Fatal(err)
			}
			if configured.InboxLoginEnabled != (name == "inbox") {
				t.Fatal("combined Inbox consent changed during broker config loading")
			}
			if (configured.Files != nil) != (name == "files" || name == "inbox") {
				t.Fatal("files enablement changed during broker config loading")
			}
			if configured.Files != nil && configured.Files.PrivateByteTransportQualified {
				t.Fatal("Nix enabled file privacy without qualification")
			}
			if (configured.Contacts != nil) != (name == "contacts" || name == "files" || name == "inbox") {
				t.Fatal("contacts enablement changed during broker config loading")
			}
			if configured.Contacts != nil && (configured.Contacts.ReturnURL == "" || configured.Contacts.SessionIDFile != "") {
				t.Fatal("browser contacts became a provisioned session")
			}
			if (configured.Calendar != nil) != (name != "disabled") {
				t.Fatal("calendar enablement changed during broker config loading")
			}
			if configured.Calendar != nil && configured.Calendar.TimestampedWrites != (name == "writers") {
				t.Fatal("timestamp writer opt-in changed during broker config loading")
			}
			if configured.Calendar != nil {
				if configured.Calendar.PerAccount != (name == "accounts" || name == "permanent" || name == "inbox") || configured.Calendar.PermanentNames != (name == "permanent") {
					t.Fatal("account namespace selection changed during broker config loading")
				}
				if (name == "vault-managed" || name == "membership-legacy") && configured.Calendar.OwnerSessionIDFile != "" {
					t.Fatal("absent owner reference became a legacy path")
				}
				if (name == "vault-managed" || name == "owner-legacy") && configured.Calendar.MembershipSessionIDFile != "" {
					t.Fatal("absent membership reference became a legacy path")
				}
				personal := configured.Calendar.Personal
				if (personal != nil) != (name == "personal" || name == "sources") {
					t.Fatal("personal configuration changed during broker config loading")
				}
				if personal != nil && ((personal.OwnerSourcesProfileID != "" && personal.MemberSourcesProfileID != "") != (name == "sources")) {
					t.Fatal("source profile opt-in changed during broker config loading")
				}
			}
		})
	}
	file := filepath.Join(t.TempDir(), "fixed-permanent.json")
	if err := os.WriteFile(file, result.InvalidPermanentJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(file); err == nil {
		t.Fatal("runtime accepted permanent account names for a fixed calendar")
	}
	if len(result.InvalidJSON) != 7 {
		t.Fatal("missing rendered invalid personal configuration cases")
	}
	for _, content := range result.InvalidJSON {
		file := filepath.Join(t.TempDir(), "invalid-broker.json")
		if err := os.WriteFile(file, content, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(file); err == nil {
			t.Fatal("runtime accepted a half-paired or reused personal profile")
		}
	}
}
