package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestMobileLoginUsesSelectedCalendarAndOneManagerForFlaggedAccount(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "mail.vault"), filepath.Join(dir, "mail.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	cfg := config{AuthorityEnabled: true, BrokerOrigin: "https://inbox.example", Calendar: &calendarConfig{Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarPinnedEpoch, VaultFile: filepath.Join(dir, "calendar.vault"), VaultKeyFile: filepath.Join(dir, "calendar.key")}}
	for _, invalid := range []string{"true", "*", account.DID + "," + account.DID, account.DID + ",", " " + account.DID} {
		if _, err := newMobileLoginRuntime(cfg, invalid, vault); err == nil {
			t.Fatal("invalid mobile flag accepted")
		}
	}
	mobile, err := newMobileLoginRuntime(cfg, account.DID, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer mobile.Close()
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	mobile.attachCalendar(directory, []onboardingbroker.Account{account}, nil)
	oauthConfig := oauthclient.Config{DID: account.DID, Origin: account.PDSOrigin, SpaceKey: account.SpaceKey, ClientID: "https://inbox.example/oauth/client/opaque/steady.json", CallbackURL: "https://inbox.example/oauth/steady/callback", Resolver: testIPResolver{}}
	manager, err := mobile.manager(context.Background(), account, oauthConfig)
	if err != nil {
		t.Fatal(err)
	}
	if oauthclient.ValidateMobileLoginGrant(strings.Fields(manager.ClientMetadata().Scope), account.DID, "mail", "primary", "email.atmos.calendarPrototype") != nil {
		t.Fatal("login did not include selected legacy calendar")
	}
	again, err := mobile.manager(context.Background(), account, oauthConfig)
	if err != nil || again != manager {
		t.Fatal("mail and calendar got independent refresh managers")
	}
	selected, err := mobile.calendar.accountConfig(t.Context(), account)
	if err != nil {
		t.Fatal(err)
	}
	if _, owned, err := mobile.acquireCalendar(t.Context(), selected); !owned || err == nil {
		t.Fatal("calendar without ready combined session was accepted")
	}
	other := account
	other.DID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	if manager, err := mobile.manager(t.Context(), other, oauthConfig); err != nil || manager != nil {
		t.Fatal("unflagged account got combined grant")
	}
	targetVault, err := mobile.calendar.openVault()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := calendarprofile.ResolveTarget(t.Context(), targetVault, calendarprofile.CalendarAccount{DID: account.DID, Origin: account.PDSOrigin}, true)
	if err != nil || ns != "email.atmos.calendarPrototype" {
		t.Fatal("combined login changed an established target")
	}
}

func TestMobileLoginFlagIsDefaultOffAndRequiresAccountCalendars(t *testing.T) {
	if runtime, err := newMobileLoginRuntime(config{}, "", nil); err != nil || runtime != nil {
		t.Fatal("mobile not default off")
	}
	for _, value := range []string{"true", "*", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"} {
		if _, err := newMobileLoginRuntime(config{}, value, nil); err == nil {
			t.Fatal("enabled mobile accepted missing service configuration")
		}
	}
}
