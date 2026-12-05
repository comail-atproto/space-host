package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func configuredPersonalCalendar() *calendarConfig {
	c := configuredCalendar()
	c.Personal = &calendarPersonalConfig{Epoch: officialspaces.CalendarPersonalPinnedEpoch, SpaceKey: "private", OwnerProfileID: opaqueCalendarID('d'), MemberProfileID: opaqueCalendarID('e')}
	return c
}

func TestPersonalCalendarConfigPinsSeparateEncryptedActorProfiles(t *testing.T) {
	c := validTestConfig()
	c.Calendar = configuredPersonalCalendar()
	if err := validateConfig(c); err != nil {
		t.Fatal("exact personal calendar configuration rejected", err)
	}
	for n, mutate := range []func(*calendarConfig){
		func(c *calendarConfig) { c.Personal.Epoch = c.Epoch },
		func(c *calendarConfig) { c.Personal.SpaceKey = "*" },
		func(c *calendarConfig) { c.Personal.SpaceKey = strings.Repeat("x", 512) },
		func(c *calendarConfig) { c.Personal.OwnerProfileID = c.OwnerProfileID },
		func(c *calendarConfig) { c.Personal.MemberProfileID = c.MembershipProfileID },
		func(c *calendarConfig) { c.Personal.MemberProfileID = c.Personal.OwnerProfileID },
		func(c *calendarConfig) { c.Personal.MemberProfileID = "" },
	} {
		c.Calendar = configuredPersonalCalendar()
		mutate(c.Calendar)
		if err := validateConfig(c); err == nil {
			t.Fatal("unsafe personal calendar configuration accepted", n)
		}
	}
}

func TestPersonalSourcePreferenceProfilesAreSeparateAndPaired(t *testing.T) {
	base := configuredPersonalCalendar()
	base.Personal.OwnerSourcesProfileID = opaqueCalendarID('f')
	base.Personal.MemberSourcesProfileID = opaqueCalendarID('g')
	if err := validateCalendarConfig(config{Calendar: base}); err != nil {
		t.Fatal("distinct source profiles rejected", err)
	}
	for _, mutate := range []func(*calendarConfig){
		func(c *calendarConfig) { c.Personal.MemberSourcesProfileID = "" },
		func(c *calendarConfig) { c.Personal.OwnerSourcesProfileID = c.Personal.OwnerProfileID },
		func(c *calendarConfig) { c.Personal.MemberSourcesProfileID = c.Personal.OwnerSourcesProfileID },
	} {
		invalid := *base
		copyPersonal := *base.Personal
		invalid.Personal = &copyPersonal
		mutate(&invalid)
		if err := validateCalendarConfig(config{Calendar: &invalid}); err == nil {
			t.Fatal("invalid source OAuth profile binding accepted")
		}
	}
}

func TestPersonalCalendarMetadataUsesExactActorAndExistingCallbackFlow(t *testing.T) {
	c := configuredPersonalCalendar()
	builds := 0
	runtime := newCalendarRuntime("https://spaces.comail.at", c, nil, func(context.Context, string) (http.Handler, func(), error) {
		builds++
		return nil, nil, nil
	})
	for _, owner := range []bool{true, false} {
		cfg := calendarPersonalOAuthConfig("https://spaces.comail.at", *c, owner)
		request := httptest.NewRequest("GET", cfg.ClientID, nil)
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, request)
		var metadata oauth.ClientMetadata
		if response.Code != http.StatusOK || builds != 0 || json.Unmarshal(response.Body.Bytes(), &metadata) != nil || metadata.ClientID != cfg.ClientID || len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != cfg.CallbackURL || oauthclient.ValidateCalendarPersonalGrant(strings.Fields(metadata.Scope), cfg.DID, "private") != nil {
			t.Fatal("personal OAuth metadata escaped fixed actor/profile", response.Code)
		}
		if !runtime.knownPath(strings.TrimPrefix(cfg.CallbackURL, "https://spaces.comail.at")) {
			t.Fatal("exact personal callback not recognized")
		}
	}
	plain := newCalendarRuntime("https://spaces.comail.at", configuredCalendar(), nil, nil)
	for path := range calendarOAuthMetadata("https://spaces.comail.at", *c) {
		if strings.Contains(path, c.Personal.OwnerProfileID) || strings.Contains(path, c.Personal.MemberProfileID) {
			if plain.knownPath(path) {
				t.Fatal("unconfigured private profile served metadata")
			}
		}
	}
	if runtime.knownPath("/oauth/calendar/owner/callback/"+c.Personal.MemberProfileID) || runtime.knownPath("/oauth/calendar/callback/"+c.Personal.OwnerProfileID) {
		t.Fatal("personal callback accepted the wrong fixed path")
	}
}

func TestPersonalSourcePreferenceMetadataUsesSeparateExactActorProfiles(t *testing.T) {
	c := configuredPersonalCalendar()
	c.Personal.OwnerSourcesProfileID = opaqueCalendarID('f')
	c.Personal.MemberSourcesProfileID = opaqueCalendarID('g')
	metadata := calendarOAuthMetadata("https://spaces.comail.at", *c)
	for _, owner := range []bool{true, false} {
		cfg := calendarPersonalSourcesOAuthConfig("https://spaces.comail.at", *c, owner)
		encoded := metadata[strings.TrimPrefix(cfg.ClientID, "https://spaces.comail.at")]
		var client oauth.ClientMetadata
		if len(encoded) == 0 || json.Unmarshal(encoded, &client) != nil || client.ClientID != cfg.ClientID || len(client.RedirectURIs) != 1 || client.RedirectURIs[0] != cfg.CallbackURL || oauthclient.ValidateCalendarPersonalSourcesGrant(strings.Fields(client.Scope), cfg.DID, "private") != nil {
			t.Fatal("source metadata did not use its separate exact actor grant")
		}
	}
}

func TestPersonalCalendarSessionPrevalidationPreservesOtherProfileGrants(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	c := configuredPersonalCalendar()
	id := "AAAAAAAAAAAAAAAAAAAAAA"
	for _, actor := range []string{c.OwnerDID, c.MemberDID} {
		origin := c.OwnerPDSOrigin
		if actor == c.MemberDID {
			origin = c.MemberPDSOrigin
		}
		exact, _ := oauthclient.CalendarPersonalScopes(actor, "private")
		shared, _ := oauthclient.CalendarScopes(c.OwnerDID, c.SpaceKey, actor == c.OwnerDID)
		for _, mode := range []string{"exact", "shared", "foreign-host", "other-key"} {
			data := oauth.ClientSessionData{AccountDID: syntax.DID(actor), SessionID: id, HostURL: origin, Scopes: exact, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh"}
			if mode == "shared" {
				data.Scopes = shared
			}
			if mode == "foreign-host" {
				data.HostURL = "https://foreign.example"
			}
			if mode == "other-key" {
				data.Scopes, _ = oauthclient.CalendarPersonalScopes(actor, "other")
			}
			if err := vault.SaveSession(t.Context(), data); err != nil {
				t.Fatal(err)
			}
			err := validateCalendarPersonalSession(t.Context(), vault, actor, origin, "private", id)
			if (err == nil) != (mode == "exact") {
				t.Fatal("personal reference grant validation mismatch", actor, mode, err)
			}
			retained, err := vault.GetSession(t.Context(), syntax.DID(actor), id)
			if err != nil || retained.AccessToken != "synthetic-access" || retained.RefreshToken != "synthetic-refresh" {
				t.Fatal("prevalidation revoked or deleted another encrypted profile", err)
			}
		}
	}
}

func TestPersonalAuthorizationStarterRejectsOtherActorAndProfileBeforeTicket(t *testing.T) {
	c := configuredPersonalCalendar()
	starter := calendarAuthorizationStarter{config: *c}
	for _, tc := range []struct {
		actor   calendarapi.Actor
		profile string
	}{
		{calendarapi.Actor{DID: c.MemberDID, ProfileID: c.MemberProfileID}, "owner-personal"},
		{calendarapi.Actor{DID: c.OwnerDID, ProfileID: c.OwnerProfileID, Owner: true}, "member-personal"},
		{calendarapi.Actor{DID: c.OwnerDID, ProfileID: c.MemberProfileID, Owner: true}, "owner-personal"},
		{calendarapi.Actor{DID: c.MemberDID, ProfileID: c.MemberProfileID, Owner: true}, "member-personal"},
	} {
		if _, err := starter.StartAuthorization(t.Context(), tc.actor, tc.profile, "request-private-000001"); err != calendarapi.ErrAccess {
			t.Fatal("private authorization crossed the signed actor profile", err)
		}
	}
}

func TestPersonalBrokerChecksSharedAccessGrantAndFreshACLWithRealManagers(t *testing.T) {
	c, vault, options, _, _, _ := calendarBuildFixture(t)
	c.Personal = configuredPersonalCalendar().Personal
	foreign, deniedShared, calls := false, false, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("DPoP-Nonce", "synthetic-personal-acl-nonce")
		if r.Method != "GET" || r.Header.Get("DPoP") == "" || r.Header.Get("Authorization") != "DPoP synthetic-personal-access" {
			t.Fatal("personal inspection did not use its own authenticated read lane")
		}
		space := r.URL.Query().Get("space")
		if space != "at:space/"+c.OwnerDID+"/email.atmos.calendarPersonalPrototype/private" && space != "at:space/"+c.MemberDID+"/email.atmos.calendarPersonalPrototype/private" {
			t.Fatal("personal inspection escaped configured actor Spaces")
		}
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.getSpace":
			json.NewEncoder(w).Encode(map[string]any{"uri": space, "policy": map[string]string{"$type": "com.atproto.memberspace.policy"}})
		case "/xrpc/com.atproto.memberspace.listMembers":
			if r.URL.Query().Get("limit") != "100" {
				t.Fatal("private ACL inspection was not bounded")
			}
			if foreign {
				w.Write([]byte(`{"members":[{"did":"did:plc:cccccccccccccccccccccccc","read":true,"write":true}]}`))
			} else {
				w.Write([]byte(`{"members":[]}`))
			}
		default:
			t.Fatal("private grant reached a mutation or unrelated endpoint", r.URL.Path)
		}
	}))
	defer server.Close()
	c.OwnerPDSOrigin, c.MemberPDSOrigin = server.URL, server.URL
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{"owner-personal": "AAAAAAAAAAAAAAAAAAAAAA", "member-personal": "AQEBAQEBAQEBAQEBAQEBAQ"}
	for name, state := range states {
		actor := c.OwnerDID
		if name == "member-personal" {
			actor = c.MemberDID
		}
		scopes, _ := oauthclient.CalendarPersonalScopes(actor, "private")
		if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(actor), SessionID: state, HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", AccessToken: "synthetic-personal-access", RefreshToken: "synthetic-personal-refresh", Scopes: scopes, DPoPPrivateKeyMultibase: key.Multibase()}); err != nil {
			t.Fatal(err)
		}
	}
	sharedChecks := 0
	auth, err := buildCalendarPersonalAuthorization("https://spaces.comail.at", c, vault, options, func(_ context.Context, actor calendarapi.Actor) error {
		sharedChecks++
		if actor.Owner && (actor.DID != c.OwnerDID || actor.ProfileID != c.OwnerProfileID) || !actor.Owner && (actor.DID != c.MemberDID || actor.ProfileID != c.MemberProfileID) {
			t.Fatal("private validation substituted shared actor authorization")
		}
		if deniedShared {
			return calendarapi.ErrAccess
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, state := range states {
		before := calls
		if err := auth.Validate(t.Context(), name, state); err != nil || calls != before+2 {
			t.Fatal("private profile did not inspect fresh ACL with exact grant", name, err, calls)
		}
	}
	foreign = true
	before := calls
	if err := auth.Validate(t.Context(), "owner-personal", states["owner-personal"]); err != calendarapi.ErrAccess || calls != before+2 {
		t.Fatal("private profile accepted later foreign ACL entry", err)
	}
	deniedShared = true
	before = calls
	if err := auth.Validate(t.Context(), "member-personal", states["member-personal"]); err != calendarapi.ErrAccess || calls != before {
		t.Fatal("private provider reached after shared membership denial", err)
	}
	deniedShared = false
	data, err := vault.GetSession(t.Context(), syntax.DID(c.OwnerDID), states["owner-personal"])
	if err != nil {
		t.Fatal(err)
	}
	data.Scopes, _ = oauthclient.CalendarScopes(c.OwnerDID, c.SpaceKey, true)
	if err := vault.SaveSession(t.Context(), *data); err != nil {
		t.Fatal(err)
	}
	if err := auth.Validate(t.Context(), "owner-personal", states["owner-personal"]); err != calendarapi.ErrAccess || calls != before {
		t.Fatal("swapped shared grant reached provider or revocation", err)
	}
	if _, err := vault.GetSession(t.Context(), syntax.DID(c.OwnerDID), states["owner-personal"]); err != nil || sharedChecks != 5 {
		t.Fatal("swapped shared grant was deleted or shared checks omitted", err, sharedChecks)
	}
}

func TestCalendarSourcesPreserveReauthorizationBeforeDelegationExchange(t *testing.T) {
	target := officialspaces.Target{Origin: "https://owner.example", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.calendarPersonalPrototype/private", Epoch: officialspaces.CalendarPersonalPinnedEpoch}
	source := &calendarOwnerSource{target: target, acquire: func(context.Context) (calendarOwnerSession, error) {
		return nil, oauthclient.ErrReauthorizationRequired
	}, exchange: func(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		err := source.WithDelegation(ctx, func(string) error {
			t.Fatal("unconsented private grant reached delegation exchange")
			return nil
		})
		return nil, err
	}}
	if _, err := source.AcquireReader(t.Context(), target); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatal("private reader erased reauthorization requirement", err)
	}
	if _, err := source.AcquireWriter(t.Context(), target); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatal("private writer erased reauthorization requirement", err)
	}
}
