package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type mailboxReplacementResolver func(context.Context, syntax.DID, bool) (string, error)

func (f mailboxReplacementResolver) ResolveSpaceHost(ctx context.Context, did syntax.DID, refresh bool) (string, error) {
	return f(ctx, did, refresh)
}

func TestMailboxReplacementChecksTheExactOldAdmissionAndCurrentPDS(t *testing.T) {
	approved := mailboxReplacement{
		DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", SpaceKey: "primary", OldOrigin: "https://old.example",
		NewOrigin: "https://new.example", ID: "0123456789abcdef0123456789abcdef",
	}
	old := onboardingbroker.Admission{
		Account:            onboardingbroker.Account{DID: approved.DID, SpaceKey: approved.SpaceKey, PDSOrigin: approved.OldOrigin},
		SteadyMetadataPath: "/oauth/client/previous/steady.json", ProvisioningMetadataPath: "/oauth/client/previous/provision.json",
	}
	resolve := func(origin string) mailboxReplacementResolver {
		return func(_ context.Context, did syntax.DID, refresh bool) (string, error) {
			if did.String() != approved.DID || !refresh {
				t.Fatalf("resolved %q with force refresh %t", did, refresh)
			}
			return origin, nil
		}
	}
	cfg := config{AuthorityEnabled: true, InboxLoginEnabled: true, MailboxReplacements: []mailboxReplacement{approved}}
	replacements, err := mailboxReplacementAdmissions(cfg, []onboardingbroker.Admission{old})
	if err != nil || len(replacements) != 1 {
		t.Fatalf("valid replacement: %v, %v", replacements, err)
	}
	next := replacements[approved.DID]
	if next.Account.DID != old.Account.DID || next.Account.SpaceKey != old.Account.SpaceKey || next.Account.PDSOrigin != approved.NewOrigin ||
		next.Account.GroupwareAccount() != old.Account || next.SteadyMetadataPath == old.SteadyMetadataPath || next.ProvisioningMetadataPath == old.ProvisioningMetadataPath {
		t.Fatalf("replacement did not preserve the old groupware account: %+v", next)
	}

	if err := verifyMailboxReplacementPDS(t.Context(), next.Account, resolve(approved.NewOrigin)); err != nil {
		t.Fatalf("verify replacement: %v", err)
	}
	if err := verifyMailboxReplacementPDS(t.Context(), next.Account, resolve(approved.OldOrigin)); err == nil {
		t.Fatal("accepted a new server absent from the DID document")
	}
	bad := old
	bad.Account.SpaceKey = "other"
	if _, err := mailboxReplacementAdmissions(cfg, []onboardingbroker.Admission{bad}); err == nil {
		t.Fatal("accepted a replacement for the wrong old Space")
	}
	bad = old
	bad.Provider.ProviderID = "pinned"
	if _, err := mailboxReplacementAdmissions(cfg, []onboardingbroker.Admission{bad}); err == nil {
		t.Fatal("accepted a replacement for a pinned admission")
	}
}

func TestMailboxReplacementBrokerStartsWithOldGroupwareAndNewMail(t *testing.T) {
	const relayToken = "synthetic-relay-token-with-at-least-32-bytes"
	const authorityToken = "synthetic-authority-token-with-at-least-32-bytes"
	old := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", SpaceKey: "primary", PDSOrigin: "https://pds-old.example"}
	other := onboardingbroker.Account{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", SpaceKey: "primary", PDSOrigin: "https://pds-other.example"}
	replacement := mailboxReplacement{ID: "0123456789abcdef0123456789abcdef", DID: old.DID, OldOrigin: old.PDSOrigin, NewOrigin: "https://pds-new.example", SpaceKey: old.SpaceKey}
	var reads atomic.Int32
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.URL.Path != "/"+old.DID {
			t.Errorf("unexpected DID lookup %s", r.URL.Path)
		}
		http.Error(w, "synthetic directory outage", http.StatusServiceUnavailable)
	}))
	defer plc.Close()
	resolver, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	admissions := []onboardingbroker.Admission{
		{Account: old, ProvisioningMetadataPath: "/oauth/client/first-old/provision.json", SteadyMetadataPath: "/oauth/client/first-old/steady.json"},
		{Account: other, ProvisioningMetadataPath: "/oauth/client/second-old/provision.json", SteadyMetadataPath: "/oauth/client/second-old/steady.json"},
	}
	registry, err := onboardingbroker.OpenAdmissionRegistry(t.Context(), vault, admissions)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://spaces.example/webmail/login",
		ProofTimeoutSeconds: 5, AuthorityEnabled: true, InboxLoginEnabled: true,
		MailboxReplacements: []mailboxReplacement{replacement},
	}
	for restart := 0; restart < 2; restart++ {
		inbox := &inboxLoginRuntime{vault: vault, grants: map[string]inboxLoginGrant{}}
		broker, _, count, err := configureDurableAuthorityWithOptions(t.Context(), cfg, relayToken, authorityToken, vault, resolver,
			durableAuthorityOptions{inbox: inbox, network: testIPResolver{}})
		if err != nil || count != len(admissions) {
			t.Fatalf("start broker with replacement: count=%d, %v", count, err)
		}
		active, found := broker.AccountDirectory().Resolve(old.DID, "")
		if !found || active.PDSOrigin != replacement.NewOrigin || active.GroupwareAccount() != old {
			t.Fatalf("mail and groupware targets were not separated: %+v", active)
		}
		if selected, ok := broker.AccountDirectory().Resolve(other.DID, ""); !ok || selected != other {
			t.Fatalf("unrelated member changed: %+v", selected)
		}
		if inbox.grants[old.DID].account != old {
			t.Fatal("groupware grant no longer uses the saved PDS")
		}
		for _, path := range []string{admissions[0].SteadyMetadataPath, "/oauth/client/" + replacement.ID + "/steady.json"} {
			req := httptest.NewRequest(http.MethodGet, cfg.BrokerOrigin+path, nil)
			response := httptest.NewRecorder()
			broker.ServeHTTP(response, req)
			var metadata struct{ Scope string }
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &metadata) != nil ||
				oauthclient.ValidateMailboxLoginGrant(strings.Fields(metadata.Scope), old.DID, old.SpaceKey) != nil {
				t.Fatalf("mail authorization metadata failed for %s: %d", path, response.Code)
			}
		}
		start := func(origin string) *httptest.ResponseRecorder {
			payload, _ := json.Marshal(map[string]any{
				"version": 2, "did": old.DID, "pdsOrigin": origin,
				"loginChallenge": strings.Repeat("A", 43),
			})
			req := httptest.NewRequest(http.MethodPost, cfg.BrokerOrigin+"/v1/onboarding/start", strings.NewReader(string(payload)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+relayToken)
			response := httptest.NewRecorder()
			broker.ServeHTTP(response, req)
			return response
		}
		if response := start(old.PDSOrigin); response.Code != http.StatusForbidden {
			t.Fatalf("old PDS could still start mailbox consent: %d", response.Code)
		}
		entry := start(replacement.NewOrigin)
		var flow struct{ AuthorizationURL string }
		if entry.Code != http.StatusOK || json.Unmarshal(entry.Body.Bytes(), &flow) != nil ||
			!strings.HasPrefix(flow.AuthorizationURL, cfg.BrokerOrigin+"/onboarding/") {
			t.Fatal("broker did not create a browser entry for the replacement")
		}
		browser := httptest.NewRecorder()
		broker.ServeHTTP(browser, httptest.NewRequest(http.MethodGet, flow.AuthorizationURL, nil))
		if browser.Code != http.StatusBadGateway || browser.Header().Get("Location") != "" {
			t.Fatalf("mailbox consent bypassed an unavailable DID directory: %d", browser.Code)
		}
	}
	if reads.Load() != 2 {
		t.Fatalf("DID checks belonged to the two consent attempts, got %d", reads.Load())
	}
	after, err := registry.Snapshot(t.Context())
	if err != nil || len(after) != 2 || after[0] != admissions[0] || after[1] != admissions[1] {
		t.Fatalf("replacement changed saved admissions: %+v, %v", after, err)
	}
}
