package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/writebudget"
)

const testMemberDID = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"

const testSteadySpaceScope = "space:email.atmos.mailbox?authority=did:plc:rfwhywgeym2ek7ioeyxkvsn6&skey=primary" +
	"&collection=email.atmos.folderOperation" +
	"&collection=email.atmos.folderRevision" +
	"&collection=email.atmos.message" +
	"&collection=email.atmos.messageStateOperation" +
	"&collection=email.atmos.messageStateRevision" +
	"&action=read&action=create"

const testProvisioningSpaceScope = "space:email.atmos.mailbox?authority=did:plc:rfwhywgeym2ek7ioeyxkvsn6&skey=primary" +
	"&collection=email.atmos.folderOperation" +
	"&collection=email.atmos.folderRevision" +
	"&collection=email.atmos.message" +
	"&collection=email.atmos.messageStateOperation" +
	"&collection=email.atmos.messageStateRevision" +
	"&action=read&manage=create"

func expandedMailboxScope(legacy string) string {
	return strings.Replace(legacy, "&action=", "&collection=email.atmos.submissionIntent&collection=email.atmos.submissionAttempt&collection=email.atmos.submissionResult&collection=email.atmos.imapIdentity&action=", 1)
}

func TestMailboxScopesAreExactAndAppendOnly(t *testing.T) {
	scopes, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"atproto", "blob:message/rfc822", expandedMailboxScope(testSteadySpaceScope)}
	if !reflect.DeepEqual(scopes, want) {
		t.Fatalf("scopes = %#v, want %#v", scopes, want)
	}
}

func TestSessionDoerCloseClearsResumedSecretMaterial(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := &oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "steady-session",
		AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
		DPoPPrivateKeyMultibase: "synthetic-private-key",
		DPoPAuthServerNonce:     "synthetic-auth-nonce", DPoPHostNonce: "synthetic-host-nonce",
	}
	session := &oauth.ClientSession{
		Data: data, DPoPPrivateKey: key,
		PersistSessionCallback: func(context.Context, *oauth.ClientSessionData) {},
	}
	doer := &SessionDoer{session: session}
	doer.Close()
	doer.Close()
	if doer.session != nil || data.AccessToken != "" || data.RefreshToken != "" ||
		data.DPoPPrivateKeyMultibase != "" || data.DPoPAuthServerNonce != "" || data.DPoPHostNonce != "" ||
		session.DPoPPrivateKey != nil || session.PersistSessionCallback != nil {
		t.Fatalf("resumed session secret material survived close: doer=%#v data=%#v", doer, data)
	}
}

func TestProvisioningScopesAreSeparateAndCreateOnly(t *testing.T) {
	scopes, err := ProvisioningScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"atproto",
		expandedMailboxScope(testProvisioningSpaceScope),
	}
	if !reflect.DeepEqual(scopes, want) {
		t.Fatalf("scopes = %#v, want %#v", scopes, want)
	}
	if err := ValidateProvisioningGrant([]string{want[1], want[0]}, testMemberDID, "primary"); err != nil {
		t.Fatalf("exact provisioning grant rejected: %v", err)
	}
}

func TestValidateProvisioningGrantRejectsSteadyOrWidenedGrant(t *testing.T) {
	provisioning, err := ProvisioningScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		scopes []string
	}{
		{name: "steady grant reused", scopes: []string{"atproto", "blob:message/rfc822", testSteadySpaceScope}},
		{name: "blob write", scopes: append(append([]string{}, provisioning...), "blob:message/rfc822")},
		{name: "narrow self read", scopes: replaceScope(provisioning, "action=read", "action=read_self")},
		{name: "record create", scopes: replaceScope(provisioning, "action=read", "action=read&action=create")},
		{name: "manage update", scopes: replaceScope(provisioning, "manage=create", "manage=create&manage=update")},
		{name: "wildcard authority", scopes: replaceScope(provisioning, "authority="+testMemberDID, "authority=*")},
		{name: "wildcard key", scopes: replaceScope(provisioning, "skey=primary", "skey=*")},
		{name: "other key", scopes: replaceScope(provisioning, "skey=primary", "skey=secondary")},
		{name: "missing collection", scopes: replaceScope(provisioning, "&collection=email.atmos.folderRevision", "")},
		{name: "foreign collection", scopes: replaceScope(provisioning, "collection=email.atmos.message", "collection=app.example.message")},
		{name: "collection wildcard", scopes: replaceScope(provisioning, "collection=email.atmos.message", "collection=*")},
		{name: "duplicate collection", scopes: replaceScope(provisioning, "&action=read", "&collection=email.atmos.message&action=read")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateProvisioningGrant(test.scopes, testMemberDID, "primary"); err == nil {
				t.Fatal("expected provisioning least-privilege validation error")
			}
		})
	}
}

func TestValidateProvisioningGrantCountErrorDescribesOnlyRedactedShape(t *testing.T) {
	granted := []string{"atproto", testProvisioningSpaceScope, "transition:generic"}
	err := ValidateProvisioningGrant(granted, testMemberDID, "primary")
	if err == nil {
		t.Fatal("expected provisioning scope-count error")
	}
	message := err.Error()
	for _, want := range []string{"got 3", "atproto=1", "space=1", "blob=0", "other=1"} {
		if !strings.Contains(message, want) {
			t.Fatalf("error %q omitted redacted shape %q", message, want)
		}
	}
	for _, secretOrIdentity := range []string{testMemberDID, "primary", "transition:generic"} {
		if strings.Contains(message, secretOrIdentity) {
			t.Fatalf("error %q exposed %q", message, secretOrIdentity)
		}
	}
}

func TestMailboxScopesRejectInvalidExactTargets(t *testing.T) {
	tests := []struct {
		name string
		did  string
		skey string
	}{
		{name: "missing did", skey: "primary"},
		{name: "self authority", did: "self", skey: "primary"},
		{name: "wildcard authority", did: "*", skey: "primary"},
		{name: "missing key", did: testMemberDID},
		{name: "wildcard key", did: testMemberDID, skey: "*"},
		{name: "separator injection", did: testMemberDID, skey: "primary&action=delete"},
		{name: "escaped injection", did: testMemberDID, skey: "primary%26action%3Ddelete"},
		{name: "dot key", did: testMemberDID, skey: "."},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := MailboxScopes(test.did, test.skey); err == nil {
				t.Fatal("expected target validation error")
			}
		})
	}
}

func TestValidateSteadyGrantUsesCapabilitySemantics(t *testing.T) {
	granted := []string{
		"blob:message/rfc822",
		"space:email.atmos.mailbox?action=create&action=read" +
			"&collection=email.atmos.messageStateRevision" +
			"&collection=email.atmos.folderOperation" +
			"&collection=email.atmos.message" +
			"&collection=email.atmos.folderRevision" +
			"&collection=email.atmos.messageStateOperation" +
			"&skey=primary&authority=did:plc:rfwhywgeym2ek7ioeyxkvsn6",
		"atproto",
	}
	if err := ValidateSteadyGrant(granted, testMemberDID, "primary"); err != nil {
		t.Fatalf("semantically exact grant rejected: %v", err)
	}
}

func TestSubmissionCollectionsRequireExpandedExactGrantButKeepLegacyMailUsable(t *testing.T) {
	current, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if !SubmissionCollectionsGranted(current, testMemberDID, "primary") {
		t.Fatal("new mailbox grant omitted submission collections")
	}
	login, err := MailboxLoginScopes(testMemberDID, "primary")
	if err != nil || !SubmissionCollectionsGranted(login, testMemberDID, "primary") {
		t.Fatalf("new mailbox login grant did not enable submissions: %v", err)
	}
	legacy := append([]string(nil), current...)
	var grant string
	for _, scope := range legacy {
		if strings.HasPrefix(scope, "space:") {
			grant = scope
		}
	}
	for _, collection := range []string{mailbox.SubmissionIntentCollection, mailbox.SubmissionAttemptCollection, mailbox.SubmissionResultCollection, mailbox.IMAPIdentityCollection} {
		grant = strings.ReplaceAll(grant, "&collection="+collection, "")
	}
	for index, scope := range legacy {
		if strings.HasPrefix(scope, "space:") {
			legacy[index] = grant
		}
	}
	if err := ValidateSteadyGrant(legacy, testMemberDID, "primary"); err != nil {
		t.Fatalf("old exact mailbox grant lost access: %v", err)
	}
	if SubmissionCollectionsGranted(legacy, testMemberDID, "primary") {
		t.Fatal("old grant enabled durable submissions before reauthorization")
	}
	widened := append([]string(nil), current...)
	for index, scope := range widened {
		if strings.HasPrefix(scope, "space:") {
			widened[index] = strings.Replace(scope, "&action=read&action=create", "&action=read&action=create&collection=app.bsky.feed.post", 1)
		}
	}
	if SubmissionCollectionsGranted(widened, testMemberDID, "primary") {
		t.Fatal("grant with an unrelated collection enabled durable submissions")
	}
}

func TestSessionDoerSubmissionCapabilityFollowsItsCurrentGrant(t *testing.T) {
	legacy := &SessionDoer{session: &oauth.ClientSession{Data: &oauth.ClientSessionData{Scopes: []string{"atproto", "blob:message/rfc822", testSteadySpaceScope}}}, did: testMemberDID, spaceKey: "primary"}
	if legacy.SubmissionCollectionsGranted() {
		t.Fatal("legacy session grant enabled submissions")
	}
	current, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	updated := &SessionDoer{session: &oauth.ClientSession{Data: &oauth.ClientSessionData{Scopes: current}}, did: testMemberDID, spaceKey: "primary"}
	if !updated.SubmissionCollectionsGranted() {
		t.Fatal("expanded session grant did not enable submissions")
	}
}

func TestValidateSteadyGrantRejectsMissingOrWidenedCapabilities(t *testing.T) {
	base := []string{"atproto", "blob:message/rfc822", testSteadySpaceScope}
	tests := []struct {
		name   string
		scopes []string
	}{
		{name: "missing base scope", scopes: base[1:]},
		{name: "extra scope", scopes: append(append([]string{}, base...), "transition:generic")},
		{name: "wildcard key", scopes: replaceScope(base, "skey=primary", "skey=*")},
		{name: "self authority", scopes: replaceScope(base, "authority="+testMemberDID, "authority=self")},
		{name: "other authority", scopes: replaceScope(base, testMemberDID, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")},
		{name: "other key", scopes: replaceScope(base, "skey=primary", "skey=secondary")},
		{name: "collection wildcard", scopes: replaceScope(base, "collection=email.atmos.message", "collection=*")},
		{name: "legacy collection", scopes: replaceScope(base, "collection=email.atmos.folderRevision", "collection=email.atmos.folder")},
		{name: "missing collection", scopes: replaceScope(base, "&collection=email.atmos.folderRevision", "")},
		{name: "update action", scopes: replaceScope(base, "&action=create", "&action=create&action=update")},
		{name: "management grant", scopes: replaceScope(base, "&action=create", "&action=create&manage=create")},
		{name: "read self", scopes: replaceScope(base, "action=read", "action=read_self")},
		{name: "unknown parameter", scopes: replaceScope(base, "&action=read", "&unknown=value&action=read")},
		{name: "duplicate authority", scopes: replaceScope(base, "&skey=primary", "&authority="+testMemberDID+"&skey=primary")},
		{name: "encoded injection", scopes: replaceScope(base, "skey=primary", "skey=primary%26manage%3Dcreate")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateSteadyGrant(test.scopes, testMemberDID, "primary"); err == nil {
				t.Fatal("expected least-privilege validation error")
			}
		})
	}
}

func replaceScope(scopes []string, old, replacement string) []string {
	result := append([]string(nil), scopes...)
	result[len(result)-1] = strings.Replace(result[len(result)-1], old, replacement, 1)
	return result
}

func TestSessionDoerRefreshesAndPersistsExactGrantAfterDPoPNonceChallenge(t *testing.T) {
	resourceRequests := 0
	tokenRequests := 0
	var scopes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/xrpc/com.atproto.space.getDelegationToken":
			resourceRequests++
			if request.Header.Get("DPoP") == "" {
				t.Error("resource request omitted DPoP proof")
			}
			body, err := io.ReadAll(request.Body)
			if err != nil || string(body) != `{"aud":"did:web:space.example"}` {
				t.Errorf("resource request body = %q, err = %v", body, err)
			}
			switch resourceRequests {
			case 1:
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				w.Header().Set("DPoP-Nonce", "first-host-nonce")
				w.WriteHeader(http.StatusUnauthorized)
			case 2:
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
				w.Header().Set("DPoP-Nonce", "second-host-nonce")
				w.WriteHeader(http.StatusUnauthorized)
			case 3:
				if request.Header.Get("Authorization") != "DPoP refreshed-access" {
					t.Errorf("third resource authorization = %q", request.Header.Get("Authorization"))
				}
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				w.Header().Set("DPoP-Nonce", "third-host-nonce")
				w.WriteHeader(http.StatusUnauthorized)
			case 4:
				if request.Header.Get("Authorization") != "DPoP refreshed-access" {
					t.Errorf("fourth resource authorization = %q", request.Header.Get("Authorization"))
				}
				w.Header().Set("DPoP-Nonce", "next-host-nonce")
				w.WriteHeader(http.StatusOK)
			default:
				t.Errorf("unexpected resource request %d", resourceRequests)
				w.WriteHeader(http.StatusInternalServerError)
			}
		case "/oauth/token":
			tokenRequests++
			if request.Method != http.MethodPost || request.Header.Get("DPoP") == "" {
				t.Error("token refresh omitted POST or DPoP proof")
			}
			if err := request.ParseForm(); err != nil {
				t.Error(err)
			}
			if request.Form.Get("grant_type") != "refresh_token" || request.Form.Get("refresh_token") != "must-not-refresh" {
				t.Errorf("refresh form = %#v", request.Form)
			}
			if tokenRequests == 1 {
				w.Header().Set("DPoP-Nonce", "fresh-auth-nonce")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "use_dpop_nonce"})
				return
			}
			w.Header().Set("DPoP-Nonce", "next-auth-nonce")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub": testMemberDID, "scope": strings.Join(scopes, " "),
				"token_type": "DPoP", "access_token": "refreshed-access", "refresh_token": "refreshed-refresh",
			})
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()

	doer, session := newTestSessionDoer(t, server.URL)
	scopes = append([]string(nil), session.Data.Scopes...)
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
	session.Config = &config
	session.Client = server.Client()
	session.Data.SessionID = "steady-session"
	session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
	session.Data.DPoPAuthServerNonce = "stale-auth-nonce"
	var persisted []oauth.ClientSessionData
	doer.persist = func(_ context.Context, updated oauth.ClientSessionData) error {
		persisted = append(persisted, updated)
		return nil
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		server.URL+"/xrpc/com.atproto.space.getDelegationToken", strings.NewReader(`{"aud":"did:web:space.example"}`))
	if err != nil {
		t.Fatal(err)
	}
	response, err := doer.Do(context.Background(), request, "com.atproto.space.getDelegationToken")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || resourceRequests != 4 || tokenRequests != 2 {
		t.Fatalf("status=%d resource_requests=%d token_requests=%d", response.StatusCode, resourceRequests, tokenRequests)
	}
	if session.Data.AccessToken != "refreshed-access" || session.Data.RefreshToken != "refreshed-refresh" ||
		session.Data.DPoPAuthServerNonce != "next-auth-nonce" || session.Data.DPoPHostNonce != "next-host-nonce" ||
		len(persisted) != 5 || persisted[2].RefreshToken != "refreshed-refresh" ||
		persisted[4].DPoPHostNonce != "next-host-nonce" {
		t.Fatalf("refresh was not durably applied: data=%#v persisted=%#v", session.Data, persisted)
	}
}

func TestSessionDoerRejectsInvalidRefreshedGrantBeforePersistence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]string, []string)
	}{
		{name: "wrong subject", mutate: func(response map[string]string, _ []string) {
			response["sub"] = "did:plc:wrongsubject"
		}},
		{name: "widened scope", mutate: func(response map[string]string, scopes []string) {
			response["scope"] = strings.Join(append(append([]string(nil), scopes...), "transition:generic"), " ")
		}},
		{name: "missing scope", mutate: func(response map[string]string, scopes []string) {
			response["scope"] = strings.Join(scopes[:len(scopes)-1], " ")
		}},
		{name: "missing token type", mutate: func(response map[string]string, _ []string) {
			delete(response, "token_type")
		}},
		{name: "bearer token type", mutate: func(response map[string]string, _ []string) {
			response["token_type"] = "Bearer"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var response map[string]string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("DPoP-Nonce", "fresh-auth-nonce")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()

			doer, session := newTestSessionDoer(t, server.URL)
			scopes := append([]string(nil), session.Data.Scopes...)
			config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
			session.Config = &config
			session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
			response = map[string]string{
				"sub": testMemberDID, "scope": strings.Join(scopes, " "),
				"token_type": "DPoP", "access_token": "refreshed-access", "refresh_token": "refreshed-refresh",
			}
			test.mutate(response, scopes)
			persisted := 0
			doer.persist = func(context.Context, oauth.ClientSessionData) error {
				persisted++
				return nil
			}
			if err := doer.refreshSteadySession(t.Context()); !errors.Is(err, repository.ErrUnauthorized) {
				t.Fatalf("error = %v, want repository.ErrUnauthorized", err)
			}
			if persisted != 0 || session.Data.AccessToken != "opaque-access" || session.Data.RefreshToken != "must-not-refresh" {
				t.Fatalf("invalid refresh mutated session: persisted=%d data=%#v", persisted, session.Data)
			}
		})
	}
}

func TestSessionDoerRetainsRefreshTokenWhenProviderDoesNotRotateIt(t *testing.T) {
	var response map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("DPoP-Nonce", "fresh-auth-nonce")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	doer, session := newTestSessionDoer(t, server.URL)
	scopes := append([]string(nil), session.Data.Scopes...)
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
	session.Config = &config
	session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
	response = map[string]string{
		"sub": testMemberDID, "scope": strings.Join(scopes, " "),
		"token_type": "dPoP", "access_token": "refreshed-access",
	}
	var saved oauth.ClientSessionData
	doer.persist = func(_ context.Context, updated oauth.ClientSessionData) error {
		saved = updated
		return nil
	}
	if err := doer.refreshSteadySession(t.Context()); err != nil {
		t.Fatal(err)
	}
	if session.Data.RefreshToken != "must-not-refresh" || saved.RefreshToken != "must-not-refresh" {
		t.Fatalf("existing refresh token was not retained: data=%#v saved=%#v", session.Data, saved)
	}
}

func TestSessionDoerKeepsRotatedTokensWhenPersistenceFails(t *testing.T) {
	var response map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("DPoP-Nonce", "fresh-auth-nonce")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	doer, session := newTestSessionDoer(t, server.URL)
	scopes := append([]string(nil), session.Data.Scopes...)
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
	session.Config = &config
	session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
	response = map[string]string{
		"sub": testMemberDID, "scope": strings.Join(scopes, " "),
		"token_type": "DPoP", "access_token": "refreshed-access", "refresh_token": "refreshed-refresh",
	}
	doer.persist = func(context.Context, oauth.ClientSessionData) error {
		return errors.New("synthetic encrypted-store failure")
	}
	// The server no longer takes the old token, so the new one must not be lost.
	var replaced string
	var kept oauth.ClientSessionData
	doer.keepUnsaved = func(old string, data oauth.ClientSessionData) { replaced, kept = old, data }
	if err := doer.refreshSteadySession(t.Context()); err != nil {
		t.Fatal(err)
	}
	if replaced != "must-not-refresh" || kept.RefreshToken != "refreshed-refresh" ||
		session.Data.AccessToken != "refreshed-access" || session.Data.RefreshToken != "refreshed-refresh" {
		t.Fatal("the refreshed tokens were dropped after a failed save")
	}
}

func TestSessionDoerRejectsForeignHostOverrideBeforeAuthorization(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	doer, _ := newTestSessionDoer(t, server.URL)
	request, err := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "foreign.example"
	if _, err := doer.Do(context.Background(), request, "com.atproto.space.listRecords"); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("host override error = %v", err)
	}
	if requests != 0 {
		t.Fatalf("authorized requests = %d", requests)
	}
}

func TestSessionDoerRejectsEndpointPathDriftBeforeAuthorization(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	doer, _ := newTestSessionDoer(t, server.URL)
	request, err := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := doer.Do(context.Background(), request, "com.atproto.space.getDelegationToken"); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("endpoint drift error = %v", err)
	}
	if requests != 0 {
		t.Fatalf("authorized requests = %d", requests)
	}
}

func TestSessionDoerRetriesOneFreshProofForNewDPoPNonce(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requests++
		if request.Header.Get("Authorization") != "DPoP opaque-access" || request.Header.Get("DPoP") == "" {
			t.Error("request omitted OAuth DPoP headers")
		}
		if requests == 1 {
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.Header().Set("DPoP-Nonce", "fresh-test-nonce")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// The profile permits a server to reuse its current nonce across
		// multiple responses; only a repeated nonce challenge is a loop.
		w.Header().Set("DPoP-Nonce", "fresh-test-nonce")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	doer, session := newTestSessionDoer(t, server.URL)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/xrpc/com.atproto.space.getDelegationToken", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := doer.Do(context.Background(), request, "com.atproto.space.getDelegationToken")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || requests != 2 {
		t.Fatalf("status = %d, requests = %d", response.StatusCode, requests)
	}
	if session.Data.DPoPHostNonce != "fresh-test-nonce" {
		t.Fatalf("persisted nonce = %q", session.Data.DPoPHostNonce)
	}
}

func TestSessionDoerRejectsInvalidResourceDPoPNonce(t *testing.T) {
	tests := []struct {
		name   string
		nonces []string
	}{
		{name: "missing"},
		{name: "multiple", nonces: []string{"first", "second"}},
		{name: "invalid character", nonces: []string{"invalid nonce"}},
		{name: "oversized", nonces: []string{strings.Repeat("n", maxDPoPNonceBytes+1)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for _, nonce := range test.nonces {
					w.Header().Add("DPoP-Nonce", nonce)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			doer, _ := newTestSessionDoer(t, server.URL)
			request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.getDelegationToken", nil)
			if _, err := doer.Do(t.Context(), request, "com.atproto.space.getDelegationToken"); err == nil ||
				!strings.Contains(err.Error(), "DPoP nonce") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestSessionDoerDoesNotApplyHostNonceWhenPersistenceFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("DPoP-Nonce", "unpersisted-host-nonce")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	doer, session := newTestSessionDoer(t, server.URL)
	doer.persist = func(context.Context, oauth.ClientSessionData) error {
		return errors.New("synthetic encrypted-store failure")
	}
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.getDelegationToken", nil)
	if _, err := doer.Do(t.Context(), request, "com.atproto.space.getDelegationToken"); err == nil ||
		!strings.Contains(err.Error(), "persist PDS DPoP nonce") {
		t.Fatalf("persistence error = %v", err)
	}
	if session.Data.DPoPHostNonce != "" {
		t.Fatalf("unpersisted nonce mutated session: %q", session.Data.DPoPHostNonce)
	}
}

func TestRejectedSessionIsRevokedAndDeleted(t *testing.T) {
	revocations := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		revocations++
		if request.Method != http.MethodPost || request.URL.Path != "/oauth/revoke" || request.Header.Get("DPoP") == "" {
			t.Error("revocation request omitted its exact endpoint or DPoP proof")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	privateKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{
		AccountDID:                   syntax.DID(testMemberDID),
		SessionID:                    "rejected-session",
		AuthServerURL:                server.URL,
		AuthServerRevocationEndpoint: server.URL + "/oauth/revoke",
		Scopes:                       scopes,
		AccessToken:                  "synthetic-access",
		RefreshToken:                 "synthetic-refresh",
		DPoPPrivateKeyMultibase:      privateKey.Multibase(),
	}
	store := &testAuthStore{session: data}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
	app := oauth.NewClientApp(&config, store)
	app.Client = server.Client()
	manager := &Manager{app: app}
	rejection := errors.New("synthetic grant rejection")

	got := manager.rejectSession(context.Background(), data.AccountDID, data.SessionID, nil, rejection)
	if !errors.Is(got, rejection) {
		t.Fatalf("error = %v, want rejection cause", got)
	}
	if revocations != 2 {
		t.Fatalf("revocations = %d, want access and refresh token revocation", revocations)
	}
	if !store.deleted {
		t.Fatal("rejected OAuth session remained in local storage")
	}
}

func TestSteadySessionRevokeConfirmsBothTokensBeforeLocalDeletion(t *testing.T) {
	revocations := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		revocations++
		if request.Method != http.MethodPost || request.URL.Path != "/oauth/revoke" || request.Header.Get("DPoP") == "" {
			t.Error("revocation request omitted its exact endpoint or DPoP proof")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	manager, store := newSteadyRevokeTestManager(t, server)
	if err := manager.RevokeAndDelete(context.Background(), "steady-session"); err != nil {
		t.Fatal(err)
	}
	if revocations != 2 {
		t.Fatalf("revocations = %d, want access and refresh token revocation", revocations)
	}
	if !store.deleted {
		t.Fatal("confirmed revoked session remained in local storage")
	}
	assertReturnedSessionSecretsCleared(t, store)
}

func TestManagerAcquireDoerSerializesResumeUntilClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	manager, _ := newSteadyRevokeTestManager(t, server)
	first, err := manager.AcquireDoer(t.Context(), "steady-session")
	if err != nil {
		t.Fatal(err)
	}

	acquired := make(chan *SessionDoer, 1)
	errs := make(chan error, 1)
	go func() {
		second, acquireErr := manager.AcquireDoer(context.Background(), "steady-session")
		if acquireErr != nil {
			errs <- acquireErr
			return
		}
		acquired <- second
	}()
	select {
	case <-acquired:
		t.Fatal("same manager resumed a second session before close")
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(50 * time.Millisecond):
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := manager.AcquireDoer(canceled, "steady-session"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled acquisition error = %v", err)
	}
	first.Close()
	select {
	case second := <-acquired:
		second.Close()
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("second session was not resumed after close")
	}
}

func TestSteadySessionRevokeRetainsEncryptedSessionWhenRemoteRevocationFails(t *testing.T) {
	revocations := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		revocations++
		if revocations == 1 {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	manager, store := newSteadyRevokeTestManager(t, server)
	err := manager.RevokeAndDelete(context.Background(), "steady-session")
	if err == nil || !strings.Contains(err.Error(), "retained for retry") {
		t.Fatalf("revocation error = %v", err)
	}
	if revocations != 2 {
		t.Fatalf("revocations = %d, want both remote attempts", revocations)
	}
	if store.deleted {
		t.Fatal("session was deleted before remote revocation was confirmed")
	}
	assertReturnedSessionSecretsCleared(t, store)
}

func TestSteadySessionRevokeValidationFailuresHaveNoSideEffects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Manager, *testAuthStore)
	}{
		{name: "wrong origin", mutate: func(_ *Manager, store *testAuthStore) {
			store.session.HostURL = "https://wrong.example"
		}},
		{name: "wrong space grant", mutate: func(manager *Manager, _ *testAuthStore) {
			manager.spaceKey = "secondary"
		}},
		{name: "widened grant", mutate: func(_ *Manager, store *testAuthStore) {
			store.session.Scopes = append(store.session.Scopes, "transition:generic")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			revocations := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				revocations++
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			manager, store := newSteadyRevokeTestManager(t, server)
			test.mutate(manager, store)
			if err := manager.RevokeAndDelete(context.Background(), "steady-session"); err == nil {
				t.Fatal("expected exact-session validation error")
			}
			if revocations != 0 {
				t.Fatalf("validation failure attempted %d remote revocations", revocations)
			}
			if store.deleted {
				t.Fatal("validation failure deleted the encrypted retry handle")
			}
			assertReturnedSessionSecretsCleared(t, store)
		})
	}
}

func TestSteadySessionRevokeRetainsSessionWithoutRevocationEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("missing endpoint attempted a remote request")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	manager, store := newSteadyRevokeTestManager(t, server)
	store.session.AuthServerRevocationEndpoint = ""
	if err := manager.RevokeAndDelete(context.Background(), "steady-session"); err == nil || !strings.Contains(err.Error(), "retained for retry") {
		t.Fatalf("missing-endpoint error = %v", err)
	}
	if store.deleted {
		t.Fatal("missing endpoint deleted the encrypted retry handle")
	}
	assertReturnedSessionSecretsCleared(t, store)
}

func TestSteadySessionRevokeReportsLocalDeletionFailureAfterRemoteConfirmation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	manager, store := newSteadyRevokeTestManager(t, server)
	store.deleteErr = errors.New("synthetic delete failure")
	err := manager.RevokeAndDelete(context.Background(), "steady-session")
	if err == nil || !strings.Contains(err.Error(), "remote OAuth revocation confirmed") {
		t.Fatalf("deletion error = %v", err)
	}
	if store.deleted {
		t.Fatal("failed local deletion was reported as deleted")
	}
	assertReturnedSessionSecretsCleared(t, store)
}

func newSteadyRevokeTestManager(t *testing.T, server *httptest.Server) (*Manager, *testAuthStore) {
	t.Helper()
	privateKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "steady-session", HostURL: server.URL,
		AuthServerURL: server.URL, AuthServerRevocationEndpoint: server.URL + "/oauth/revoke",
		Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
		DPoPPrivateKeyMultibase: privateKey.Multibase(),
	}
	return newStoredSessionTestManager(t, server, data, grantSteady)
}

func newStoredSessionTestManager(t *testing.T, server *httptest.Server, data oauth.ClientSessionData, profile grantProfile) (*Manager, *testAuthStore) {
	t.Helper()
	store := &testAuthStore{session: data}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", data.Scopes)
	app := oauth.NewClientApp(&config, store)
	app.Client = server.Client()
	client, origin, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	return &Manager{
		app: app, did: syntax.DID(testMemberDID), origin: origin, spaceKey: "primary",
		client: client, profile: profile, allowHTTP: true,
	}, store
}

func TestProvisioningSessionDoerAcceptsOnlyProvisioningGrant(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("DPoP-Nonce", "provisioning-host-nonce")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	privateKey, _ := atcrypto.GeneratePrivateKeyP256()
	scopes, _ := ProvisioningScopes(testMemberDID, "primary")
	client, origin, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	session := &oauth.ClientSession{
		Data: &oauth.ClientSessionData{
			AccountDID: syntax.DID(testMemberDID), HostURL: origin, Scopes: scopes,
			AccessToken: "synthetic-provisioning-access",
		},
		DPoPPrivateKey: privateKey,
	}
	doer := &SessionDoer{
		session: session, client: client, origin: origin, did: testMemberDID,
		spaceKey: "primary", profile: grantProvisioning,
		persist: func(context.Context, oauth.ClientSessionData) error { return nil },
	}
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/com.atproto.space.createSpace", strings.NewReader(`{}`))
	response, err := doer.Do(context.Background(), request, "com.atproto.space.createSpace")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	steady, _ := MailboxScopes(testMemberDID, "primary")
	session.Data.Scopes = steady
	if _, err := doer.Do(context.Background(), request, "com.atproto.space.createSpace"); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatalf("steady grant in provisioner error = %v", err)
	}
	if requests != 1 {
		t.Fatalf("authorized requests = %d", requests)
	}
}

func TestProvisionerRevokesAndDeletesAfterFreshCreateWithProviderReservedMembers(t *testing.T) {
	revocations := 0
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/xrpc/") {
			w.Header().Set("DPoP-Nonce", "next-"+strings.TrimPrefix(request.URL.Path, "/xrpc/"))
		}
		switch request.URL.Path {
		case "/oauth/revoke":
			revocations++
			w.WriteHeader(http.StatusOK)
		case "/xrpc/com.atproto.space.createSpace":
			_, _ = io.WriteString(w, `{"uri":"at:space/`+testMemberDID+`/email.atmos.mailbox/primary"}`)
		case "/xrpc/com.atproto.space.getSpace":
			_, _ = io.WriteString(w, `{"uri":"at:space/`+testMemberDID+`/email.atmos.mailbox/primary","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case "/xrpc/com.atproto.memberspace.listMembers":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"InsufficientScope"}`)
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()
	privateKey, _ := atcrypto.GeneratePrivateKeyP256()
	scopes, _ := ProvisioningScopes(testMemberDID, "primary")
	data := oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "one-time-provisioning", HostURL: server.URL,
		AuthServerURL: server.URL, AuthServerRevocationEndpoint: server.URL + "/oauth/revoke",
		Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
		DPoPPrivateKeyMultibase: privateKey.Multibase(),
	}
	manager, store := newStoredSessionTestManager(t, server, data, grantProvisioning)
	provisioner := &Provisioner{manager: manager}
	store.getErr = errors.New("synthetic immediate reload failure")
	session, err := manager.sessionFromCallbackData(&data)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := provisioner.completeDetailed(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	result := outcome.Result
	if result.SpaceURI != "at://"+testMemberDID+"/space/email.atmos.mailbox/primary" || !result.Created {
		t.Fatalf("result = %#v", result)
	}
	if revocations != 2 || !store.deleted {
		t.Fatalf("revocations=%d deleted=%v", revocations, store.deleted)
	}
	if store.getCalls != 0 {
		t.Fatalf("callback session reloaded from store %d times", store.getCalls)
	}
}

func TestProvisionerRetainsOneTimeSessionWhenRemoteRevocationFails(t *testing.T) {
	revocations := 0
	revocationAvailable := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/xrpc/") {
			w.Header().Set("DPoP-Nonce", "next-"+strings.TrimPrefix(request.URL.Path, "/xrpc/"))
		}
		switch request.URL.Path {
		case "/oauth/revoke":
			revocations++
			if revocationAvailable || revocations == 1 {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/xrpc/com.atproto.space.createSpace":
			_, _ = io.WriteString(w, `{"uri":"at:space/`+testMemberDID+`/email.atmos.mailbox/primary"}`)
		case "/xrpc/com.atproto.space.getSpace":
			_, _ = io.WriteString(w, `{"uri":"at:space/`+testMemberDID+`/email.atmos.mailbox/primary","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case "/xrpc/com.atproto.memberspace.listMembers":
			_, _ = io.WriteString(w, `{"members":[]}`)
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()
	privateKey, _ := atcrypto.GeneratePrivateKeyP256()
	scopes, _ := ProvisioningScopes(testMemberDID, "primary")
	data := oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "one-time-provisioning", HostURL: server.URL,
		AuthServerURL: server.URL, AuthServerRevocationEndpoint: server.URL + "/oauth/revoke",
		Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
		DPoPPrivateKeyMultibase: privateKey.Multibase(),
	}
	manager, store := newStoredSessionTestManager(t, server, data, grantProvisioning)
	provisioner := &Provisioner{manager: manager}
	session, err := manager.sessionFromCallbackData(&data)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := provisioner.completeDetailed(context.Background(), session)
	if !outcome.Result.Created {
		t.Fatalf("outcome = %#v", outcome)
	}
	if err == nil || !strings.Contains(err.Error(), "retained for retry") {
		t.Fatalf("revocation error = %v", err)
	}
	if outcome.RetainedSessionID != data.SessionID {
		t.Fatalf("retained session ID = %q, want callback session", outcome.RetainedSessionID)
	}
	if strings.Contains(err.Error(), data.SessionID) {
		t.Fatal("cleanup error leaked the opaque retained session ID")
	}
	if revocations != 2 {
		t.Fatalf("revocations = %d, want both remote attempts", revocations)
	}
	if store.deleted {
		t.Fatal("one-time provisioning session was deleted before remote revocation was confirmed")
	}

	revocationAvailable = true
	if err := provisioner.RetryCleanup(context.Background(), outcome.RetainedSessionID); err != nil {
		t.Fatalf("retry retained provisioning cleanup: %v", err)
	}
	if !store.deleted {
		t.Fatal("confirmed retry did not delete the encrypted provisioning session")
	}
}

func TestProvisionerRetryCleanupRejectsNonProvisioningGrantWithoutRevocation(t *testing.T) {
	revocations := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		revocations++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	privateKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	steadyScopes, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	provisioningScopes, err := ProvisioningScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "wrong-profile-session", HostURL: server.URL,
		AuthServerURL: server.URL, AuthServerRevocationEndpoint: server.URL + "/oauth/revoke",
		Scopes: steadyScopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
		DPoPPrivateKeyMultibase: privateKey.Multibase(),
	}
	store := &testAuthStore{session: data}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", provisioningScopes)
	app := oauth.NewClientApp(&config, store)
	app.Client = server.Client()
	client, origin, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	provisioner := &Provisioner{manager: &Manager{
		app: app, did: syntax.DID(testMemberDID), origin: origin, spaceKey: "primary",
		client: client, profile: grantProvisioning, allowHTTP: true,
	}}
	if err := provisioner.RetryCleanup(context.Background(), data.SessionID); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatalf("wrong-profile cleanup error = %v", err)
	}
	if revocations != 0 || store.deleted {
		t.Fatalf("wrong-profile cleanup had side effects: revocations=%d deleted=%v", revocations, store.deleted)
	}
}

func TestProvisionerCleansUpOneTimeSessionAfterProvisioningFailure(t *testing.T) {
	revocations := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/oauth/revoke" {
			revocations++
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	privateKey, _ := atcrypto.GeneratePrivateKeyP256()
	scopes, _ := ProvisioningScopes(testMemberDID, "primary")
	data := oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "failed-provisioning", HostURL: server.URL,
		AuthServerURL: server.URL, AuthServerRevocationEndpoint: server.URL + "/oauth/revoke",
		Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh",
		DPoPPrivateKeyMultibase: privateKey.Multibase(),
	}
	manager, store := newStoredSessionTestManager(t, server, data, grantProvisioning)
	provisioner := &Provisioner{manager: manager}
	session := &oauth.ClientSession{Data: &data, Config: manager.app.Config, Client: server.Client(), DPoPPrivateKey: privateKey}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := provisioner.completeDetailed(canceledCtx, session); err == nil {
		t.Fatal("expected provisioning failure")
	}
	if revocations != 2 || !store.deleted {
		t.Fatalf("revocations=%d deleted=%v", revocations, store.deleted)
	}
}

func newTestSessionDoer(t *testing.T, origin string) (*SessionDoer, *oauth.ClientSession) {
	t.Helper()
	privateKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	client, pinnedOrigin, err := NewPinnedHTTPClient(origin, true)
	if err != nil {
		t.Fatal(err)
	}
	session := &oauth.ClientSession{
		Data: &oauth.ClientSessionData{
			AccountDID:    syntax.DID(testMemberDID),
			HostURL:       pinnedOrigin,
			AuthServerURL: pinnedOrigin,
			Scopes:        scopes,
			AccessToken:   "opaque-access",
			RefreshToken:  "must-not-refresh",
		},
		DPoPPrivateKey: privateKey,
	}
	return &SessionDoer{
		session:  session,
		client:   client,
		origin:   pinnedOrigin,
		did:      testMemberDID,
		spaceKey: "primary",
		persist:  func(context.Context, oauth.ClientSessionData) error { return nil },
	}, session
}

type testAuthStore struct {
	session   oauth.ClientSessionData
	deleted   bool
	deleteErr error
	getErr    error
	getCalls  int
	returned  *oauth.ClientSessionData
}

func (s *testAuthStore) GetSession(_ context.Context, did syntax.DID, sessionID string) (*oauth.ClientSessionData, error) {
	s.getCalls++
	if s.getErr != nil {
		return nil, s.getErr
	}
	if s.deleted || did != s.session.AccountDID || sessionID != s.session.SessionID {
		return nil, errors.New("session not found")
	}
	copy := s.session
	s.returned = &copy
	return &copy, nil
}

func assertReturnedSessionSecretsCleared(t *testing.T, store *testAuthStore) {
	t.Helper()
	if store.returned == nil {
		t.Fatal("OAuth session was not resumed")
	}
	if store.returned.AccessToken != "" || store.returned.RefreshToken != "" ||
		store.returned.DPoPPrivateKeyMultibase != "" || store.returned.DPoPAuthServerNonce != "" ||
		store.returned.DPoPHostNonce != "" {
		t.Fatal("resumed OAuth session retained secrets")
	}
}

func (s *testAuthStore) SaveSession(_ context.Context, session oauth.ClientSessionData) error {
	s.session = session
	return nil
}

func (s *testAuthStore) DeleteSession(_ context.Context, did syntax.DID, sessionID string) error {
	if did != s.session.AccountDID || sessionID != s.session.SessionID {
		return errors.New("wrong session deletion target")
	}
	if s.deleteErr != nil {
		return s.deleteErr
	}
	s.deleted = true
	return nil
}

func (*testAuthStore) GetAuthRequestInfo(context.Context, string) (*oauth.AuthRequestData, error) {
	return nil, errors.New("auth request not found")
}

func (*testAuthStore) SaveAuthRequestInfo(context.Context, oauth.AuthRequestData) error {
	return nil
}

func (*testAuthStore) DeleteAuthRequestInfo(context.Context, string) error {
	return nil
}

func TestPinnedHTTPClientAllowsOnlyExactLoopbackOriginAndRefusesRedirect(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "ok")
		case "/redirect":
			http.Redirect(w, r, server.URL+"/ok", http.StatusFound)
		}
	}))
	defer server.Close()
	client, origin, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	if origin != server.URL {
		t.Fatalf("origin = %s", origin)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/ok", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	redirect, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/redirect", nil)
	if _, err := client.Do(redirect); err == nil {
		t.Fatal("authenticated redirect was followed")
	}
	other, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:1/escape", nil)
	if _, err := client.Do(other); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("wrong-origin error = %v", err)
	}
}

func TestCanonicalizeOriginNormalizesSchemeHostAndDefaultPort(t *testing.T) {
	origin, err := url.Parse("HTTPS://SPACES.EXAMPLE:443/")
	if err != nil {
		t.Fatal(err)
	}
	canonicalizeOrigin(origin)
	if got := origin.String(); got != "https://spaces.example/" {
		t.Fatalf("canonical origin = %q", got)
	}
}

func TestCanonicalizedLoopbackHTTPUsesPort80(t *testing.T) {
	origin, err := url.Parse("http://127.0.0.1:80/")
	if err != nil {
		t.Fatal(err)
	}
	canonicalizeOrigin(origin)
	if got := originDialPort(origin); got != "80" {
		t.Fatalf("canonical HTTP dial port = %q", got)
	}
}

func TestNewManagerSupportsStrictHTTPSPublicClient(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer provider.Close()
	for _, profile := range []grantProfile{grantSteady, grantProvisioning, grantMailboxLogin} {
		manager, err := newManager(Config{
			DID:         testMemberDID,
			Handle:      "scott.spaces-alpha.bsky.network",
			Origin:      provider.URL,
			CallbackURL: "https://spaces.comail.at/oauth/steady/callback",
			ClientID:    "https://spaces.comail.at/oauth/steady/client-metadata.json",
			SpaceKey:    "primary",
			AllowHTTP:   true,
		}, &testAuthStore{}, profile)
		if err != nil {
			t.Fatal(err)
		}
		if manager.app.Config.ClientID != "https://spaces.comail.at/oauth/steady/client-metadata.json" {
			t.Fatalf("client ID = %q", manager.app.Config.ClientID)
		}
		if manager.app.Config.CallbackURL != "https://spaces.comail.at/oauth/steady/callback" {
			t.Fatalf("callback = %q", manager.app.Config.CallbackURL)
		}
		metadata := manager.ClientMetadata()
		if metadata.ClientName == nil || *metadata.ClientName != "Comail Inbox" || metadata.ClientURI == nil || *metadata.ClientURI != "https://spaces.comail.at" {
			t.Errorf("missing Inbox product metadata: %#v", metadata)
		}
		if metadata.LogoURI == nil || *metadata.LogoURI != "https://comail.at/cammie-favicon.png" || metadata.TosURI == nil || *metadata.TosURI != "https://comail.at/terms" || metadata.PolicyURI == nil || *metadata.PolicyURI != "https://comail.at/privacy" {
			t.Error("missing product logo or legal links")
		}
		if metadata.ClientID != manager.app.Config.ClientID || len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != manager.app.Config.CallbackURL {
			t.Fatalf("metadata = %#v", metadata)
		}
	}
}

func TestPublicClientMetadataQueryBindsTheExactMailboxTarget(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer provider.Close()
	base := "https://spaces.comail.at/oauth/steady/client-metadata.json"
	query := url.Values{"authority": {testMemberDID}, "skey": {"primary"}}.Encode()
	cfg := Config{DID: testMemberDID, Origin: provider.URL, CallbackURL: "https://spaces.comail.at/oauth/steady/callback", ClientID: base + "?" + query, SpaceKey: "primary", AllowHTTP: true}
	manager, err := New(cfg, &testAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	if manager.app.Config.ClientID != cfg.ClientID {
		t.Fatalf("client ID=%q", manager.app.Config.ClientID)
	}
	for _, changed := range []string{
		url.Values{"authority": {"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}, "skey": {"primary"}}.Encode(),
		url.Values{"authority": {testMemberDID}, "skey": {"other"}}.Encode(),
		query + "&scope=atproto", query + "&skey=other",
	} {
		cfg.ClientID = base + "?" + changed
		if _, err := New(cfg, &testAuthStore{}); err == nil {
			t.Fatalf("mismatched metadata target accepted: %q", changed)
		}
	}
}

func TestNewManagerUsesDIDWhenAccountHasNoHandle(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer provider.Close()
	manager, err := New(Config{
		DID:         "did:web:mail.example.com",
		Handle:      "",
		Origin:      provider.URL,
		CallbackURL: "https://spaces.comail.at/oauth/steady/callback",
		ClientID:    "https://spaces.comail.at/oauth/steady/client-metadata.json",
		SpaceKey:    "primary",
		AllowHTTP:   true,
	}, &testAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	if manager.loginIdentifier != "did:web:mail.example.com" || !manager.handle.IsInvalidHandle() {
		t.Fatalf("login identifier=%q handle=%q", manager.loginIdentifier, manager.handle)
	}
}

func TestMailboxLoginUsesDIDEvenWithASavedHandle(t *testing.T) {
	cfg := Config{
		DID: testMemberDID, Handle: "old.example.test", Origin: "http://127.0.0.1:8080",
		CallbackURL: "https://spaces.comail.at/oauth/steady/callback",
		ClientID:    "https://spaces.comail.at/oauth/steady/client-metadata.json",
		SpaceKey:    "primary", CalendarNamespace: "email.atmos.calendar", AllowHTTP: true,
	}
	for _, profile := range []grantProfile{grantMailboxLogin, grantInboxLogin} {
		m, err := newManagerForAuthority(cfg, &testAuthStore{}, profile, cfg.DID)
		if err != nil {
			t.Fatal(err)
		}
		if m.loginIdentifier != cfg.DID {
			t.Errorf("OAuth profile %d starts with %q, want %q", profile, m.loginIdentifier, cfg.DID)
		}
	}
}

func TestNewManagerRejectsUnsafePublicClientMetadata(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer provider.Close()
	tests := []Config{
		{CallbackURL: "https://spaces.comail.at/oauth/callback", ClientID: "http://spaces.comail.at/metadata"},
		{CallbackURL: "https://spaces.comail.at/oauth/callback", ClientID: "https://other.example/metadata"},
		{CallbackURL: "https://127.0.0.1/oauth/callback", ClientID: "https://127.0.0.1/metadata"},
		{CallbackURL: "https://spaces.comail.at/oauth/callback?did=secret", ClientID: "https://spaces.comail.at/metadata"},
		{CallbackURL: "https://spaces.comail.at/oauth/callback", ClientID: ""},
	}
	for index, configured := range tests {
		configured.DID = testMemberDID
		configured.Handle = "scott.spaces-alpha.bsky.network"
		configured.Origin = provider.URL
		configured.SpaceKey = "primary"
		configured.AllowHTTP = true
		if _, err := New(configured, &testAuthStore{}); err == nil {
			t.Fatalf("case %d accepted unsafe public client", index)
		}
	}
}

func TestSessionDoerNotesWhatThePDSStillTakes(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("DPoP-Nonce", "nonce")
		w.Header().Set("RateLimit-Limit", "5000")
		w.Header().Set("RateLimit-Remaining", "1400")
		w.Header().Set("RateLimit-Reset", fmt.Sprint(time.Now().Add(time.Hour).Unix()))
		w.WriteHeader(status)
	}))
	defer server.Close()
	doer, _ := newTestSessionDoer(t, server.URL)
	t.Cleanup(func() { writebudget.Note(testMemberDID, http.Header{}, time.Now()) })
	for _, test := range []struct {
		endpoint string
		status   int
		points   int
	}{{"com.atproto.space.getRecord", 200, 300}, {"com.atproto.space.applyWrites", 500, 300}, {"com.atproto.space.applyWrites", 200, 150}} {
		status = test.status
		request, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/"+test.endpoint, nil)
		if response, err := doer.Do(t.Context(), request, test.endpoint); err != nil {
			t.Fatal(err)
		} else {
			_ = response.Body.Close()
		}
		if points, _ := writebudget.Bulk(testMemberDID, 300, time.Now()); points != test.points {
			t.Fatal(test, points)
		}
	}
}

func TestSessionDoerRetriesNonceChallengesAcrossClientErrors(t *testing.T) {
	for _, tokenEndpoint := range []bool{false, true} {
		for _, status := range []int{400, 401, 403, 429} {
			t.Run(fmt.Sprintf("token=%t/status=%d", tokenEndpoint, status), func(t *testing.T) {
				calls := 0
				var scopes []string
				var firstProof string
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					proof := r.Header.Get("DPoP")
					if calls > 1 && (proof == "" || proof == firstProof) {
						t.Error("retry reused the DPoP proof")
					}
					w.Header().Set("DPoP-Nonce", "fresh-nonce")
					if calls == 1 {
						firstProof = proof
						if !tokenEndpoint {
							w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
						}
						w.WriteHeader(status)
						_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "refreshed-access", "refresh_token": "refreshed-refresh"})
				}))
				defer server.Close()
				doer, session := newTestSessionDoer(t, server.URL)
				scopes = session.Data.Scopes
				if tokenEndpoint {
					config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
					session.Config = &config
					session.Data.AuthServerTokenEndpoint = server.URL + "/token"
					err := doer.refreshSteadySession(context.Background())
					if status == http.StatusTooManyRequests {
						if err == nil || calls != 1 {
							t.Fatalf("rate-limited refresh retried: calls=%d err=%v", calls, err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if session.Data.AccessToken != "refreshed-access" {
						t.Fatal("tokens were not refreshed")
					}
				} else {
					request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.getDelegationToken", nil)
					response, err := doer.Do(context.Background(), request, "com.atproto.space.getDelegationToken")
					if status == http.StatusTooManyRequests {
						if response != nil {
							response.Body.Close()
						}
						if calls != 1 || err == nil && response.StatusCode != http.StatusTooManyRequests {
							t.Fatalf("rate-limited request retried: calls=%d err=%v", calls, err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					if response.StatusCode != http.StatusOK {
						t.Fatalf("status = %d", response.StatusCode)
					}
				}
				if calls != 2 {
					t.Fatalf("requests = %d, want 2", calls)
				}
			})
		}
	}
}

func TestRefreshFailureDistinguishesGrantFromClientErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		oauthError string
		consent    bool
	}{
		{"revoked grant", http.StatusBadRequest, "invalid_grant", true},
		{"invalid token", http.StatusBadRequest, "invalid_token", true},
		{"invalid client", http.StatusUnauthorized, "invalid_client", false},
		{"forbidden client", http.StatusForbidden, "access_denied", false},
		{"server error", http.StatusInternalServerError, "server_error", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("DPoP-Nonce", "synthetic-nonce")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": tc.oauthError})
			}))
			defer server.Close()
			doer, session := newTestSessionDoer(t, server.URL)
			config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", session.Data.Scopes)
			session.Config = &config
			session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
			err := doer.refreshSteadySession(t.Context())
			if err == nil || errors.Is(err, ErrReauthorizationRequired) != tc.consent {
				t.Fatalf("err=%v, consent=%v", err, tc.consent)
			}
		})
	}
}

func TestRefreshNetworkFailureDoesNotRequireConsent(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	doer, session := newTestSessionDoer(t, server.URL)
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", session.Data.Scopes)
	session.Config = &config
	session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
	server.Close()
	if err := doer.refreshSteadySession(t.Context()); err == nil || errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("network failure classified as consent: %v", err)
	}
}

func TestRefreshReadsTheOAuthErrorBeforeTheNonce(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		nonce      bool
		consent    bool
		code       string
	}{
		{"dead grant without nonce", `{"error":"invalid_grant","error_description":"SECRET-UPSTREAM-TEXT"}`, false, true, ""},
		{"dead token without nonce", `{"error":"invalid_token"}`, false, true, ""},
		{"other error without nonce", `{"error":"invalid_request","error_description":"SECRET-UPSTREAM-TEXT"}`, false, false, "invalid_request"},
		{"other error with nonce", `{"error":"invalid_dpop_proof"}`, true, false, "invalid_dpop_proof"},
		{"repeated nonce challenge", `{"error":"use_dpop_nonce"}`, true, false, "use_dpop_nonce"},
		{"nonce challenge without nonce", `{"error":"use_dpop_nonce"}`, false, false, "use_dpop_nonce"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.nonce {
					w.Header().Set("DPoP-Nonce", "synthetic-nonce")
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			doer, session := newTestSessionDoer(t, server.URL)
			config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", session.Data.Scopes)
			session.Config = &config
			session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
			session.Data.DPoPAuthServerNonce = "synthetic-nonce"
			err := doer.refreshSteadySession(t.Context())
			if err == nil || errors.Is(err, ErrReauthorizationRequired) != tc.consent {
				t.Fatalf("err=%v, consent=%v", err, tc.consent)
			}
			code := ""
			var named interface{ OAuthErrorName() string }
			if errors.As(err, &named) {
				code = named.OAuthErrorName()
			}
			var status interface{ HTTPStatus() int }
			if code != tc.code || (!tc.consent && (!errors.As(err, &status) || status.HTTPStatus() != http.StatusBadRequest)) {
				t.Fatalf("err=%v code=%q, want code %q with HTTP 400", err, code, tc.code)
			}
			if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") {
				t.Fatal("upstream text leaked")
			}
		})
	}
}
