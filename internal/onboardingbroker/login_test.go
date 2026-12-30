package onboardingbroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func (d *fakeOAuthDriver) StartLogin(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	return d.StartSteady(ctx, account)
}
func (d *fakeOAuthDriver) FinishLogin(ctx context.Context, account Account, values url.Values) (string, error) {
	return d.FinishSteady(ctx, account, values)
}

func postLogin(t *testing.T, client *http.Client, origin string, body any) *http.Response {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, origin+"/v1/onboarding/start", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Comail-Onboarding-Errors", "inbox")
	req.Header.Set("Authorization", "Bearer "+testRelay)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestBrokerLoginAfterHandleChangeRequiresFreshCallbackAndOneTimeBrowserNonce(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	target := authorityv3.Target{ProviderID: "official-spaces-transport@test", Origin: account.PDSOrigin, RepoDID: account.DID, SpaceURI: "at://" + account.DID + "/space/email.atmos.mailbox/primary"}
	server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, &fakeAuthorityTargetResolver{target: target})
	driver.authorizationOrigin = "https://auth.example.test"
	driver.authorizationIssuer = driver.authorizationOrigin
	client := noRedirectClient(server.Client())
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	digest := sha256.Sum256(bytes.Repeat([]byte{7}, 32))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	start := map[string]any{"version": 2, "did": account.DID, "handle": "renamed.example.test", "pdsOrigin": account.PDSOrigin, "loginChallenge": challenge}
	complete := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": nonce}
	// A previously authorized mailbox is insufficient to sign this browser in.
	driver.readySessions["old-session"] = true
	handler := server.Config.Handler.(*Handler)
	putReadyRecord(t, handler.store, account, "old-session", nil)
	resp := postLogin(t, client, server.URL, start)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start=%d %s", resp.StatusCode, readBody(resp))
	}
	var started startResponse
	decodeResponse(t, resp, &started)
	if started.Version != 2 || started.Status != statusAuthorizationRequired || started.AuthorityTarget != nil {
		t.Fatal("stored grant authenticated a login")
	}
	early := postLogin(t, client, server.URL, complete)
	if early.StatusCode != http.StatusGone {
		t.Fatalf("unproven login=%d", early.StatusCode)
	}
	early.Body.Close()
	entry := get(t, client, started.AuthorizationURL)
	entry.Body.Close()
	if entry.StatusCode != http.StatusSeeOther || entry.Header.Get("Location") != driver.authorizationIssuer+"/oauth/authorize?request_uri=opaque-steady" || len(driver.events) != 1 || !strings.HasPrefix(driver.events[0], "start-steady:") {
		t.Fatalf("more than one OAuth started: %v", driver.events)
	}
	callback := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss="+url.QueryEscape(account.PDSOrigin)+"&code=combined-code")
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != testReturnURL {
		t.Fatalf("callback=%d %s", callback.StatusCode, readBody(callback))
	}
	callback.Body.Close()
	if driver.initializeCalls != 0 {
		t.Fatalf("callback initialized mailbox before redemption: %d", driver.initializeCalls)
	}
	// A mismatched tuple must not consume another browser's completion.
	wrong := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": "https://other.example.com", "loginNonce": nonce}
	mismatch := postLogin(t, client, server.URL, wrong)
	if mismatch.StatusCode == http.StatusOK {
		t.Fatal("wrong issuer accepted")
	}
	mismatch.Body.Close()
	otherDID := "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	otherStart := postLogin(t, client, server.URL, startRequest{
		Version: 2, DID: otherDID, PDSOrigin: account.PDSOrigin, LoginChallenge: challenge,
	})
	if otherStart.StatusCode != http.StatusForbidden {
		t.Fatalf("second account start = %d", otherStart.StatusCode)
	}
	otherStart.Body.Close()
	otherCompletion := postLogin(t, client, server.URL, startRequest{
		Version: 2, DID: otherDID, PDSOrigin: account.PDSOrigin, LoginNonce: nonce,
	})
	if otherCompletion.StatusCode != http.StatusForbidden {
		t.Fatalf("second account completion = %d", otherCompletion.StatusCode)
	}
	otherCompletion.Body.Close()
	done := postLogin(t, client, server.URL, complete)
	if done.StatusCode != http.StatusOK {
		t.Fatalf("complete=%d %s", done.StatusCode, readBody(done))
	}
	var result loginCompleteResponse
	decodeResponse(t, done, &result)
	if result.Version != 2 || result.DID != account.DID || result.PDSOrigin != account.PDSOrigin || result.AuthorityTarget == nil {
		t.Fatal("missing proven identity/target")
	}
	replay := postLogin(t, client, server.URL, complete)
	if replay.StatusCode != http.StatusGone {
		t.Fatalf("replay=%d", replay.StatusCode)
	}
	replay.Body.Close()
	if saved, ok := handler.directory.Resolve(account.DID, ""); !ok || saved != account {
		t.Fatalf("browser sign-in changed the saved account: %#v", saved)
	}
	if driver.initializeCalls != 1 {
		t.Fatalf("login initialization calls = %d, want 1", driver.initializeCalls)
	}
	if driver.checkCalls != 1 {
		t.Fatalf("completion did not check a fresh grant: %d", driver.checkCalls)
	}
}

func TestBrokerLoginAfterHandleChangeChecksHandleAndPDS(t *testing.T) {
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	challenge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, tc := range []struct {
		handle, pds string
		status      int
	}{
		{"not a handle", "https://spaces-alpha.host.bsky.network", http.StatusBadRequest},
		{"renamed.example.test", "https://other.example.test", http.StatusForbidden},
	} {
		input := startRequest{Version: 2, DID: testDID, Handle: tc.handle, PDSOrigin: tc.pds, LoginChallenge: challenge}
		resp := postLogin(t, client, server.URL, input)
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("start with %q on %q = %d, want %d", tc.handle, tc.pds, resp.StatusCode, tc.status)
		}
	}
}

func TestBrokerLoginCallbackFailureNeverCreatesCompletion(t *testing.T) {
	for _, tc := range []struct{ name, query, reason string }{
		{"invalid OAuth subject", "code=rejected", "access"},
		{"declined consent", "error=access_denied", "access"},
		{"provider unavailable", "error=temporarily_unavailable", "unavailable"},
		{"provider server error", "error=server_error", "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkFailedLoginCallback(t, tc.query, tc.reason)
		})
	}
}

func checkFailedLoginCallback(t *testing.T, query, reason string) {
	t.Helper()
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	server, driver, _ := newTestBrokerForAccounts(t, []Account{account})
	driver.authorizationOrigin = account.PDSOrigin
	client := noRedirectClient(server.Client())
	raw := bytes.Repeat([]byte{9}, 32)
	digest := sha256.Sum256(raw)
	start := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": base64.RawURLEncoding.EncodeToString(digest[:])}
	resp := postLogin(t, client, server.URL, start)
	var begun startResponse
	decodeResponse(t, resp, &begun)
	entry := get(t, client, begun.AuthorizationURL)
	entry.Body.Close()
	driver.finishErr = errors.New("wrong OAuth subject")
	callbackURL := server.URL + "/oauth/steady/callback?state=" + url.QueryEscape(driver.steadyState) + "&iss=https%3A%2F%2Fpds.example.test&" + query
	callback := get(t, client, callbackURL)
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != testReturnURL+"?onboarding_error="+reason {
		t.Fatalf("failed callback status=%d location=%q, want %s", callback.StatusCode, callback.Header.Get("Location"), reason)
	}
	callback.Body.Close()
	replay := get(t, client, callbackURL)
	defer replay.Body.Close()
	if replay.StatusCode != http.StatusSeeOther || replay.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatal("replayed callback did not return the fixed access error")
	}
	completed := postLogin(t, client, server.URL, map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)})
	if completed.StatusCode != http.StatusGone {
		t.Fatalf("failed callback completion=%d", completed.StatusCode)
	}
	completed.Body.Close()
}

func TestBrokerCompletionFailsAfterExpiryOrGrantRevocation(t *testing.T) {
	for _, mode := range []string{"unsupported", "expired", "revoked", "replaced", "provider unavailable", "wrong nonce"} {
		t.Run(mode, func(t *testing.T) {
			account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
			target := authorityv3.Target{RepoDID: account.DID, Origin: account.PDSOrigin, SpaceURI: "at://" + account.DID + "/space/email.atmos.mailbox/primary"}
			server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, &fakeAuthorityTargetResolver{target: target})
			client := noRedirectClient(server.Client())
			handler := server.Config.Handler.(*Handler)
			raw := bytes.Repeat([]byte{3}, 32)
			digest := sha256.Sum256(raw)
			challenge := base64.RawURLEncoding.EncodeToString(digest[:])
			completion := loginCompletionRecord{flowRecord: flowRecord{Version: 1, AccountFingerprint: accountFingerprint(account), LoginChallenge: challenge}, SessionID: "fresh-session"}
			encoded, err := json.Marshal(completion)
			if err != nil {
				t.Fatal(err)
			}
			expiry := time.Now().Add(flowTTL)
			if mode == "expired" {
				expiry = time.Now().Add(100 * time.Millisecond)
			}
			if err := handler.store.CreateRecord(t.Context(), recordName("login", challenge), encoded, expiry); err != nil {
				t.Fatal(err)
			}
			if mode == "expired" {
				time.Sleep(time.Until(expiry) + time.Millisecond)
			}
			putReadyRecord(t, handler.store, account, "fresh-session", nil)
			driver.readySessions["fresh-session"] = true
			switch mode {
			case "revoked":
				if err := handler.store.DeleteRecord(t.Context(), readyRecordName(account.DID)); err != nil {
					t.Fatal(err)
				}
			case "replaced":
				putReadyRecord(t, handler.store, account, "other-session", nil)
			case "unsupported":
				driver.checkErr = spaceprovision.ErrUnsupported
			case "provider unavailable":
				driver.checkErr = errors.New("provider unavailable")
			case "wrong nonce":
				raw = bytes.Repeat([]byte{4}, 32)
			}
			result := postLogin(t, client, server.URL, map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)})
			want := http.StatusGone
			if mode == "unsupported" {
				want = http.StatusUnprocessableEntity
			}
			if mode == "provider unavailable" {
				want = http.StatusServiceUnavailable
			}
			if result.StatusCode != want {
				t.Fatalf("completion=%d want=%d", result.StatusCode, want)
			}
			result.Body.Close()
			if mode == "provider unavailable" {
				driver.checkErr = nil
				retry := postLogin(t, client, server.URL, map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)})
				if retry.StatusCode != http.StatusOK {
					t.Fatalf("transient failure consumed completion: %d", retry.StatusCode)
				}
				retry.Body.Close()
			}
		})
	}
}

func TestBrokerLoginRetriesInitializationWithoutRepeatingConsent(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	resolver := &fakeAuthorityTargetResolver{target: authorityv3.Target{RepoDID: account.DID, Origin: account.PDSOrigin, SpaceURI: "at://" + account.DID + "/space/email.atmos.mailbox/primary"}}
	server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, resolver)
	driver.authorizationOrigin = account.PDSOrigin
	driver.initializeErr = errors.New("temporary initialization failure")
	client := noRedirectClient(server.Client())
	raw := bytes.Repeat([]byte{6}, 32)
	digest := sha256.Sum256(raw)
	begun := postLogin(t, client, server.URL, map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": base64.RawURLEncoding.EncodeToString(digest[:])})
	var started startResponse
	decodeResponse(t, begun, &started)
	entry := get(t, client, started.AuthorizationURL)
	entry.Body.Close()
	callback := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss="+url.QueryEscape(account.PDSOrigin)+"&code=one-code")
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != testReturnURL {
		t.Fatalf("initialization failure stranded callback: %d", callback.StatusCode)
	}
	callback.Body.Close()
	completion := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)}
	pending := postLogin(t, client, server.URL, completion)
	if pending.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("unfinished mailbox became ready")
	}
	pending.Body.Close()
	driver.initializeErr = nil
	ready := postLogin(t, client, server.URL, completion)
	if ready.StatusCode != http.StatusOK {
		t.Fatalf("initialization retry failed: %d", ready.StatusCode)
	}
	ready.Body.Close()
	if len(driver.events) != 2 {
		t.Fatalf("retry repeated OAuth: %v", driver.events)
	}
}

func TestBrokerVersionedLoginEnvelopeRejectsAmbiguousOrLegacyChallenges(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	server, driver, _ := newTestBrokerForAccounts(t, []Account{account})
	client := noRedirectClient(server.Client())
	valid := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	for _, input := range []map[string]any{
		{"version": 1, "did": account.DID, "loginChallenge": valid},
		{"version": 1, "did": account.DID, "loginNonce": valid},
		{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin},
		{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": valid, "loginNonce": valid},
		{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": "invalid"},
		{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": valid, "handle": account.Handle},
	} {
		response := postLogin(t, client, server.URL, input)
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid envelope returned %d", response.StatusCode)
		}
		response.Body.Close()
	}
	if len(driver.events) != 0 || driver.checkCalls != 0 {
		t.Fatal("invalid envelope called OAuth or used a stored grant")
	}
}

func TestMailboxMoveRequiresConsentAndSurvivesRestart(t *testing.T) {
	t.Run("active", func(t *testing.T) { testMailboxMove(t, false) })
	t.Run("previous server no longer resolves", func(t *testing.T) { testMailboxMove(t, true) })
}

func testMailboxMove(t *testing.T, offline bool) {
	ctx := t.Context()
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	preparer := admissionPreparerFunc(prepareAdmissionTestRuntime)
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, preparer)
	original, err := controller.EnsureAdmission(ctx, testDID, testHandle, "https://old.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if offline {
		controller, _, _ = newAdmissionControllerRuntimeTest(t, registry, admissionPreparerFunc(func(ctx context.Context, a Admission) (OAuthRuntime, authorityv3.Binding, error) {
			if a.Account == original {
				return OAuthRuntime{}, authorityv3.Binding{}, &net.DNSError{IsNotFound: true}
			}
			return prepareAdmissionTestRuntime(ctx, a)
		}))
		if err := controller.ActivateAll(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const next = "https://new.example.test"
	current := next
	var revoke bool
	controller.moves.verify = func(_ context.Context, a Account) error {
		if revoke {
			return store.DeleteRecord(ctx, readyRecordName(accountRecordSubject(a)))
		}
		if a.DID != testDID || a.PDSOrigin != current {
			return errMove
		}
		return nil
	}
	server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{original}, controller)
	handler := server.Config.Handler.(*Handler)
	handler.admitter, handler.directory, handler.store = controller, controller.accounts, store
	driver.authorizationOrigin = next
	client := noRedirectClient(server.Client())
	raw := bytes.Repeat([]byte{7}, 32)
	digest := sha256.Sum256(raw)
	start := map[string]any{"version": 2, "did": testDID, "pdsOrigin": next, "loginChallenge": base64.RawURLEncoding.EncodeToString(digest[:]), "moveMailbox": true}
	complete := map[string]any{"version": 2, "did": testDID, "pdsOrigin": next, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)}
	resp := postLogin(t, client, server.URL, start)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start mailbox move: %d %s", resp.StatusCode, readBody(resp))
	}
	var started startResponse
	decodeResponse(t, resp, &started)
	entry := get(t, client, started.AuthorizationURL)
	entry.Body.Close()
	callback := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss="+url.QueryEscape(next)+"&code=combined-code")
	callback.Body.Close()
	if callback.Header.Get("Location") != testReturnURL {
		t.Fatal("consent failed")
	}
	driver.initializeErr = errors.New("unavailable")
	failed := postLogin(t, client, server.URL, complete)
	failed.Body.Close()
	if failed.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("failed proof: %d", failed.StatusCode)
	}
	if _, err := controller.ResolveAuthorityTarget(ctx, testDID, original.PDSOrigin); (err != nil) != offline {
		t.Fatal("old target changed before successful redemption")
	}
	if active, ok := controller.accounts.Resolve(testDID, ""); ok && active.GroupwareAccount() != original {
		t.Fatal("groupware switched before mailbox proof")
	}
	driver.initializeErr = nil
	current = "https://another.example.test"
	stale := postLogin(t, client, server.URL, complete)
	stale.Body.Close()
	if stale.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("accepted destination after another move")
	}
	current = next
	pending, ok := controller.pendingMailbox(testDID, next)
	if !ok {
		t.Fatal("lost pending move")
	}
	revoke = true
	revoked := postLogin(t, client, server.URL, complete)
	revoked.Body.Close()
	if revoked.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("move committed after concurrent revocation")
	}
	revoke = false
	putReadyRecord(t, store, pending, "steady-session", nil)
	mark := watchForgets(t)
	done := postLogin(t, client, server.URL, complete)
	if done.StatusCode != http.StatusOK {
		t.Fatalf("complete move: %d %s", done.StatusCode, readBody(done))
	}
	if got := forgottenAfter(mark); !slices.Contains(got, officialspaces.ForgetScope{DID: testDID, Origin: "https://old.example.test"}) {
		t.Fatalf("finished move kept the old PDS's cached mail: forgot %+v", got)
	}
	var result loginCompleteResponse
	decodeResponse(t, done, &result)
	if result.AuthorityTarget == nil || result.AuthorityTarget.Origin != next {
		t.Fatal("wrong authority")
	}
	replay := postLogin(t, client, server.URL, complete)
	replay.Body.Close()
	if replay.StatusCode != http.StatusGone {
		t.Fatalf("replay: %d", replay.StatusCode)
	}
	restarted, _, _ := newAdmissionControllerRuntimeTest(t, registry, preparer)
	admissions, err := registry.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restarted.moves.active, err = registry.MailboxMoves(ctx, admissions)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ActivateAll(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*AdmissionController{controller, restarted} {
		account, ok := c.accounts.Resolve(testDID, "")
		if !ok || account.PDSOrigin != next || account.GroupwareAccount() != account {
			t.Fatalf("wrong account after move: %+v", account)
		}
		if _, err := c.ResolveAuthorityTarget(ctx, testDID, next); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ResolveAuthorityTarget(ctx, testDID, original.PDSOrigin); err == nil {
			t.Fatal("old mailbox still active")
		}
	}
}
