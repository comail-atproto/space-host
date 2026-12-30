package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const (
	testDID       = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"
	testHandle    = "scott.spaces-alpha.bsky.network"
	testRelay     = "relay-server-to-server-secret"
	testReturnURL = "https://comail.at/webmail/login"
)

type fakeOAuthDriver struct {
	authorizationOrigin string
	authorizationIssuer string
	mu                  sync.Mutex
	events              []string
	readySessions       map[string]bool
	provisionState      string
	steadyState         string
	metadata            map[string]oauth.ClientMetadata
	checkErr            error
	checkCalls          int
	initializeErr       error
	initializeCalls     int
	retireErr           error
	retireErrs          map[string]error
	onRetire            func(string)
	retired             []string
	nextSessionID       string
	finishErr           error
	provisionErr        error
	provisionSessionID  string
	retireProvisionErr  error
	provisionRetired    []string
}

type fakeAccountAdmitter struct {
	directory *AccountDirectory
	account   Account
	err       error
	calls     int
	pdsOrigin string
}

type fakeAuthorityTargetResolver struct {
	target authorityv3.Target
	err    error
	calls  int
}

func (resolver *fakeAuthorityTargetResolver) ResolveAuthorityTarget(_ context.Context, did, pdsOrigin string) (authorityv3.Target, error) {
	resolver.calls++
	if resolver.err != nil {
		return authorityv3.Target{}, resolver.err
	}
	if did != resolver.target.RepoDID || pdsOrigin != resolver.target.Origin {
		return authorityv3.Target{}, errors.New("synthetic target mismatch")
	}
	return resolver.target, nil
}

func (a *fakeAccountAdmitter) EnsureGroupAdmission(ctx context.Context, did, handle, pdsOrigin string) (Account, error) {
	a.account.GroupMail = true
	return a.EnsureAdmission(ctx, did, handle, pdsOrigin)
}

func (a *fakeAccountAdmitter) EnsureAdmission(_ context.Context, did, handle, pdsOrigin string) (Account, error) {
	a.calls++
	a.pdsOrigin = pdsOrigin
	if a.err != nil {
		return Account{}, a.err
	}
	account := a.account
	account.DID = did
	account.Handle = handle
	account.PDSOrigin = pdsOrigin
	if _, err := a.directory.Add(account); err != nil {
		return Account{}, err
	}
	return account, nil
}

type provisioningQueueFailureStore struct{ RecordStore }

func (s *provisioningQueueFailureStore) CompareAndSwapRecord(
	ctx context.Context,
	name string,
	expected, replacement []byte,
	expiresAt time.Time,
) (bool, error) {
	if strings.HasPrefix(name, "discarded-provisioning:") {
		return false, errors.New("synthetic provisioning queue failure")
	}
	return s.RecordStore.CompareAndSwapRecord(ctx, name, expected, replacement, expiresAt)
}

func (d *fakeOAuthDriver) StartProvisioning(_ context.Context, account Account) (oauthclient.StartResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, "start-provision:"+account.Handle)
	return oauthclient.StartResult{AuthorizationURL: "https://spaces-alpha.host.bsky.network/oauth/authorize?request_uri=opaque-provision", State: d.provisionState, Issuer: account.PDSOrigin}, nil
}

func (d *fakeOAuthDriver) FinishProvisioning(_ context.Context, account Account, values url.Values) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, "finish-provision:"+account.Handle+":"+values.Get("state"))
	return d.provisionSessionID, d.provisionErr
}

func (d *fakeOAuthDriver) StartSteady(_ context.Context, account Account) (oauthclient.StartResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, "start-steady:"+account.Handle)
	origin := d.authorizationOrigin
	if origin == "" {
		origin = "https://spaces-alpha.host.bsky.network"
	}
	issuer := d.authorizationIssuer
	if issuer == "" {
		issuer = account.PDSOrigin
	}
	return oauthclient.StartResult{AuthorizationURL: origin + "/oauth/authorize?request_uri=opaque-steady", State: d.steadyState, Issuer: issuer}, nil
}

func (d *fakeOAuthDriver) FinishSteady(_ context.Context, account Account, values url.Values) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, "finish-steady:"+account.Handle+":"+values.Get("state"))
	sessionID := d.nextSessionID
	if sessionID == "" {
		sessionID = "steady-session"
	}
	d.readySessions[sessionID] = true
	// A newly issued session is not subject to the synthetic proof failure that
	// caused the previous ready session to enter reauthorization.
	d.checkErr = nil
	return sessionID, d.finishErr
}

func (d *fakeOAuthDriver) CheckSteady(_ context.Context, _ Account, sessionID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkCalls++
	if d.checkErr != nil {
		return d.checkErr
	}
	if !d.readySessions[sessionID] {
		return ErrSteadyReauthorizationRequired
	}
	d.initializeCalls++
	return d.initializeErr
}

func (d *fakeOAuthDriver) InitializeReady(context.Context, Account) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.initializeCalls++
	return d.initializeErr
}

func TestBrokerRetainsReadySessionWhenPostCallbackInitializationFails(t *testing.T) {
	logs := captureCallbackLogs(t)
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	driver.nextSessionID = "steady-session-init-retry"
	driver.initializeErr = errors.New("synthetic mailbox initialization failure")

	start := postStart(t, client, server.URL, testRelay, body)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	_ = provision.Body.Close()
	steady := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	if steady.StatusCode != http.StatusSeeOther || steady.Header.Get("Location") != testReturnURL+"?onboarding_error=unavailable" {
		t.Fatalf("steady callback status = %d", steady.StatusCode)
	}
	_ = steady.Body.Close()
	if logs.String() != "Spaces callback failed stage=initialize_ready category=unavailable\n" {
		t.Fatal("missing initialization category or unexpected private details")
	}

	handler := server.Config.Handler.(*Handler)
	encoded, err := handler.store.GetRecord(t.Context(), readyRecordName(testDID))
	if err != nil {
		t.Fatal(err)
	}
	var ready readyRecord
	if decodeRecord(encoded, &ready) != nil || ready.SessionID != "steady-session-init-retry" {
		t.Fatalf("ready record = %#v", ready)
	}
	driver.initializeErr = nil
	retry := postStart(t, client, server.URL, testRelay, body)
	var status startResponse
	decodeResponse(t, retry, &status)
	if status.Status != statusReady {
		t.Fatalf("retry status = %#v", status)
	}
}

func (d *fakeOAuthDriver) RetireSteady(_ context.Context, _ Account, sessionID string) error {
	d.mu.Lock()
	d.retired = append(d.retired, sessionID)
	err := d.retireErr
	if candidate, ok := d.retireErrs[sessionID]; ok {
		err = candidate
	}
	if err == nil {
		delete(d.readySessions, sessionID)
	}
	hook := d.onRetire
	d.mu.Unlock()
	if hook != nil {
		hook(sessionID)
	}
	return err
}

func (d *fakeOAuthDriver) RetireProvisioning(_ context.Context, _ Account, sessionID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.provisionRetired = append(d.provisionRetired, sessionID)
	return d.retireProvisionErr
}

func (d *fakeOAuthDriver) ClientMetadata(path string) (oauth.ClientMetadata, bool) {
	metadata, ok := d.metadata[path]
	return metadata, ok
}

func TestBrokerCompletesSeparateProvisioningAndSteadyOAuthThenReportsReady(t *testing.T) {
	server, driver, vaultPath := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	start := postStart(t, client, server.URL, testRelay, body)
	if start.StatusCode != http.StatusOK {
		t.Fatalf("start status = %d, body = %s", start.StatusCode, readBody(start))
	}
	var started startResponse
	decodeResponse(t, start, &started)
	if started.Version != 1 || started.Status != statusAuthorizationRequired || !strings.HasPrefix(started.AuthorizationURL, server.URL+"/onboarding/") {
		t.Fatalf("start response = %#v", started)
	}
	for _, forbidden := range []string{testDID, testHandle, testRelay} {
		if strings.Contains(started.AuthorizationURL, forbidden) {
			t.Fatalf("browser URL leaked %q", forbidden)
		}
	}

	entry := get(t, client, started.AuthorizationURL)
	if entry.StatusCode != http.StatusSeeOther || entry.Header.Get("Location") != "https://spaces-alpha.host.bsky.network/oauth/authorize?request_uri=opaque-provision" {
		t.Fatalf("entry status = %d, location = %q", entry.StatusCode, entry.Header.Get("Location"))
	}
	_ = entry.Body.Close()
	replay := get(t, client, started.AuthorizationURL)
	if replay.StatusCode != http.StatusSeeOther || replay.Header.Get("Location") != testReturnURL+"?onboarding_error=expired" {
		t.Fatalf("entry replay status = %d", replay.StatusCode)
	}
	_ = replay.Body.Close()

	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	if provision.StatusCode != http.StatusSeeOther || provision.Header.Get("Location") != "https://spaces-alpha.host.bsky.network/oauth/authorize?request_uri=opaque-steady" {
		t.Fatalf("provision callback = %d, location = %q", provision.StatusCode, provision.Header.Get("Location"))
	}
	_ = provision.Body.Close()

	steady := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	if steady.StatusCode != http.StatusSeeOther || steady.Header.Get("Location") != testReturnURL {
		t.Fatalf("steady callback = %d, location = %q", steady.StatusCode, steady.Header.Get("Location"))
	}
	_ = steady.Body.Close()

	ready := postStart(t, client, server.URL, testRelay, body)
	var status startResponse
	decodeResponse(t, ready, &status)
	if status != (startResponse{Version: 1, Status: statusReady}) {
		t.Fatalf("ready response = %#v", status)
	}
	ready = postStart(t, client, server.URL, testRelay, body)
	decodeResponse(t, ready, &status)
	if status != (startResponse{Version: 1, Status: statusReady}) {
		t.Fatalf("second login did not recheck ready grant: %#v", status)
	}
	driver.mu.Lock()
	if driver.checkCalls != 2 {
		t.Fatalf("fresh proof calls after two ready logins = %d", driver.checkCalls)
	}
	driver.checkErr = errors.New("synthetic transient proof failure")
	driver.mu.Unlock()
	failedLogin := postStart(t, client, server.URL, testRelay, body)
	if failedLogin.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("transient proof failure status = %d", failedLogin.StatusCode)
	}
	_ = failedLogin.Body.Close()
	if _, err := server.Config.Handler.(*Handler).store.GetRecord(t.Context(), readyRecordName(testDID)); err != nil {
		t.Fatalf("transient login proof failure removed healthy ready grant: %v", err)
	}

	driver.mu.Lock()
	events := strings.Join(driver.events, "|")
	driver.mu.Unlock()
	wantEvents := "start-provision:" + testHandle + "|finish-provision:" + testHandle + ":" + driver.provisionState + "|start-steady:" + testHandle + "|finish-steady:" + testHandle + ":" + driver.steadyState
	if events != wantEvents {
		t.Fatalf("events = %s", events)
	}
	onDisk, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range []string{testDID, testHandle, "steady-session", driver.provisionState, driver.steadyState} {
		if bytes.Contains(onDisk, []byte(plaintext)) {
			t.Fatalf("encrypted broker store leaked %q", plaintext)
		}
	}
}

func TestBrokerReportsExactAuthorityTargetOnlyAfterLiveReadyProof(t *testing.T) {
	target := authorityv3.Target{
		ProviderID: "official-spaces-transport@synthetic", Origin: "https://spaces-alpha.host.bsky.network",
		SpaceURI: "at://" + testDID + "/space/email.atmos.mailbox/primary", RepoDID: testDID,
		Epoch: "synthetic", AuthorityCertificateSHA256: strings.Repeat("a", 64),
		AuthorityCertificateGeneration: authorityv3.AuthorityGeneration,
	}
	resolver := &fakeAuthorityTargetResolver{target: target}
	server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{{
		DID: testDID, Handle: testHandle,
		PDSOrigin: target.Origin, SpaceKey: "primary",
	}}, resolver)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	start := postStart(t, client, server.URL, testRelay, body)
	var authorizationRequired startResponse
	decodeResponse(t, start, &authorizationRequired)
	if authorizationRequired.Status != statusAuthorizationRequired || authorizationRequired.AuthorityTarget != nil || resolver.calls != 0 {
		t.Fatalf("authorization-required response=%#v target_calls=%d", authorizationRequired, resolver.calls)
	}
	completeOAuth(t, client, server, driver, authorizationRequired.AuthorizationURL)

	ready := postStart(t, client, server.URL, testRelay, body)
	var status startResponse
	decodeResponse(t, ready, &status)
	if status.Status != statusReady || status.AuthorityTarget == nil || *status.AuthorityTarget != target || resolver.calls != 1 {
		t.Fatalf("ready response=%#v target_calls=%d", status, resolver.calls)
	}

	resolver.err = errors.New("synthetic target unavailable")
	failed := postStart(t, client, server.URL, testRelay, body)
	defer failed.Body.Close()
	if failed.StatusCode != http.StatusServiceUnavailable || resolver.calls != 2 {
		t.Fatalf("target failure status=%d calls=%d body=%s", failed.StatusCode, resolver.calls, readBody(failed))
	}
}

func TestReadyResponseWireFixturePinsCredentialFreeExactTarget(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "ready-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var response startResponse
	if err := decodeStrictBounded(bytes.NewReader(data), maxStartBodyBytes, &response); err != nil {
		t.Fatal(err)
	}
	if response.Version != 1 || response.Status != statusReady || response.AuthorizationURL != "" ||
		response.AuthorityTarget == nil || response.AuthorityTarget.RepoDID != "did:web:mail.example.com" ||
		response.AuthorityTarget.Origin != "https://pds.example" ||
		response.AuthorityTarget.AuthorityCertificateGeneration != authorityv3.AuthorityGeneration {
		t.Fatalf("fixture response=%#v", response)
	}
	for _, forbidden := range []string{"token", "cookie", "password", "authorizationCode", "sessionId"} {
		if bytes.Contains(bytes.ToLower(data), bytes.ToLower([]byte(forbidden))) {
			t.Fatalf("wire fixture contains credential-shaped field %q", forbidden)
		}
	}
}

func TestBrokerStartRequiresBearerStrictJSONAndExactAllowlist(t *testing.T) {
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	valid := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	tests := []struct {
		name, token, body string
		status            int
	}{
		{name: "missing bearer", body: valid, status: http.StatusUnauthorized},
		{name: "wrong bearer", token: "wrong", body: valid, status: http.StatusUnauthorized},
		{name: "unknown field", token: testRelay, body: strings.TrimSuffix(valid, "}") + ",\"pds\":\"https://evil\"}", status: http.StatusBadRequest},
		{name: "wrong version", token: testRelay, body: strings.Replace(valid, "\"version\":1", "\"version\":2", 1), status: http.StatusBadRequest},
		{name: "other did", token: testRelay, body: strings.Replace(valid, testDID, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", 1), status: http.StatusForbidden},
		{name: "other handle", token: testRelay, body: strings.Replace(valid, testHandle, "other.spaces-alpha.bsky.network", 1), status: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := postStart(t, client, server.URL, test.token, test.body)
			defer response.Body.Close()
			if response.StatusCode != test.status {
				t.Fatalf("status = %d, want %d", response.StatusCode, test.status)
			}
			if response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("cache control = %q", response.Header.Get("Cache-Control"))
			}
		})
	}
}

func TestBrokerStartTreatsHandleAsAdvisoryForExactDID(t *testing.T) {
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	response := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":""}`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("DID-only start status = %d, body = %s", response.StatusCode, readBody(response))
	}
}

func TestBrokerStartExactMatchesVerifiedPDSOriginWhenProvided(t *testing.T) {
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	matching := postStart(t, client, server.URL, testRelay,
		`{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`","pdsOrigin":"https://spaces-alpha.host.bsky.network"}`)
	defer matching.Body.Close()
	if matching.StatusCode != http.StatusOK {
		t.Fatalf("verified PDS start status=%d body=%s", matching.StatusCode, readBody(matching))
	}

	for name, origin := range map[string]string{
		"other PDS":        "https://pds.example.com",
		"origin with path": "https://spaces-alpha.host.bsky.network/x",
		"insecure PDS":     "http://spaces-alpha.host.bsky.network",
	} {
		t.Run(name, func(t *testing.T) {
			response := postStart(t, client, server.URL, testRelay,
				`{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`","pdsOrigin":"`+origin+`"}`)
			defer response.Body.Close()
			if response.StatusCode != http.StatusForbidden {
				t.Fatalf("mismatched verified PDS status=%d body=%s", response.StatusCode, readBody(response))
			}
		})
	}
}

func TestBrokerStartAdmitsUnknownDIDOnlyThroughVerifiedPDSController(t *testing.T) {
	directory, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	admitter := &fakeAccountAdmitter{
		directory: directory,
		account:   Account{SpaceKey: "primary"},
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		BrokerOrigin: "https://inbox.comail.at", RelayToken: testRelay, ReturnURL: testReturnURL,
		Directory: directory, Admitter: admitter,
	}, store, &fakeOAuthDriver{readySessions: map[string]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", strings.NewReader(
		`{"version":1,"did":"did:web:mail.example.com","handle":"","pdsOrigin":"https://pds.example.com"}`,
	))
	request.Header.Set("Authorization", "Bearer "+testRelay)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || admitter.calls != 1 || admitter.pdsOrigin != "https://pds.example.com" {
		t.Fatalf("status=%d calls=%d pds=%q body=%s", response.Code, admitter.calls, admitter.pdsOrigin, response.Body.String())
	}

	missingIssuer := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", strings.NewReader(
		`{"version":1,"did":"did:web:other.example.com","handle":""}`,
	))
	missingIssuer.Header.Set("Authorization", "Bearer "+testRelay)
	missingIssuer.Header.Set("Content-Type", "application/json")
	missingResponse := httptest.NewRecorder()
	handler.ServeHTTP(missingResponse, missingIssuer)
	if missingResponse.Code != http.StatusForbidden || admitter.calls != 1 {
		t.Fatalf("missing issuer status=%d calls=%d", missingResponse.Code, admitter.calls)
	}

	admitter.err = errors.New("synthetic activation failure")
	failed := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", strings.NewReader(
		`{"version":1,"did":"did:web:failed.example.com","handle":"","pdsOrigin":"https://pds.example.com"}`,
	))
	failed.Header.Set("Authorization", "Bearer "+testRelay)
	failed.Header.Set("Content-Type", "application/json")
	failedResponse := httptest.NewRecorder()
	handler.ServeHTTP(failedResponse, failed)
	if failedResponse.Code != http.StatusServiceUnavailable || admitter.calls != 2 {
		t.Fatalf("failed live-check admission status=%d calls=%d", failedResponse.Code, admitter.calls)
	}
	if _, ok := directory.Resolve("did:web:failed.example.com", ""); ok {
		t.Fatal("failed live-check admission became request-addressable")
	}
	if strings.Contains(failedResponse.Body.String(), "admission_full") {
		t.Fatalf("activation failure was reported as full: %s", failedResponse.Body.String())
	}

	admitter.err = ErrAdmissionFull
	full := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", strings.NewReader(
		`{"version":1,"did":"did:web:full.example.com","handle":"","pdsOrigin":"https://pds.example.com"}`,
	))
	full.Header.Set("Authorization", "Bearer "+testRelay)
	full.Header.Set("Content-Type", "application/json")
	fullResponse := httptest.NewRecorder()
	handler.ServeHTTP(fullResponse, full)
	if fullResponse.Code != http.StatusServiceUnavailable || fullResponse.Header().Get("Content-Type") != "application/json" ||
		fullResponse.Body.String() != `{"version":2,"error":"admission_full"}`+"\n" {
		t.Fatalf("full admission status=%d body=%q", fullResponse.Code, fullResponse.Body.String())
	}
	admitter.err = nil
	groupRequest := func(version int, did string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(startRequest{GroupMail: true, Version: version, DID: did, PDSOrigin: "https://pds.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+testRelay)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if res := groupRequest(1, "did:web:mail.example.com"); res.Code != 403 {
		t.Fatalf("reused personal account for group: %d", res.Code)
	}
	if res := groupRequest(2, "did:web:second.example.com"); res.Code != 400 {
		t.Fatalf("accepted interactive group request: %d", res.Code)
	}
	if res := groupRequest(1, "did:web:group.example.com"); res.Code != 200 {
		t.Fatalf("group start: %d", res.Code)
	}
	group, ok := directory.Resolve("did:web:group.example.com", "")
	if !ok || !group.GroupMail {
		t.Fatal("group admitted as a personal account")
	}

}

func TestBrokerResolvesAccountsAddedToDirectoryAfterStartup(t *testing.T) {
	directory, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	driver := &fakeOAuthDriver{readySessions: map[string]bool{}}
	handler, err := New(Config{
		BrokerOrigin: "https://inbox.comail.at", RelayToken: testRelay,
		ReturnURL: testReturnURL, Directory: directory,
	}, store, driver)
	if err != nil {
		t.Fatal(err)
	}
	handleless := Account{
		DID: "did:web:mail.example.com", PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}
	if added, err := directory.Add(handleless); err != nil || !added {
		t.Fatalf("add handleless account: added=%t err=%v", added, err)
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start",
		strings.NewReader(`{"version":1,"did":"did:web:mail.example.com","handle":""}`))
	request.Header.Set("Authorization", "Bearer "+testRelay)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("dynamic handleless start status=%d body=%s", response.Code, response.Body.String())
	}

	crossed := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start",
		strings.NewReader(`{"version":1,"did":"did:web:mail.example.com","handle":"mail.example.com"}`))
	crossed.Header.Set("Authorization", "Bearer "+testRelay)
	crossed.Header.Set("Content-Type", "application/json")
	crossedResponse := httptest.NewRecorder()
	handler.ServeHTTP(crossedResponse, crossed)
	if crossedResponse.Code != http.StatusForbidden {
		t.Fatalf("invented handle status=%d body=%s", crossedResponse.Code, crossedResponse.Body.String())
	}
}

func TestBrokerKeepsTwoAllowlistedAccountsAndReadyStatesIsolated(t *testing.T) {
	second := Account{
		DID:       "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
		Handle:    "second.spaces-alpha.bsky.network",
		PDSOrigin: "https://spaces-alpha.host.bsky.network",
		SpaceKey:  "primary",
	}
	accounts := []Account{
		{DID: testDID, Handle: testHandle, PDSOrigin: second.PDSOrigin, SpaceKey: "primary"},
		second,
	}
	server, driver, _ := newTestBrokerForAccounts(t, accounts)
	client := noRedirectClient(server.Client())

	for index, account := range accounts {
		body := `{"version":1,"did":"` + account.DID + `","handle":"` + account.Handle + `"}`
		start := postStart(t, client, server.URL, testRelay, body)
		var started startResponse
		decodeResponse(t, start, &started)
		if started.Status != statusAuthorizationRequired {
			t.Fatalf("account %d start = %#v", index, started)
		}
		entry := get(t, client, started.AuthorizationURL)
		if entry.StatusCode != http.StatusSeeOther {
			t.Fatalf("account %d entry status = %d", index, entry.StatusCode)
		}
		_ = entry.Body.Close()
		provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
		if provision.StatusCode != http.StatusSeeOther {
			t.Fatalf("account %d provisioning status = %d", index, provision.StatusCode)
		}
		_ = provision.Body.Close()
		driver.mu.Lock()
		driver.nextSessionID = fmt.Sprintf("steady-session-%d", index+1)
		driver.mu.Unlock()
		steady := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
		if steady.StatusCode != http.StatusSeeOther {
			t.Fatalf("account %d steady status = %d", index, steady.StatusCode)
		}
		_ = steady.Body.Close()
	}

	handler := server.Config.Handler.(*Handler)
	for index, account := range accounts {
		encoded, err := handler.store.GetRecord(t.Context(), readyRecordName(account.DID))
		if err != nil {
			t.Fatalf("account %d ready record: %v", index, err)
		}
		var ready readyRecord
		if decodeRecord(encoded, &ready) != nil || ready.AccountFingerprint != accountFingerprint(account) ||
			ready.SessionID != fmt.Sprintf("steady-session-%d", index+1) {
			t.Fatalf("account %d ready state = %#v", index, ready)
		}
	}

	crossed := postStart(t, client, server.URL, testRelay,
		`{"version":1,"did":"`+accounts[0].DID+`","handle":"`+accounts[1].Handle+`"}`)
	defer crossed.Body.Close()
	if crossed.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-account identity status = %d", crossed.StatusCode)
	}
}

func TestBrokerRejectsMoreThanDocumentedAccountBound(t *testing.T) {
	accounts := make([]Account, MaxExplicitAccounts+1)
	for index := range accounts {
		accounts[index] = Account{
			DID:       fmt.Sprintf("did:web:user-%03d.example.com", index),
			Handle:    fmt.Sprintf("user-%03d.example.com", index),
			PDSOrigin: "https://spaces-alpha.host.bsky.network",
			SpaceKey:  "primary",
		}
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := authvault.Create(filepath.Join(directory, "vault"), filepath.Join(directory, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{
		BrokerOrigin: "https://inbox.comail.at", RelayToken: testRelay,
		ReturnURL: testReturnURL, Accounts: accounts,
	}, store, &fakeOAuthDriver{}); err == nil {
		t.Fatal("broker accepted more than 1024 explicit accounts")
	}
}

func TestBrokerOAuthStateAndBrowserEntryAreSingleUse(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	start := postStart(t, client, server.URL, testRelay, body)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()
	callbackURL := server.URL + "/oauth/provision/callback?state=" + url.QueryEscape(driver.provisionState) + "&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=one"
	first := get(t, client, callbackURL)
	_ = first.Body.Close()
	replay := get(t, client, callbackURL)
	defer replay.Body.Close()
	if replay.StatusCode != http.StatusSeeOther || replay.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatalf("OAuth state replay status = %d", replay.StatusCode)
	}
}

func TestBrokerConsumesHostedAlphaOAuthErrorCallbackWithIssuer(t *testing.T) {
	logs := captureCallbackLogs(t)
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	start := postStart(t, client, server.URL, testRelay, body)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()

	driver.provisionErr = errors.New("authorization denied")
	callbackURL := server.URL + "/oauth/provision/callback?state=" + url.QueryEscape(driver.provisionState) +
		"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&error=access_denied&error_description=denied"
	first := get(t, client, callbackURL)
	if first.StatusCode != http.StatusSeeOther || first.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatalf("OAuth error callback status = %d, body = %s", first.StatusCode, readBody(first))
	}
	_ = first.Body.Close()
	replay := get(t, client, callbackURL)
	if replay.StatusCode != http.StatusSeeOther || replay.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatalf("OAuth error callback replay status = %d", replay.StatusCode)
	}
	_ = replay.Body.Close()

	driver.mu.Lock()
	events := append([]string(nil), driver.events...)
	driver.mu.Unlock()
	finishEvents := 0
	for _, event := range events {
		if strings.HasPrefix(event, "finish-provision:") {
			finishEvents++
		}
	}
	if got := logs.String(); got != "Spaces callback failed stage=provider_error_reply category=unknown step=none upstream_status=0 cause_type=*errors.errorString oauth_error=access_denied\nSpaces callback failed stage=callback_state category=not_found\n" {
		t.Fatal("expected only fixed provider-reply and missing state diagnostics")
	}
	if finishEvents != 1 {
		t.Fatalf("finish provisioning events = %d, want one consumed callback; events=%v", finishEvents, events)
	}
}

func TestBrokerRejectsMalformedCallbackWithoutLoggingInput(t *testing.T) {
	logs := captureCallbackLogs(t)
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	response := get(t, client, server.URL+"/oauth/steady/callback?code=private-code")
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatal("expected the access error redirect")
	}
	if logs.String() != "Spaces callback failed stage=callback_input category=invalid_request\n" {
		t.Fatal("expected only the callback input stage and category")
	}
}

func TestValidCallbackValuesRejectsAmbiguousOrUnsafeShapes(t *testing.T) {
	tests := []struct {
		name   string
		values url.Values
		valid  bool
	}{
		{name: "success", values: url.Values{"state": {"state"}, "iss": {"https://spaces-alpha.host.bsky.network"}, "code": {"code"}}, valid: true},
		{name: "error without issuer", values: url.Values{"state": {"state"}, "error": {"access_denied"}}, valid: true},
		{name: "hosted alpha error with issuer", values: url.Values{"state": {"state"}, "iss": {"https://spaces-alpha.host.bsky.network"}, "error": {"access_denied"}, "error_description": {"denied"}}, valid: true},
		{name: "code and error", values: url.Values{"state": {"state"}, "iss": {"https://spaces-alpha.host.bsky.network"}, "code": {"code"}, "error": {"access_denied"}}},
		{name: "error description without error", values: url.Values{"state": {"state"}, "iss": {"https://spaces-alpha.host.bsky.network"}, "code": {"code"}, "error_description": {"denied"}}},
		{name: "empty error", values: url.Values{"state": {"state"}, "error": {""}}},
		{name: "empty issuer", values: url.Values{"state": {"state"}, "iss": {""}, "error": {"access_denied"}}},
		{name: "duplicate issuer", values: url.Values{"state": {"state"}, "iss": {"one", "two"}, "error": {"access_denied"}}},
		{name: "unknown parameter", values: url.Values{"state": {"state"}, "error": {"access_denied"}, "unexpected": {"value"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validCallbackValues(test.values); got != test.valid {
				t.Fatalf("validCallbackValues() = %v, want %v", got, test.valid)
			}
		})
	}
}

func TestBrokerServesOnlyConfiguredOpaqueClientMetadata(t *testing.T) {
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	metadataPath := "/oauth/client/h8sKQ2eMv7/provision.json"
	response := get(t, client, server.URL+metadataPath)
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("metadata status = %d, content type = %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	var metadata oauth.ClientMetadata
	decodeResponse(t, response, &metadata)
	if metadata.ClientID != server.URL+metadataPath || strings.Contains(metadata.ClientID, testDID) || strings.Contains(metadata.ClientID, testHandle) {
		t.Fatalf("metadata = %#v", metadata)
	}
	missing := get(t, client, server.URL+"/oauth/client/not-configured.json")
	defer missing.Body.Close()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("missing metadata status = %d", missing.StatusCode)
	}
}

func TestBrokerRetainsReadySessionOnTransientLiveProofFailure(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	authorizeTestBrokerOnce(t, server, driver, client, body)

	driver.checkErr = errors.New("temporary provider outage")
	transient := postStart(t, client, server.URL, testRelay, body)
	defer transient.Body.Close()
	if transient.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("transient proof status = %d", transient.StatusCode)
	}
	driver.checkErr = nil
	ready := postStart(t, client, server.URL, testRelay, body)
	var status startResponse
	decodeResponse(t, ready, &status)
	if status.Status != statusReady {
		t.Fatalf("retained ready status = %#v", status)
	}
}

func TestBrokerAtomicallyReplacesAndRetiresPriorSteadySession(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "cleanup succeeds", true: "cleanup retained for retry"}[cleanupFails], func(t *testing.T) {
			server, driver, _ := newTestBroker(t)
			client := noRedirectClient(server.Client())
			body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
			authorizeTestBrokerOnce(t, server, driver, client, body)

			driver.checkErr = ErrSteadyReauthorizationRequired
			driver.nextSessionID = "steady-session-2"
			if cleanupFails {
				driver.retireErr = errors.New("revocation provider unavailable")
			}
			authorizeTestBrokerOnce(t, server, driver, client, body)

			handler := server.Config.Handler.(*Handler)
			handler.background.Wait()
			encoded, err := handler.store.GetRecord(t.Context(), readyRecordName(testDID))
			if err != nil {
				t.Fatal(err)
			}
			var ready readyRecord
			if decodeRecord(encoded, &ready) != nil || ready.SessionID != "steady-session-2" {
				t.Fatalf("ready record = %#v", ready)
			}
			wantRetired := 0
			if cleanupFails {
				wantRetired = 1
			}
			if len(ready.RetiredSessionIDs) != wantRetired || len(driver.retired) != 1 || driver.retired[0] != "steady-session" {
				t.Fatalf("ready=%#v retire attempts=%v", ready, driver.retired)
			}
		})
	}
}

func TestBrokerRedirectsBeforeRevokingReplacedSession(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	authorizeTestBrokerOnce(t, server, driver, client, body)

	release := make(chan struct{})
	driver.onRetire = func(string) { <-release }
	driver.checkErr = ErrSteadyReauthorizationRequired
	driver.nextSessionID = "steady-session-2"
	// The helper fails unless the callback redirects, and revocation is still
	// blocked here, so the redirect cannot have waited for it.
	authorizeTestBrokerOnce(t, server, driver, client, body)
	close(release)

	handler := server.Config.Handler.(*Handler)
	handler.background.Wait()
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if len(driver.retired) != 1 || driver.retired[0] != "steady-session" {
		t.Fatalf("retire attempts = %v", driver.retired)
	}
}

func TestBrokerRetainsFailedNewSessionUntilRevocationSucceeds(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"

	start := postStart(t, client, server.URL, testRelay, body)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	_ = provision.Body.Close()

	driver.finishErr = errors.New("live proof rejected")
	driver.retireErr = errors.New("revocation provider unavailable")
	steady := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	if steady.StatusCode != http.StatusSeeOther || steady.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatalf("steady callback status = %d", steady.StatusCode)
	}
	_ = steady.Body.Close()

	handler := server.Config.Handler.(*Handler)
	name := discardedRecordName(testDID)
	encoded, err := handler.store.GetRecord(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	var discarded discardedRecord
	if decodeRecord(encoded, &discarded) != nil || len(discarded.SessionIDs) != 1 || discarded.SessionIDs[0] != "steady-session" {
		t.Fatalf("discarded record = %#v", discarded)
	}

	driver.finishErr = nil
	driver.retireErr = nil
	retry := postStart(t, client, server.URL, testRelay, body)
	_ = retry.Body.Close()
	encoded, err = handler.store.GetRecord(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if decodeRecord(encoded, &discarded) != nil || len(discarded.SessionIDs) != 0 {
		t.Fatalf("discarded cleanup record = %#v", discarded)
	}
	if len(driver.retired) < 2 || driver.retired[len(driver.retired)-1] != "steady-session" {
		t.Fatalf("retirement attempts = %v", driver.retired)
	}
}

func TestBrokerRetainsFailedProvisioningCleanupUntilRetrySucceeds(t *testing.T) {
	server, driver, vaultPath := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	start := postStart(t, client, server.URL, testRelay, body)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()

	driver.provisionSessionID = "retained-provisioning-session"
	driver.provisionErr = errors.New("provisioning grant revocation unconfirmed")
	driver.retireProvisionErr = errors.New("revocation provider unavailable")
	callback := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	bodyText := readBody(callback)
	_ = callback.Body.Close()
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != testReturnURL+"?onboarding_error=access" {
		t.Fatalf("provisioning callback status=%d body=%s", callback.StatusCode, bodyText)
	}
	if strings.Contains(bodyText, driver.provisionSessionID) {
		t.Fatal("callback response leaked the opaque retained provisioning session ID")
	}

	handler := server.Config.Handler.(*Handler)
	name := provisioningDiscardedRecordName(testDID)
	encoded, err := handler.store.GetRecord(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	var discarded discardedRecord
	if decodeRecord(encoded, &discarded) != nil || len(discarded.SessionIDs) != 1 || discarded.SessionIDs[0] != driver.provisionSessionID {
		t.Fatalf("discarded provisioning record = %#v", discarded)
	}

	driver.provisionErr = nil
	driver.retireProvisionErr = nil
	reopened, err := authvault.Open(vaultPath, filepath.Join(filepath.Dir(vaultPath), "key"))
	if err != nil {
		t.Fatal(err)
	}
	restartedServer := httptest.NewUnstartedServer(nil)
	restartedOrigin := "http://" + restartedServer.Listener.Addr().String()
	restarted, err := New(Config{
		BrokerOrigin: restartedOrigin, RelayToken: testRelay, ReturnURL: testReturnURL, AllowHTTP: true,
		Accounts: handler.directory.Snapshot(),
	}, reopened, driver)
	if err != nil {
		t.Fatal(err)
	}
	restartedServer.Config.Handler = restarted
	restartedServer.Start()
	defer restartedServer.Close()
	retry := postStart(t, noRedirectClient(restartedServer.Client()), restartedServer.URL, testRelay, body)
	_ = retry.Body.Close()
	encoded, err = restarted.store.GetRecord(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if decodeRecord(encoded, &discarded) != nil || len(discarded.SessionIDs) != 0 {
		t.Fatalf("discarded provisioning cleanup record = %#v", discarded)
	}
	driver.mu.Lock()
	retired := append([]string(nil), driver.provisionRetired...)
	driver.mu.Unlock()
	if len(retired) < 2 || retired[len(retired)-1] != driver.provisionSessionID {
		t.Fatalf("provisioning retirement attempts = %v", retired)
	}
}

func TestBrokerFailsClosedWithoutLeakingHandleWhenProvisioningQueueWriteFails(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := "{\"version\":1,\"did\":\"" + testDID + "\",\"handle\":\"" + testHandle + "\"}"
	start := postStart(t, client, server.URL, testRelay, body)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()

	handler := server.Config.Handler.(*Handler)
	handler.store = &provisioningQueueFailureStore{RecordStore: handler.store}
	driver.provisionSessionID = "must-not-leak-provisioning-session"
	driver.provisionErr = errors.New("remote revocation unconfirmed")
	callback := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	bodyText := readBody(callback)
	_ = callback.Body.Close()
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != testReturnURL+"?onboarding_error=unavailable" {
		t.Fatalf("queue failure status=%d body=%s", callback.StatusCode, bodyText)
	}
	if strings.Contains(bodyText, driver.provisionSessionID) {
		t.Fatal("queue failure response leaked the opaque retained provisioning session ID")
	}
}

func TestBrokerDurableAccountStateSurvivesHandleChange(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	body := `{"version":1,"did":"` + testDID + `","handle":"` + testHandle + `"}`
	authorizeTestBrokerOnce(t, server, driver, client, body)

	handler := server.Config.Handler.(*Handler)
	changedHandle := "renamed.spaces-alpha.bsky.network"
	account, ok := handler.directory.Resolve(testDID, "")
	if !ok {
		t.Fatal("configured account not found")
	}
	account.Handle = changedHandle
	if _, err := handler.directory.Add(account); err != nil {
		t.Fatal(err)
	}
	ready := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"`+changedHandle+`"}`)
	var status startResponse
	decodeResponse(t, ready, &status)
	if status != (startResponse{Version: 1, Status: statusReady}) {
		t.Fatalf("renamed account status = %#v", status)
	}

	if err := handler.enqueueDiscarded(t.Context(), account, "discarded-before-handle-change"); err != nil {
		t.Fatal(err)
	}
	driver.readySessions["discarded-before-handle-change"] = true
	account.Handle = "renamed-again.spaces-alpha.bsky.network"
	if _, err := handler.directory.Add(account); err != nil {
		t.Fatal(err)
	}
	cleanup := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"renamed-again.spaces-alpha.bsky.network"}`)
	_ = cleanup.Body.Close()
	driver.mu.Lock()
	retired := append([]string(nil), driver.retired...)
	driver.mu.Unlock()
	if !slices.Contains(retired, "discarded-before-handle-change") {
		t.Fatalf("discarded state was stranded by handle change; retire attempts=%v", retired)
	}
}

func TestBrokerRevokeRequiresBearerStrictBoundedExactDID(t *testing.T) {
	server, _, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	valid := `{"version":1,"did":"` + testDID + `"}`
	tests := []struct {
		name, token, body string
		status            int
	}{
		{name: "missing bearer", body: valid, status: http.StatusUnauthorized},
		{name: "wrong bearer", token: "wrong", body: valid, status: http.StatusUnauthorized},
		{name: "unknown field", token: testRelay, body: strings.TrimSuffix(valid, "}") + `,"handle":"` + testHandle + `"}`, status: http.StatusBadRequest},
		{name: "wrong version", token: testRelay, body: strings.Replace(valid, `"version":1`, `"version":2`, 1), status: http.StatusBadRequest},
		{name: "other did", token: testRelay, body: strings.Replace(valid, testDID, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", 1), status: http.StatusForbidden},
		{name: "oversized", token: testRelay, body: valid + strings.Repeat(" ", maxRevokeBodyBytes), status: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := postRevoke(t, client, server.URL, test.token, test.body)
			defer response.Body.Close()
			if response.StatusCode != test.status {
				t.Fatalf("status = %d, want %d, body=%s", response.StatusCode, test.status, readBody(response))
			}
		})
	}
}

func TestBrokerRevokeConfirmsActiveRetiredAndDiscardedBeforeDeletingState(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	handler := server.Config.Handler.(*Handler)
	account, _ := handler.directory.Resolve(testDID, "")
	putReadyRecord(t, handler.store, account, "active", []string{"retired-one", "retired-two"})
	putDiscardedRecord(t, handler.store, account, []string{"discarded-one", "discarded-two"})
	putProvisioningDiscardedRecord(t, handler.store, account, []string{"provisioning-one"})
	for _, sessionID := range []string{"active", "retired-one", "retired-two", "discarded-one", "discarded-two"} {
		driver.readySessions[sessionID] = true
	}

	mark := watchForgets(t)
	response := postRevoke(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`"}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", response.StatusCode, readBody(response))
	}
	if got := forgottenAfter(mark); !slices.Equal(got, []officialspaces.ForgetScope{{DID: testDID}}) {
		t.Fatalf("revoke kept cached mail: forgot %+v", got)
	}
	var result revokeResponse
	decodeResponse(t, response, &result)
	if result != (revokeResponse{Version: 1, Status: statusRevoked}) {
		t.Fatalf("revoke response=%#v", result)
	}
	for _, name := range []string{readyRecordName(testDID), discardedRecordName(testDID), provisioningDiscardedRecordName(testDID)} {
		if _, err := handler.store.GetRecord(t.Context(), name); !errors.Is(err, authvault.ErrNotFound) {
			t.Fatalf("revoked state %q remains: %v", name, err)
		}
	}
	driver.mu.Lock()
	retired := append([]string(nil), driver.retired...)
	driver.mu.Unlock()
	for _, sessionID := range []string{"active", "retired-one", "retired-two", "discarded-one", "discarded-two"} {
		if !slices.Contains(retired, sessionID) {
			t.Fatalf("session %q was not revoked; attempts=%v", sessionID, retired)
		}
	}
	if !slices.Contains(driver.provisionRetired, "provisioning-one") {
		t.Fatalf("provisioning session was not revoked; attempts=%v", driver.provisionRetired)
	}
}

func TestBrokerRevokeRetainsStateWhenAnyRemoteRevocationIsUnconfirmed(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	handler := server.Config.Handler.(*Handler)
	account, _ := handler.directory.Resolve(testDID, "")
	putReadyRecord(t, handler.store, account, "active", []string{"must-retry"})
	putDiscardedRecord(t, handler.store, account, []string{"discarded-must-retry"})
	putProvisioningDiscardedRecord(t, handler.store, account, []string{"provisioning-must-retry"})
	driver.retireProvisionErr = errors.New("provider unavailable")
	driver.retireErrs = map[string]error{
		"must-retry":           errors.New("provider unavailable"),
		"discarded-must-retry": errors.New("provider unavailable"),
	}

	mark := watchForgets(t)
	response := postRevoke(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`"}`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("revoke status=%d body=%s", response.StatusCode, readBody(response))
	}
	if got := forgottenAfter(mark); !slices.Equal(got, []officialspaces.ForgetScope{{DID: testDID}}) {
		t.Fatalf("an incomplete revoke kept cached mail: forgot %+v", got)
	}
	for _, name := range []string{readyRecordName(testDID), discardedRecordName(testDID), provisioningDiscardedRecordName(testDID)} {
		if _, err := handler.store.GetRecord(t.Context(), name); err != nil {
			t.Fatalf("unconfirmed state %q was deleted: %v", name, err)
		}
	}
}

func TestBrokerRevokeCASDoesNotDeleteConcurrentlyReplacedReadyState(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	handler := server.Config.Handler.(*Handler)
	account, _ := handler.directory.Resolve(testDID, "")
	putReadyRecord(t, handler.store, account, "old-active", nil)
	driver.readySessions["old-active"] = true
	driver.readySessions["new-active"] = true
	replacement, err := json.Marshal(readyRecord{
		Version: 1, AccountFingerprint: accountFingerprint(account), SessionID: "new-active",
		RetiredSessionIDs: []string{"old-active"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	var hookErr error
	driver.onRetire = func(sessionID string) {
		if sessionID != "old-active" {
			return
		}
		once.Do(func() {
			hookErr = handler.store.SetRecord(context.Background(), readyRecordName(account.DID), replacement, time.Time{})
		})
	}

	response := postRevoke(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`"}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", response.StatusCode, readBody(response))
	}
	_ = response.Body.Close()
	if hookErr != nil {
		t.Fatalf("concurrent replacement failed: %v", hookErr)
	}
	if _, err := handler.store.GetRecord(t.Context(), readyRecordName(testDID)); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatalf("concurrently replaced state remains after bounded retry: %v", err)
	}
	driver.mu.Lock()
	retired := append([]string(nil), driver.retired...)
	driver.mu.Unlock()
	if !slices.Contains(retired, "new-active") {
		t.Fatalf("concurrent active session was lost rather than revoked; attempts=%v", retired)
	}
}

func TestBrokerFlowAccountFingerprintSurvivesConfigReorder(t *testing.T) {
	server, _, _ := newTestBroker(t)
	handler := server.Config.Handler.(*Handler)
	original, _ := handler.directory.Resolve(testDID, "")
	other := Account{
		DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "other.spaces-alpha.bsky.network",
		PDSOrigin: original.PDSOrigin, SpaceKey: original.SpaceKey,
	}
	if _, err := handler.directory.Add(other); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(flowRecord{Version: 1, AccountFingerprint: accountFingerprint(original)})
	if err != nil {
		t.Fatal(err)
	}
	_, account, err := handler.decodeFlow(encoded)
	if err != nil || account != original {
		t.Fatalf("decoded account=%#v err=%v", account, err)
	}
}

func authorizeTestBrokerOnce(
	t *testing.T,
	server *httptest.Server,
	driver *fakeOAuthDriver,
	client *http.Client,
	body string,
) {
	t.Helper()
	start := postStart(t, client, server.URL, testRelay, body)
	if start.StatusCode != http.StatusOK {
		t.Fatalf("start status = %d, body = %s", start.StatusCode, readBody(start))
	}
	var started startResponse
	decodeResponse(t, start, &started)
	if started.Status != statusAuthorizationRequired {
		t.Fatalf("start response = %#v", started)
	}
	entry := get(t, client, started.AuthorizationURL)
	if entry.StatusCode != http.StatusSeeOther {
		t.Fatalf("entry status = %d", entry.StatusCode)
	}
	_ = entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	if provision.StatusCode != http.StatusSeeOther {
		t.Fatalf("provision callback status = %d", provision.StatusCode)
	}
	_ = provision.Body.Close()
	steady := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	if steady.StatusCode != http.StatusSeeOther {
		t.Fatalf("steady callback status = %d", steady.StatusCode)
	}
	_ = steady.Body.Close()
}

func newTestBroker(t *testing.T) (*httptest.Server, *fakeOAuthDriver, string) {
	t.Helper()
	return newTestBrokerForAccounts(t, []Account{{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}})
}

func newTestBrokerForAccounts(t *testing.T, accounts []Account) (*httptest.Server, *fakeOAuthDriver, string) {
	return newTestBrokerForAccountsAndTargetResolver(t, accounts, nil)
}

func newTestBrokerForAccountsAndTargetResolver(
	t *testing.T,
	accounts []Account,
	targetResolver AuthorityTargetResolver,
) (*httptest.Server, *fakeOAuthDriver, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(dir, "vault")
	store, err := authvault.Create(vaultPath, filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "http://" + server.Listener.Addr().String()
	metadataPath := "/oauth/client/h8sKQ2eMv7/provision.json"
	driver := &fakeOAuthDriver{
		readySessions: map[string]bool{}, provisionState: "oauth-state-provision", steadyState: "oauth-state-steady",
		metadata: map[string]oauth.ClientMetadata{
			metadataPath: {ClientID: origin + metadataPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}},
		},
	}
	handler, err := New(Config{
		BrokerOrigin: origin, RelayToken: testRelay, ReturnURL: testReturnURL, AllowHTTP: true,
		Accounts: accounts, TargetResolver: targetResolver,
	}, store, driver)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return server, driver, vaultPath
}

func completeOAuth(
	t *testing.T,
	client *http.Client,
	server *httptest.Server,
	driver *fakeOAuthDriver,
	entryURL string,
) {
	t.Helper()
	entry := get(t, client, entryURL)
	if entry.StatusCode != http.StatusSeeOther {
		t.Fatalf("browser entry status=%d body=%s", entry.StatusCode, readBody(entry))
	}
	_ = entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+
		url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	if provision.StatusCode != http.StatusSeeOther {
		t.Fatalf("provision callback status=%d body=%s", provision.StatusCode, readBody(provision))
	}
	_ = provision.Body.Close()
	steady := get(t, client, server.URL+"/oauth/steady/callback?state="+
		url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	if steady.StatusCode != http.StatusSeeOther {
		t.Fatalf("steady callback status=%d body=%s", steady.StatusCode, readBody(steady))
	}
	_ = steady.Body.Close()
}

func noRedirectClient(base *http.Client) *http.Client {
	copy := *base
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copy
}

func postStart(t *testing.T, client *http.Client, origin, token, body string, inboxUI ...bool) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, origin+"/v1/onboarding/start", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if len(inboxUI) == 0 || inboxUI[0] {
		request.Header.Set("X-Comail-Onboarding-Errors", "inbox")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func postRevoke(t *testing.T, client *http.Client, origin, token, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, origin+"/v1/onboarding/revoke", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func putReadyRecord(t *testing.T, store RecordStore, account Account, active string, retired []string) {
	t.Helper()
	encoded, err := json.Marshal(readyRecord{
		Version: 1, AccountFingerprint: accountFingerprint(account), SessionID: active,
		RetiredSessionIDs: append([]string(nil), retired...),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetRecord(t.Context(), readyRecordName(accountRecordSubject(account)), encoded, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func putDiscardedRecord(t *testing.T, store RecordStore, account Account, sessions []string) {
	t.Helper()
	encoded, err := json.Marshal(discardedRecord{
		Version: 1, AccountFingerprint: accountFingerprint(account), SessionIDs: append([]string(nil), sessions...),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetRecord(t.Context(), discardedRecordName(accountRecordSubject(account)), encoded, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func putProvisioningDiscardedRecord(t *testing.T, store RecordStore, account Account, sessions []string) {
	t.Helper()
	encoded, err := json.Marshal(discardedRecord{
		Version: 1, AccountFingerprint: accountFingerprint(account), SessionIDs: append([]string(nil), sessions...),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetRecord(t.Context(), provisioningDiscardedRecordName(accountRecordSubject(account)), encoded, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, client *http.Client, target string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func decodeResponse(t *testing.T, response *http.Response, output any) {
	t.Helper()
	defer response.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64*1024))
	if err := decoder.Decode(output); err != nil {
		t.Fatal(err)
	}
}

func readBody(response *http.Response) string {
	if response == nil || response.Body == nil {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	return string(data)
}

func TestEmptyDirectoryRejectsStaleStateWithoutProviderCalls(t *testing.T) {
	logs := captureCallbackLogs(t)
	server, driver, _ := newTestBroker(t)
	handler := server.Config.Handler.(*Handler)
	account, ok := handler.directory.Resolve(testDID, "")
	if !ok {
		t.Fatal("missing test account")
	}
	putReadyRecord(t, handler.store, account, "old-session", nil)
	entryToken := strings.Repeat("A", 43)
	if err := handler.saveOAuthFlow(t.Context(), "entry", entryToken, flowRecord{Version: 1, AccountFingerprint: accountFingerprint(account)}); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"provision", "steady"} {
		if err := handler.saveOAuthFlow(t.Context(), stage, "old-state", flowRecord{Version: 1, AccountFingerprint: accountFingerprint(account)}); err != nil {
			t.Fatal(err)
		}
	}
	empty, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler.directory = empty
	client := noRedirectClient(server.Client())
	response := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`"}`)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("start status = %d", response.StatusCode)
	}
	_ = response.Body.Close()
	response = postRevoke(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`"}`)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("revoke status = %d", response.StatusCode)
	}
	_ = response.Body.Close()
	response = get(t, client, server.URL+"/onboarding/"+entryToken)
	if response.StatusCode != http.StatusSeeOther || !strings.HasPrefix(response.Header.Get("Location"), testReturnURL) {
		t.Fatalf("entry status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	_ = response.Body.Close()
	for _, stage := range []string{"provision", "steady"} {
		response = get(t, client, server.URL+"/oauth/"+stage+"/callback?state=old-state&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=old-code")
		if response.StatusCode != http.StatusSeeOther || !strings.HasPrefix(response.Header.Get("Location"), testReturnURL) {
			t.Fatalf("%s callback status=%d location=%q", stage, response.StatusCode, response.Header.Get("Location"))
		}
		_ = response.Body.Close()
	}
	if logs.String() != strings.Repeat("Spaces callback failed stage=callback_binding category=invalid_binding\n", 2) {
		t.Fatal("expected only the binding stage and category for both callbacks")
	}
	if len(driver.events) != 0 || driver.checkCalls != 0 || driver.initializeCalls != 0 {
		t.Fatalf("provider called: %#v", driver.events)
	}
}

// slowReadyStore fails ready-session installation after a long vault wait.
type slowReadyStore struct{ RecordStore }

func (s slowReadyStore) GetRecord(ctx context.Context, name string) ([]byte, error) {
	if name == readyRecordName(testDID) {
		time.Sleep(2 * discardedCleanupTimeout)
		return nil, errors.New("synthetic vault lock timeout")
	}
	return s.RecordStore.GetRecord(ctx, name)
}

func TestSlowReadyInstallFailureKeepsCleanupHandle(t *testing.T) {
	logs := captureCallbackLogs(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		origin := "https://broker.example.test"
		driver := &fakeOAuthDriver{readySessions: map[string]bool{}, retireErr: errors.New("synthetic revocation outage")}
		account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"}
		handler, err := New(Config{BrokerOrigin: origin, RelayToken: testRelay, ReturnURL: testReturnURL, Accounts: []Account{account}}, slowReadyStore{vault}, driver)
		if err != nil {
			t.Fatal(err)
		}
		flow := flowRecord{Version: 1, AccountFingerprint: accountFingerprint(account), InboxErrorUI: true}
		if err := handler.saveOAuthFlow(t.Context(), "steady", "steady-state", flow); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, origin+"/oauth/steady/callback?state=steady-state&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code", nil)
		handler.ServeHTTP(httptest.NewRecorder(), request)
		if logs.String() != "Spaces callback failed stage=install_session category=storage\n" {
			t.Fatal("missing storage category or unexpected private details")
		}
		encoded, err := vault.GetRecord(t.Context(), discardedRecordName(testDID))
		var discarded discardedRecord
		if err != nil || decodeRecord(encoded, &discarded) != nil || !slices.Contains(discarded.SessionIDs, "steady-session") {
			t.Fatalf("slow installation failure lost its cleanup handle: %v", err)
		}
	})
}

func TestGroupAccountCannotResumeAPersonalMailboxSession(t *testing.T) {
	personal := Account{DID: "did:web:group.example", PDSOrigin: "https://group.example", SpaceKey: "support"}
	group := personal
	group.GroupMail = true
	if accountFingerprint(group) == accountFingerprint(personal) {
		t.Fatal("group and personal credentials share a binding")
	}
	target := authorityTarget(Admission{Account: group})
	if target.Epoch != "atgrp-inbox-mailbox-v1" || target.ProviderID != "official-spaces-transport@"+target.Epoch {
		t.Fatalf("group target: %+v", target)
	}
}
