package oauthcallbackrelay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const (
	testOrigin = "https://inbox.example.test"
	testToken  = "operator-certification-token-0123456789abcdef"
	testState  = "state-0123456789abcdef"
)

func TestMetadataProfilesArePublicGenericAndNarrow(t *testing.T) {
	handler := newTestHandler(t)
	for _, test := range []struct {
		path     string
		callback string
		want     []string
	}{
		{ProvisioningMetadataPath, ProvisioningCallbackPath, []string{"atproto", "space:email.atmos.mailbox", "authority=*", "skey=*", "action=read", "manage=create"}},
		{SteadyMetadataPath, SteadyCallbackPath, []string{"atproto", "blob:message/rfc822", "space:email.atmos.mailbox", "authority=*", "skey=*", "action=read", "action=create"}},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("metadata %s status=%d content-type=%q", test.path, response.Code, response.Header().Get("Content-Type"))
		}
		var metadata struct {
			ClientID      string   `json:"client_id"`
			ClientName    string   `json:"client_name"`
			ClientURI     string   `json:"client_uri"`
			LogoURI       string   `json:"logo_uri"`
			TosURI        string   `json:"tos_uri"`
			PolicyURI     string   `json:"policy_uri"`
			RedirectURIs  []string `json:"redirect_uris"`
			Scope         string   `json:"scope"`
			Application   string   `json:"application_type"`
			DPoPBound     bool     `json:"dpop_bound_access_tokens"`
			AuthMethod    string   `json:"token_endpoint_auth_method"`
			GrantTypes    []string `json:"grant_types"`
			ResponseTypes []string `json:"response_types"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
			t.Fatal(err)
		}
		if metadata.ClientID != testOrigin+test.path || len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != testOrigin+test.callback ||
			metadata.Application != "web" || !metadata.DPoPBound || metadata.AuthMethod != "none" || len(metadata.GrantTypes) != 2 || len(metadata.ResponseTypes) != 1 {
			t.Fatalf("metadata %s = %#v", test.path, metadata)
		}
		if metadata.ClientName != "Comail Inbox" || metadata.ClientURI != testOrigin || metadata.LogoURI != "https://comail.at/cammie-favicon.png" || metadata.TosURI != "https://comail.at/terms" || metadata.PolicyURI != "https://comail.at/privacy" {
			t.Fatalf("missing product identity: %#v", metadata)
		}
		for _, fragment := range test.want {
			if !strings.Contains(metadata.Scope, fragment) {
				t.Fatalf("metadata %s scope %q lacks %q", test.path, metadata.Scope, fragment)
			}
		}
		for _, forbidden := range []string{"did:", "pds.zat.dev", "bsky", "blacksky", "localhost"} {
			if strings.Contains(strings.ToLower(response.Body.String()), forbidden) {
				t.Fatalf("metadata %s contains provider/account-specific value %q", test.path, forbidden)
			}
		}
	}
}

func TestProvisioningMetadataMatchesConcreteProvisioningGrant(t *testing.T) {
	handler := newTestHandler(t)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, ProvisioningMetadataPath, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("metadata status=%d", response.Code)
	}
	var metadata struct {
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}

	const (
		did  = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
		skey = "primary"
	)
	want, err := oauthclient.ProvisioningScopes(did, skey)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Replace(metadata.Scope, "authority=*", "authority="+did, 1)
	got = strings.Replace(got, "skey=*", "skey="+skey, 1)
	if got != strings.Join(want, " ") {
		t.Fatalf("public provisioning scope %q does not match concrete grant %q", got, strings.Join(want, " "))
	}
}

func TestTargetedMetadataDeclaresExactRequestedScopes(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const key = "comail-cert-v3-synthetic"
	query := url.Values{"authority": {did}, "skey": {key}}.Encode()
	for _, profile := range []struct {
		path, callback string
		scopes         func(string, string) ([]string, error)
	}{
		{ProvisioningMetadataPath, ProvisioningCallbackPath, oauthclient.ProvisioningScopes},
		{SteadyMetadataPath, SteadyCallbackPath, oauthclient.MailboxScopes},
	} {
		t.Run(profile.path, func(t *testing.T) {
			handler := newTestHandler(t)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, profile.path+"?"+query, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("metadata status=%d", response.Code)
			}
			var metadata struct {
				ClientID     string   `json:"client_id"`
				Scope        string   `json:"scope"`
				RedirectURIs []string `json:"redirect_uris"`
				DPoPBound    bool     `json:"dpop_bound_access_tokens"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
				t.Fatal(err)
			}
			want, err := profile.scopes(did, key)
			if err != nil {
				t.Fatal(err)
			}
			if metadata.ClientID != testOrigin+profile.path+"?"+query || metadata.Scope != strings.Join(want, " ") || !metadata.DPoPBound || len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != testOrigin+profile.callback {
				t.Fatalf("targeted metadata=%#v", metadata)
			}
			generic := httptest.NewRecorder()
			handler.ServeHTTP(generic, httptest.NewRequest(http.MethodGet, profile.path, nil))
			if generic.Code != http.StatusOK || !strings.Contains(generic.Body.String(), "authority=*") || strings.Contains(generic.Body.String(), did) {
				t.Fatalf("targeted request changed generic metadata: %s", generic.Body.String())
			}
		})
	}
}

func TestTargetedMetadataRejectsAmbiguousOrExpandedQueries(t *testing.T) {
	valid := "authority=did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa&skey=primary"
	for _, query := range []string{
		"authority=*&skey=primary", "authority=did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa&skey=*",
		"authority=invalid&skey=primary", "authority=did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa",
		valid + "&skey=other", valid + "&action=delete", valid + "&redirect_uri=https%3A%2F%2Fother.example",
		"skey=primary&authority=did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa", valid + "&", "authority=%zz&skey=primary", strings.Repeat("a", 4097),
	} {
		response := httptest.NewRecorder()
		newTestHandler(t).ServeHTTP(response, httptest.NewRequest(http.MethodGet, ProvisioningMetadataPath+"?"+query, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("unsafe metadata query %q status=%d", query, response.Code)
		}
	}
}

func TestRegisteredCallbackIsOneTimeAndOperatorOnly(t *testing.T) {
	handler := newTestHandler(t)
	register(t, handler, ProvisioningProfile, testState, testToken, http.StatusNoContent)

	callback := ProvisioningCallbackPath + "?state=" + testState + "&iss=https%3A%2F%2Fpds.example.test&code=cod-0123456789abcdef"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, callback, nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), testState) || strings.Contains(response.Body.String(), "cod-") {
		t.Fatalf("callback status=%d body=%q", response.Code, response.Body.String())
	}

	take(t, handler, ProvisioningProfile, testState, "wrong-token-0123456789abcdef", http.StatusUnauthorized, "")
	query := take(t, handler, ProvisioningProfile, testState, testToken, http.StatusOK, "")
	values, err := url.ParseQuery(query)
	if err != nil || values.Get("state") != testState || values.Get("iss") != "https://pds.example.test" || values.Get("code") != "cod-0123456789abcdef" {
		t.Fatalf("query=%q values=%v err=%v", query, values, err)
	}
	take(t, handler, ProvisioningProfile, testState, testToken, http.StatusGone, "")

	replay := httptest.NewRecorder()
	handler.ServeHTTP(replay, httptest.NewRequest(http.MethodGet, callback, nil))
	if replay.Code != http.StatusGone {
		t.Fatalf("callback replay status=%d", replay.Code)
	}
}

func TestCallbackFailsClosedBeforeRegistrationAcrossStageAndForMalformedValues(t *testing.T) {
	handler := newTestHandler(t)
	valid := "?state=" + testState + "&iss=https%3A%2F%2Fpds.example.test&code=cod-0123456789abcdef"
	for _, test := range []struct {
		name   string
		path   string
		status int
	}{
		{"unregistered", ProvisioningCallbackPath + valid, http.StatusGone},
		{"unknown field", ProvisioningCallbackPath + valid + "&token=secret", http.StatusBadRequest},
		{"duplicate state", ProvisioningCallbackPath + valid + "&state=other-state-012345", http.StatusBadRequest},
		{"code and error", ProvisioningCallbackPath + valid + "&error=access_denied", http.StatusBadRequest},
		{"missing issuer", ProvisioningCallbackPath + "?state=" + testState + "&code=cod-0123456789abcdef", http.StatusBadRequest},
		{"malformed query", ProvisioningCallbackPath + "?state=" + testState + "&iss=%zz&code=cod-0123456789abcdef", http.StatusBadRequest},
		{"fragment unavailable", ProvisioningCallbackPath + "?state=" + testState, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != test.status {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}

	register(t, handler, ProvisioningProfile, testState, testToken, http.StatusNoContent)
	crossStage := httptest.NewRecorder()
	handler.ServeHTTP(crossStage, httptest.NewRequest(http.MethodGet, SteadyCallbackPath+valid, nil))
	if crossStage.Code != http.StatusGone {
		t.Fatalf("cross-stage status=%d", crossStage.Code)
	}
}

func TestErrorCallbackRoundTripsWithoutPublicReflection(t *testing.T) {
	handler := newTestHandler(t)
	register(t, handler, SteadyProfile, testState, testToken, http.StatusNoContent)
	callback := SteadyCallbackPath + "?state=" + testState + "&iss=https%3A%2F%2Fpds.example.test&error=access_denied&error_description=Denied+by+user"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, callback, nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "Denied") || strings.Contains(response.Body.String(), testState) {
		t.Fatalf("callback status=%d body=%q", response.Code, response.Body.String())
	}
	query := take(t, handler, SteadyProfile, testState, testToken, http.StatusOK, "")
	values, err := url.ParseQuery(query)
	if err != nil || values.Get("error") != "access_denied" || values.Get("error_description") != "Denied by user" {
		t.Fatalf("values=%v err=%v", values, err)
	}
}

func TestRegistrationsExpireAndCapacityIsBounded(t *testing.T) {
	now := time.Date(2026, 8, 25, 20, 0, 0, 0, time.UTC)
	handler, err := New(Config{
		Origin: testOrigin, OperatorToken: testToken, TTL: time.Minute, MaxPending: 1,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	register(t, handler, ProvisioningProfile, testState, testToken, http.StatusNoContent)
	register(t, handler, SteadyProfile, "state-fedcba9876543210", testToken, http.StatusServiceUnavailable)
	now = now.Add(2 * time.Minute)
	take(t, handler, ProvisioningProfile, testState, testToken, http.StatusGone, "")
	register(t, handler, SteadyProfile, "state-fedcba9876543210", testToken, http.StatusNoContent)
}

func TestConcurrentCallbackConsumptionHasSingleWinner(t *testing.T) {
	handler := newTestHandler(t)
	register(t, handler, ProvisioningProfile, testState, testToken, http.StatusNoContent)
	callback := ProvisioningCallbackPath + "?state=" + testState + "&iss=https%3A%2F%2Fpds.example.test&code=cod-0123456789abcdef"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, callback, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("callback status=%d", response.Code)
	}

	var wait sync.WaitGroup
	statuses := make(chan int, 8)
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, newOperatorRequest(http.MethodPost, TakePath, testToken, `{"version":1,"profile":"provision","state":"`+testState+`"}`))
			statuses <- response.Code
		}()
	}
	wait.Wait()
	close(statuses)
	successes := 0
	for status := range statuses {
		if status == http.StatusOK {
			successes++
		} else if status != http.StatusGone {
			t.Fatalf("unexpected status=%d", status)
		}
	}
	if successes != 1 {
		t.Fatalf("successful consumers=%d", successes)
	}
}

func TestConfigAndMethodValidation(t *testing.T) {
	for _, config := range []Config{
		{},
		{Origin: "http://inbox.example.test", OperatorToken: testToken, TTL: time.Minute, MaxPending: 1},
		{Origin: testOrigin + "/path", OperatorToken: testToken, TTL: time.Minute, MaxPending: 1},
		{Origin: testOrigin, OperatorToken: "short", TTL: time.Minute, MaxPending: 1},
		{Origin: testOrigin, OperatorToken: testToken, TTL: 0, MaxPending: 1},
		{Origin: testOrigin, OperatorToken: testToken, TTL: time.Minute, MaxPending: 0},
	} {
		if _, err := New(config); err == nil {
			t.Fatalf("invalid config accepted: %#v", config)
		}
	}
	handler := newTestHandler(t)
	for _, path := range []string{ProvisioningMetadataPath, SteadyMetadataPath, ProvisioningCallbackPath, SteadyCallbackPath, RegisterPath, TakePath} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, path, nil))
		if response.Code != http.StatusMethodNotAllowed {
			t.Fatalf("DELETE %s status=%d", path, response.Code)
		}
	}
}

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	handler, err := New(Config{Origin: testOrigin, OperatorToken: testToken, TTL: 5 * time.Minute, MaxPending: 8})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func register(t *testing.T, handler http.Handler, profile Profile, state, token string, status int) {
	t.Helper()
	body := `{"version":1,"profile":"` + string(profile) + `","state":"` + state + `"}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, newOperatorRequest(http.MethodPost, RegisterPath, token, body))
	if response.Code != status {
		t.Fatalf("register status=%d body=%q", response.Code, response.Body.String())
	}
}

func take(t *testing.T, handler http.Handler, profile Profile, state, token string, status int, wantQuery string) string {
	t.Helper()
	body := `{"version":1,"profile":"` + string(profile) + `","state":"` + state + `"}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, newOperatorRequest(http.MethodPost, TakePath, token, body))
	if response.Code != status {
		t.Fatalf("take status=%d body=%q", response.Code, response.Body.String())
	}
	if status != http.StatusOK {
		return ""
	}
	var output struct {
		Version       int    `json:"version"`
		CallbackQuery string `json:"callbackQuery"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &output); err != nil || output.Version != 1 {
		t.Fatalf("take output=%#v err=%v", output, err)
	}
	if wantQuery != "" && output.CallbackQuery != wantQuery {
		t.Fatalf("query=%q want=%q", output.CallbackQuery, wantQuery)
	}
	return output.CallbackQuery
}

func newOperatorRequest(method, path, token, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	return request
}
