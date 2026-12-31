package onboardingbroker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestAdmissionCapacityRequiresBearerAndCountsDurableAdmissions(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	pending := testAdmission(Account{DID: "did:web:mail.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}, "pending", strings.Repeat("a", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{pending}, 7)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{
		BrokerOrigin: "https://inbox.comail.at", RelayToken: testRelay, ReturnURL: testReturnURL,
		Directory: directory, Admitter: &AdmissionController{registry: registry},
	}, store, &fakeOAuthDriver{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/onboarding/capacity", nil)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Errorf("request without bearer returned %d", response.Code)
	}

	req.Header.Set("Authorization", "Bearer "+testRelay)
	response = httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("capacity response %d with cache policy %q", response.Code, response.Header().Get("Cache-Control"))
	}
	var counts map[string]int
	if err := json.Unmarshal(response.Body.Bytes(), &counts); err != nil {
		t.Fatal(err)
	}
	if len(counts) != 3 || counts["version"] != 1 || counts["used"] != 1 || counts["limit"] != 7 {
		t.Fatalf("unexpected capacity response: %v", counts)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/onboarding/capacity?include=accounts", nil)
	response = httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("account comparison without bearer returned %d", response.Code)
	}
	req.Header.Set("Authorization", "Bearer "+testRelay)
	response = httptest.NewRecorder()
	h.ServeHTTP(response, req)
	var inventory struct {
		Used         int
		AdmittedDIDs []string
	}
	if err := json.Unmarshal(response.Body.Bytes(), &inventory); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
		inventory.Used != 1 || !slices.Equal(inventory.AdmittedDIDs, []string{pending.Account.DID}) {
		t.Fatalf("account inventory = %d %+v", response.Code, inventory)
	}

	// Metrics read the same count from memory, so a scrape opens no vault.
	if got := h.AdmittedAccounts(); got != counts["used"] {
		t.Fatalf("metrics count %d differs from the capacity response %d", got, counts["used"])
	}
	second := testAdmission(Account{DID: "did:web:second.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}, "second", strings.Repeat("a", 64))
	if _, err := registry.Admit(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if got := h.AdmittedAccounts(); got != 2 {
		t.Fatalf("metrics count after a second admission is %d, want 2", got)
	}

	for value, want := range map[string]int{"": 7, "4": 4, "1": 1, "9": 7, "0": 7, "-1": 7, "2,000": 7} {
		t.Setenv("COMAIL_SPACES_SIGNUP_LIMIT", value)
		if got := readSignupLimit(7); got != want {
			t.Errorf("signup limit %q gives %d, want %d", value, got, want)
		}
	}
	// Inbox rejects a response with more accounts than places.
	registry.signupLimit = 1
	if got := h.AdmissionLimit(); got != 1 {
		t.Fatalf("metrics limit is %d, want the signup limit", got)
	}
	response = httptest.NewRecorder()
	h.ServeHTTP(response, req)
	var full struct{ Used, Limit int }
	if err := json.Unmarshal(response.Body.Bytes(), &full); err != nil || full.Used != 2 || full.Limit != 2 {
		t.Fatalf("capacity past the signup limit = %+v, %v", full, err)
	}
}
