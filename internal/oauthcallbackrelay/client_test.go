package oauthcallbackrelay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestOperatorClientRegistersAndWaitsForStrictOneTimeCallback(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if request.Method != http.MethodPost || request.URL.Scheme != "https" || request.URL.Host != "inbox.example.test" ||
			request.Header.Get("Authorization") != "Bearer "+testToken || request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected request: %s %s headers=%v", request.Method, request.URL, request.Header)
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || !strings.Contains(string(body), `"profile":"provision"`) || !strings.Contains(string(body), testState) {
			t.Fatalf("body=%q err=%v", body, err)
		}
		switch calls {
		case 1:
			if request.URL.Path != RegisterPath {
				t.Fatalf("register path=%q", request.URL.Path)
			}
			return newOperatorResponse(http.StatusNoContent, ""), nil
		case 2:
			if request.URL.Path != TakePath {
				t.Fatalf("take path=%q", request.URL.Path)
			}
			return newOperatorResponse(http.StatusAccepted, `{"version":1,"status":"pending"}`), nil
		case 3:
			return newOperatorResponse(http.StatusOK, `{"version":1,"callbackQuery":"state=`+testState+`&iss=https%3A%2F%2Fpds.example.test&code=cod-0123456789abcdef"}`), nil
		default:
			t.Fatalf("unexpected call %d", calls)
			return nil, nil
		}
	})
	client, err := NewOperatorClient(OperatorClientConfig{
		Origin: testOrigin, Token: testToken, HTTPClient: &http.Client{Transport: transport}, PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Register(context.Background(), ProvisioningProfile, testState); err != nil {
		t.Fatal(err)
	}
	values, err := client.Wait(context.Background(), ProvisioningProfile, testState)
	if err != nil || values.Get("state") != testState || values.Get("iss") != "https://pds.example.test" || values.Get("code") != "cod-0123456789abcdef" {
		t.Fatalf("values=%v err=%v", values, err)
	}
}

func TestOperatorClientFailsClosedForRedirectStatusAndMalformedResponses(t *testing.T) {
	for name, response := range map[string]*http.Response{
		"redirect":         newOperatorResponse(http.StatusTemporaryRedirect, ""),
		"unknown status":   newOperatorResponse(http.StatusTeapot, `{}`),
		"malformed JSON":   newOperatorResponse(http.StatusOK, `{`),
		"unknown field":    newOperatorResponse(http.StatusOK, `{"version":1,"callbackQuery":"x","secret":"value"}`),
		"invalid callback": newOperatorResponse(http.StatusOK, `{"version":1,"callbackQuery":"state=`+testState+`&iss=https%3A%2F%2Fpds.example.test&code=x"}`),
	} {
		t.Run(name, func(t *testing.T) {
			client := newTestOperatorClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) { return response, nil }))
			if _, err := client.Wait(context.Background(), ProvisioningProfile, testState); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
}

func TestOperatorClientReportsUnavailableAndHonorsCancellation(t *testing.T) {
	unavailable := newTestOperatorClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return newOperatorResponse(http.StatusGone, `{"error":"OAuth callback unavailable"}`), nil
	}))
	if _, err := unavailable.Wait(context.Background(), ProvisioningProfile, testState); !errors.Is(err, ErrCallbackUnavailable) {
		t.Fatalf("unavailable err=%v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	pending := newTestOperatorClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		cancel()
		return newOperatorResponse(http.StatusAccepted, `{"version":1,"status":"pending"}`), nil
	}))
	if _, err := pending.Wait(ctx, ProvisioningProfile, testState); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("cancel err=%v calls=%d", err, calls)
	}
}

func TestOperatorClientConfigurationAndInputValidation(t *testing.T) {
	for _, config := range []OperatorClientConfig{
		{},
		{Origin: "http://inbox.example.test", Token: testToken, PollInterval: time.Second},
		{Origin: testOrigin, Token: "short", PollInterval: time.Second},
		{Origin: testOrigin, Token: testToken, PollInterval: 0},
		{Origin: testOrigin, Token: testToken, PollInterval: 31 * time.Second},
	} {
		if _, err := NewOperatorClient(config); err == nil {
			t.Fatalf("invalid config accepted: %#v", config)
		}
	}
	client := newTestOperatorClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input reached network")
		return nil, nil
	}))
	if err := client.Register(context.Background(), "bad", testState); err == nil {
		t.Fatal("invalid profile accepted")
	}
	if _, err := client.Wait(context.Background(), ProvisioningProfile, "short"); err == nil {
		t.Fatal("invalid state accepted")
	}
}

func newTestOperatorClient(t *testing.T, transport http.RoundTripper) *OperatorClient {
	t.Helper()
	client, err := NewOperatorClient(OperatorClientConfig{
		Origin: testOrigin, Token: testToken, HTTPClient: &http.Client{Transport: transport}, PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func newOperatorResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    &http.Request{URL: &url.URL{Scheme: "https", Host: "inbox.example.test"}},
	}
}
