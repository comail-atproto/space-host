package oauthcallbackrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"
)

const maxOperatorResponseBytes = 16 * 1024

var ErrCallbackUnavailable = errors.New("oauthcallbackrelay: callback unavailable")

type OperatorClientConfig struct {
	Origin       string
	Token        string
	HTTPClient   *http.Client
	PollInterval time.Duration
}

type OperatorClient struct {
	origin       string
	token        string
	client       *http.Client
	pollInterval time.Duration
}

func NewOperatorClient(config OperatorClientConfig) (*OperatorClient, error) {
	origin, err := cleanHTTPSOrigin(config.Origin)
	if err != nil || len(config.Token) < 32 || len(config.Token) > 4096 ||
		config.PollInterval <= 0 || config.PollInterval > 30*time.Second {
		return nil, errors.New("oauthcallbackrelay: invalid operator client configuration")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	clientCopy := *httpClient
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &OperatorClient{origin: origin, token: config.Token, client: &clientCopy, pollInterval: config.PollInterval}, nil
}

func (client *OperatorClient) Register(ctx context.Context, profile Profile, state string) error {
	if client == nil || !validProfile(profile) || !validState(state) {
		return errors.New("oauthcallbackrelay: invalid registration")
	}
	status, err := client.post(ctx, RegisterPath, operatorRequest{Version: 1, Profile: profile, State: state}, nil)
	if err != nil {
		return fmt.Errorf("oauthcallbackrelay: register callback: %w", err)
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("oauthcallbackrelay: register callback: unexpected status %d", status)
	}
	return nil
}

func (client *OperatorClient) Wait(ctx context.Context, profile Profile, state string) (url.Values, error) {
	if client == nil || !validProfile(profile) || !validState(state) {
		return nil, errors.New("oauthcallbackrelay: invalid callback wait")
	}
	for {
		var output operatorResponse
		status, err := client.post(ctx, TakePath, operatorRequest{Version: 1, Profile: profile, State: state}, &output)
		if err != nil {
			return nil, fmt.Errorf("oauthcallbackrelay: take callback: %w", err)
		}
		switch status {
		case http.StatusOK:
			if output.Version != 1 || output.Status != "" || output.CallbackQuery == "" {
				return nil, errors.New("oauthcallbackrelay: invalid completed callback response")
			}
			values, parseErr := url.ParseQuery(output.CallbackQuery)
			if parseErr != nil || !validCallback(values) || values.Get("state") != state {
				return nil, errors.New("oauthcallbackrelay: invalid completed callback")
			}
			return values, nil
		case http.StatusAccepted:
			if output.Version != 1 || output.Status != "pending" || output.CallbackQuery != "" {
				return nil, errors.New("oauthcallbackrelay: invalid pending callback response")
			}
			timer := time.NewTimer(client.pollInterval)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return nil, ctx.Err()
			case <-timer.C:
			}
		case http.StatusGone:
			return nil, ErrCallbackUnavailable
		default:
			return nil, fmt.Errorf("oauthcallbackrelay: take callback: unexpected status %d", status)
		}
	}
}

type operatorResponse struct {
	Version       int    `json:"version"`
	Status        string `json:"status"`
	CallbackQuery string `json:"callbackQuery"`
}

func (client *OperatorClient) post(ctx context.Context, path string, input operatorRequest, output *operatorResponse) (int, error) {
	encoded, err := json.Marshal(input)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.origin+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		if output != nil {
			return 0, errors.New("unexpected empty response")
		}
		return response.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxOperatorResponseBytes+1))
	if err != nil || len(data) > maxOperatorResponseBytes {
		return 0, errors.New("invalid response body")
	}
	if output == nil || (response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted) {
		return response.StatusCode, nil
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return 0, errors.New("JSON response required")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return 0, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return 0, errors.New("trailing response body")
	}
	return response.StatusCode, nil
}
