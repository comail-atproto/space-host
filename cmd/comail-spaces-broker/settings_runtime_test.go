package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settings"
)

type plainSettingsSession struct{ closed *atomic.Int32 }

func (plainSettingsSession) Do(_ context.Context, r *http.Request, _ string) (*http.Response, error) {
	return http.DefaultClient.Do(r)
}

func (s plainSettingsSession) Close() { s.closed.Add(1) }

func TestTwoDevicesSavingAtOnceNeverLoseASetting(t *testing.T) {
	var mu sync.Mutex
	var record json.RawMessage
	version := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "getSpace") {
			_, _ = w.Write([]byte(`{"policy":{"$type":"com.atproto.personalspace.policy"}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "putRecord") {
			var input struct{ Record json.RawMessage }
			_ = json.NewDecoder(r.Body).Decode(&input)
			record, version = input.Record, version+1
		} else if record == nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"RecordNotFound"}`))
			return
		}
		_, _ = fmt.Fprintf(w, `{"cid":"v%d","value":%s}`, version, record)
	}))
	defer server.Close()
	opened, closed := new(atomic.Int32), new(atomic.Int32)
	runtime := &settingsRuntime{store: settings.Store{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Origin: server.URL}, acquire: func(context.Context) (settingsSession, error) {
		opened.Add(1)
		return plainSettingsSession{closed}, nil
	}}
	const devices = 8
	var wait sync.WaitGroup
	for device := range devices {
		wait.Go(func() {
			for {
				current, err := runtime.Read(t.Context(), settings.Webmail)
				if err != nil && !errors.Is(err, settings.ErrNotFound) {
					t.Error(err)
					return
				}
				values := map[string]bool{}
				_ = json.Unmarshal([]byte(current.Settings), &values)
				values[fmt.Sprint(device)] = true
				merged, _ := json.Marshal(values)
				if _, err = runtime.Save(t.Context(), settings.Webmail, string(merged), current.Revision); err == nil {
					return
				}
				if !errors.Is(err, settings.ErrConflict) {
					t.Error(err)
					return
				}
			}
		})
	}
	wait.Wait()
	saved, err := runtime.Read(t.Context(), settings.Webmail)
	values := map[string]bool{}
	if err != nil || json.Unmarshal([]byte(saved.Settings), &values) != nil || len(values) != devices {
		t.Fatal("a save was lost", saved, err)
	}
	if opened.Load() != closed.Load() {
		t.Fatal("a sign-in was left open")
	}
}

func TestSettingsProfileMatchesInbox(t *testing.T) {
	// Inbox derives the same profile. Its test has the same pair.
	if settingsProfile("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa") != "B1LKWFjMtDPUxRooUeEGsXWbjSjFAnXkJRmm6hTnGhw" {
		t.Fatal("profile contract changed")
	}
}

func TestSettingsAskForPermissionWhenTheSignInHasNone(t *testing.T) {
	for _, cause := range []error{oauthclient.ErrReauthorizationRequired, repository.ErrUnauthorized, repository.ErrTarget} {
		runtime := &settingsRuntime{acquire: func(context.Context) (settingsSession, error) { return nil, cause }}
		if _, err := runtime.Read(t.Context(), settings.Webmail); !errors.Is(err, settings.ErrNotConnected) {
			t.Fatal(cause, err)
		}
		if _, err := runtime.Save(t.Context(), settings.Webmail, "{}", ""); !errors.Is(err, settings.ErrNotConnected) {
			t.Fatal(cause, err)
		}
		if err := runtime.Delete(t.Context(), settings.Webmail); !errors.Is(err, settings.ErrNotConnected) {
			t.Fatal(cause, err)
		}
	}
}
