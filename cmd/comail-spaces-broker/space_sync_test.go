package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/spacesync"
	"github.com/prometheus/client_golang/prometheus"
)

func TestSpaceSyncIsOffUntilConfigured(t *testing.T) {
	const authorityToken = "synthetic-authority-token-value"
	authority, err := authorityv3.NewMultiplexer(authorityToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	root := http.NotFoundHandler()
	poll := func(handler http.Handler) int {
		request := httptest.NewRequest(http.MethodPost, spacesync.ChangesPath, strings.NewReader(`{}`))
		request.Header.Set("Authorization", "Bearer "+authorityToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	handler, err := startSpaceSync(t.Context(), root, authority, authorityToken, prometheus.NewRegistry())
	if err != nil || poll(handler) != http.StatusNotFound {
		t.Fatalf("unset sync: err=%v", err)
	}

	secretFile := filepath.Join(t.TempDir(), "sync-secret")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(secretFile, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(spaceSyncURL, "http://127.0.0.1:1")
	if _, err := startSpaceSync(t.Context(), root, authority, authorityToken, prometheus.NewRegistry()); err == nil {
		t.Fatal("started without a secret")
	}
	t.Setenv(spaceSyncSecretFile, secretFile)
	write(authorityToken)
	if _, err := startSpaceSync(t.Context(), root, authority, authorityToken, prometheus.NewRegistry()); err == nil {
		t.Fatal("reused the authority bearer")
	}
	write("synthetic-sync-secret-value")
	if _, err := startSpaceSync(t.Context(), root, nil, authorityToken, prometheus.NewRegistry()); err == nil {
		t.Fatal("started without the mailbox authority")
	}
	// The service does not answer. Inbox can still poll and mail keeps working.
	handler, err = startSpaceSync(t.Context(), root, authority, authorityToken, prometheus.NewRegistry())
	if err != nil || poll(handler) != http.StatusOK {
		t.Fatalf("configured sync: err=%v", err)
	}
}
