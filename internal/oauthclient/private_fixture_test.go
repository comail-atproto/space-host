package oauthclient

import (
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateFixtureTransportPinsPDSAndPLC(t *testing.T) {
	const pds = "https://example.com"
	const plc = "https://plc.example.com"
	directory, err := os.MkdirTemp("/tmp", "spaces-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socket := filepath.Join(directory, "tls.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, plc+"/allowed", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(directory, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	fixture := &PrivateFixture{PDSOrigin: pds, PLCOrigin: plc, SocketPath: socket, CAFile: ca}
	for _, origin := range []string{pds, plc} {
		client, err := fixture.Client(origin)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Get(origin + "/allowed")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatal("fixture request did not reach the pinned listener")
		}
		for _, badURL := range []string{"https://bad.example/allowed", origin + "/redirect"} {
			if response, err := client.Get(badURL); err == nil {
				response.Body.Close()
				t.Fatalf("accepted %s", badURL)
			}
		}
	}
	if _, err := fixture.Client("https://bad.example"); err == nil {
		t.Fatal("accepted a third origin")
	}
}

func TestPrivateFixtureMetadataKeepsExactCallback(t *testing.T) {
	const callback = "https://spaces-staging.example.net/oauth/steady/callback"
	const metadata = "https://meta.app.fixture.example/client.json"
	if _, err := validateClientLocation(callback, metadata); err == nil {
		t.Fatal("public OAuth accepted crossed origins")
	}
	if _, err := validateFixtureClientLocation(callback, metadata, "https://meta.app.fixture.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := validateFixtureClientLocation(callback, "https://foreign.example/client.json", "https://meta.app.fixture.example"); err == nil {
		t.Fatal("accepted metadata outside the exact fixture app")
	}
}
