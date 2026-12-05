package main

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/oauthcallbackrelay"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

func TestBrowserAuthorizationJSONKeepsTopLevelQuerySeparatorLiteral(t *testing.T) {
	var output bytes.Buffer
	authorizationURL := "https://spaces-alpha.host.bsky.network/oauth/authorize?client_id=local%3Fscope%3Done&request_uri=urn%3Arequest"
	if err := printJSONTo(&output, map[string]string{"authorizationUrl": authorizationURL}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "&request_uri=") || strings.Contains(output.String(), `\u0026request_uri=`) {
		t.Fatalf("authorization URL separator is not human-copyable: %q", output.String())
	}
}

func TestPublicOAuthCallbackRelayRequiresExactProfilePairAndPrivateBearer(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(directory, "relay-token")
	if err := os.WriteFile(tokenPath, []byte("operator-certification-token-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := "https://inbox.comail.at"
	client, err := newOperatorCallbackRelay(
		oauthcallbackrelay.ProvisioningProfile,
		origin+oauthcallbackrelay.ProvisioningMetadataPath,
		origin+oauthcallbackrelay.ProvisioningCallbackPath,
		tokenPath,
	)
	if err != nil || client == nil {
		t.Fatalf("exact public relay pair rejected: client=%v err=%v", client, err)
	}
	query := url.Values{"authority": {"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}, "skey": {"synthetic"}}.Encode()
	if scoped, err := newOperatorCallbackRelay(oauthcallbackrelay.ProvisioningProfile, origin+oauthcallbackrelay.ProvisioningMetadataPath+"?"+query, origin+oauthcallbackrelay.ProvisioningCallbackPath, tokenPath); err != nil || scoped == nil {
		t.Fatalf("exact targeted relay pair rejected: client=%v err=%v", scoped, err)
	}
	if client, err := newOperatorCallbackRelay(oauthcallbackrelay.SteadyProfile, "", "http://127.0.0.1:49153/oauth/callback", ""); err != nil || client != nil {
		t.Fatalf("loopback fallback changed: client=%v err=%v", client, err)
	}
	for name, test := range map[string][3]string{
		"missing token": {origin + oauthcallbackrelay.ProvisioningMetadataPath, origin + oauthcallbackrelay.ProvisioningCallbackPath, ""},
		"wrong profile": {origin + oauthcallbackrelay.SteadyMetadataPath, origin + oauthcallbackrelay.SteadyCallbackPath, tokenPath},
		"mixed origin":  {origin + oauthcallbackrelay.ProvisioningMetadataPath, "https://other.example" + oauthcallbackrelay.ProvisioningCallbackPath, tokenPath},
		"extra scope":   {origin + oauthcallbackrelay.ProvisioningMetadataPath + "?" + query + "&action=delete", origin + oauthcallbackrelay.ProvisioningCallbackPath, tokenPath},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := newOperatorCallbackRelay(oauthcallbackrelay.ProvisioningProfile, test[0], test[1], test[2]); err == nil || got != nil {
				t.Fatalf("unsafe relay accepted: client=%v err=%v", got, err)
			}
		})
	}
}

func TestUsageAdvertisesOneTimeOAuthProvisioning(t *testing.T) {
	text := usage()
	if !strings.Contains(text, "oauth-provision") || !strings.Contains(text, "one-time") ||
		!strings.Contains(text, "oauth-credential-proof") || !strings.Contains(text, "oauth-revoke") ||
		!strings.Contains(text, "certify-official-v3-hosted") {
		t.Fatalf("usage omitted official OAuth/credential commands: %q", text)
	}
}

func TestOfficialV3CertificationCommandPinsFreshDisposableHostedTarget(t *testing.T) {
	runID := "test-run-20260824"
	options := officialV3CertificationOptions{
		Commit: true, Disposable: true, DID: "did:web:certification.example",
		Handle: "", Origin: "https://spaces.certified.example", RunID: runID,
		WorkDir:   filepath.Join(t.TempDir(), "new-cert"),
		VaultPath: "/private/tmp/comail-cert-vault", KeyPath: "/private/tmp/comail-cert-key",
		SessionIDPath: "/private/tmp/comail-cert-session",
		CallbackURL:   "http://127.0.0.1:49153/oauth/callback", Timeout: 30 * time.Minute,
	}
	config, err := officialV3CertificationConfig(options)
	if err != nil {
		t.Fatal(err)
	}
	if config.Origin != options.Origin || config.Audience != config.Origin ||
		config.SpaceKey != "comail-cert-v3-"+runID ||
		config.SpaceURI != "at://"+config.RepoDID+"/space/email.atmos.mailbox/"+config.SpaceKey ||
		!config.Disposable {
		t.Fatalf("config=%+v", config)
	}
	for name, mutate := range map[string]func(*officialV3CertificationOptions){
		"commit":           func(value *officialV3CertificationOptions) { value.Commit = false },
		"disposable":       func(value *officialV3CertificationOptions) { value.Disposable = false },
		"missing origin":   func(value *officialV3CertificationOptions) { value.Origin = "" },
		"pathful origin":   func(value *officialV3CertificationOptions) { value.Origin += "/escape" },
		"default key":      func(value *officialV3CertificationOptions) { value.RunID = "" },
		"existing workdir": func(value *officialV3CertificationOptions) { value.WorkDir = t.TempDir() },
		"session argv":     func(value *officialV3CertificationOptions) { value.SessionIDPath = "opaque-session" },
		"timeout":          func(value *officialV3CertificationOptions) { value.Timeout = time.Hour + time.Nanosecond },
	} {
		t.Run(name, func(t *testing.T) {
			changed := options
			mutate(&changed)
			if _, err := officialV3CertificationConfig(changed); err == nil {
				t.Fatal("unsafe certification options accepted")
			}
		})
	}
}

func TestCredentialProofRequiresBoundedOpaqueSessionAndTimeout(t *testing.T) {
	if err := validateCredentialProofInputs("opaque-session", time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		session string
		timeout time.Duration
	}{
		{timeout: time.Minute},
		{session: "contains whitespace", timeout: time.Minute},
		{session: strings.Repeat("x", 1025), timeout: time.Minute},
		{session: "opaque", timeout: 0},
		{session: "opaque", timeout: 5*time.Minute + time.Nanosecond},
	} {
		if err := validateCredentialProofInputs(test.session, test.timeout); err == nil {
			t.Fatalf("accepted session length=%d timeout=%s", len(test.session), test.timeout)
		}
	}
}

func TestOAuthRevokeRequiresBoundedOpaqueSessionAndTimeout(t *testing.T) {
	if err := validateOAuthRevokeInputs("opaque-session", time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		session string
		timeout time.Duration
	}{
		{timeout: time.Minute},
		{session: "contains whitespace", timeout: time.Minute},
		{session: strings.Repeat("x", 1025), timeout: time.Minute},
		{session: "opaque", timeout: 0},
		{session: "opaque", timeout: 5*time.Minute + time.Nanosecond},
	} {
		if err := validateOAuthRevokeInputs(test.session, test.timeout); err == nil {
			t.Fatalf("accepted session length=%d timeout=%s", len(test.session), test.timeout)
		}
	}
}

func TestOAuthSessionHandleOutputIsNewOwnerOnlyAndExclusive(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "session.id")
	if err := validateNewPrivateOutput(path); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveBytes(path, []byte("opaque-session\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("info=%v err=%v", info, err)
	}
	if err := writeExclusiveBytes(path, []byte("replacement\n")); err == nil {
		t.Fatal("existing session handle was overwritten")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "opaque-session\n" {
		t.Fatalf("data=%q err=%v", data, err)
	}
	publicDir := t.TempDir()
	if err := os.Chmod(publicDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateNewPrivateOutput(filepath.Join(publicDir, "session.id")); err == nil {
		t.Fatal("public parent accepted")
	}
}

func TestOAuthCallbackGateSerializesAndRetriesOnlyInvalidCallbacks(t *testing.T) {
	var gate oauthCallbackGate
	if !gate.begin() || gate.begin() {
		t.Fatal("callback gate did not serialize processing")
	}
	gate.finish(oauthclient.ErrInvalidCallback)
	if !gate.begin() {
		t.Fatal("invalid callback incorrectly terminated the listener")
	}
	gate.finish(errors.New("terminal validated callback failure"))
	if gate.begin() {
		t.Fatal("terminal callback failure allowed another token exchange")
	}
}

func TestOAuthCallbackGateNeverReopensAcrossTerminalFinishRace(t *testing.T) {
	for range 1000 {
		var gate oauthCallbackGate
		if !gate.begin() {
			t.Fatal("initial callback was not admitted")
		}
		start := make(chan struct{})
		admitted := make(chan bool, 1)
		finished := make(chan struct{})
		go func() {
			<-start
			gate.finish(nil)
			close(finished)
		}()
		go func() {
			<-start
			admitted <- gate.begin()
		}()
		close(start)
		if <-admitted {
			t.Fatal("callback was admitted during terminal transition")
		}
		<-finished
		if gate.begin() {
			t.Fatal("callback gate reopened after terminal completion")
		}
	}
}

func TestRetiredHappyViewCommandsAreUnavailable(t *testing.T) {
	for _, command := range []string{"prove-happyview", "certify-happyview-authority", "capture-happyview-session"} {
		err := run(context.Background(), []string{command})
		if err == nil || !strings.Contains(err.Error(), "expected one of:") {
			t.Errorf("retired command %s remained available: %v", command, err)
		}
	}
}
