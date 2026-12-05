package authorityv3cert

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestOfficialFactoryBuildsFreshExactRuntimesAndCloseInvalidatesVault(t *testing.T) {
	config := validConfig(t)
	credentialDir := t.TempDir()
	if err := os.Chmod(credentialDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(credentialDir, "oauth.vault")
	keyPath := filepath.Join(credentialDir, "oauth.key")
	created, err := authvault.Create(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}
	sessionPath := filepath.Join(credentialDir, "session.id")
	if err := os.WriteFile(sessionPath, []byte("opaque-session\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	factory, err := NewOfficialFactory(config, OfficialFactoryOptions{
		Handle:      "certification.spaces-alpha.bsky.network",
		CallbackURL: "http://127.0.0.1:49153/oauth/callback",
		VaultPath:   vaultPath, KeyPath: keyPath, SessionIDPath: sessionPath,
		resolver: hermeticOfficialResolver{t: t},
	})
	if err != nil {
		t.Fatal(err)
	}
	oneRaw, err := factory.Open(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	one := oneRaw.(*officialSession)
	if got, probeErr := applicationValidationRejections(one.client); probeErr != nil || got != requiredApplicationValidationRejections {
		t.Fatalf("application validation rejected %d exact negative probes; want %d (error=%v)", got, requiredApplicationValidationRejections, probeErr)
	}
	if commitments, enabled := one.client.ApplicationValidatedCreateCommitments(); !enabled || len(commitments) != 0 {
		t.Fatalf("certification transcript enabled=%v commitments=%#v", enabled, commitments)
	}
	binding, err := one.Binding(t.Context())
	if err != nil || binding != expectedBinding(config) {
		t.Fatalf("binding=%+v err=%v", binding, err)
	}
	oneVault := one.vault
	if err := one.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := oneVault.GetRecord(t.Context(), "after-close"); !errors.Is(err, authvault.ErrClosed) {
		t.Fatalf("closed vault error=%v", err)
	}
	twoRaw, err := factory.Open(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	two := twoRaw.(*officialSession)
	if one == two || oneVault == two.vault || one.credentials == two.credentials {
		t.Fatal("factory reused phase-local runtime")
	}
	if err := two.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationValidationCertificationRejectsNoopValidatorBeforeOAuth(t *testing.T) {
	config := validConfig(t)
	credentials := unusedOfficialCredentials{}
	client, err := officialspaces.New(officialspaces.Config{
		Origin: config.Origin, SpaceAuthorityDID: config.RepoDID, RepoDID: config.RepoDID,
		SpaceKey: config.SpaceKey, Epoch: config.Epoch,
		ApplicationRecordValidator: func(string, string, string, json.RawMessage) error { return nil },
	}, credentials, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, probeErr := applicationValidationRejections(client); got != 0 || probeErr == nil {
		t.Fatalf("no-op validator rejected %d probes with error %v; want 0 and fail-closed error", got, probeErr)
	}
}

type unusedOfficialCredentials struct{}

func (unusedOfficialCredentials) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("unexpected writer acquisition")
}

func (unusedOfficialCredentials) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("unexpected reader acquisition")
}

type hermeticOfficialResolver struct {
	t *testing.T
}

func (r hermeticOfficialResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.t.Helper()
	switch host {
	case "plc.directory", "spaces-alpha.host.bsky.network":
		return []net.IPAddr{{IP: net.ParseIP("93.184.215.10")}}, nil
	default:
		r.t.Fatalf("unexpected DNS lookup for %q", host)
		return nil, errors.New("unexpected DNS lookup")
	}
}

func TestOfficialFactoryRejectsUnsafePathsHandleAndTarget(t *testing.T) {
	config := validConfig(t)
	base := OfficialFactoryOptions{
		Handle:      "certification.spaces-alpha.bsky.network",
		CallbackURL: "http://127.0.0.1:49153/oauth/callback",
		VaultPath:   "/private/tmp/cert-vault", KeyPath: "/private/tmp/cert-key",
		SessionIDPath: "/private/tmp/cert-session",
	}
	for name, mutate := range map[string]func(*OfficialFactoryOptions){
		"handle":          func(value *OfficialFactoryOptions) { value.Handle = "not a handle" },
		"path":            func(value *OfficialFactoryOptions) { value.VaultPath = "relative" },
		"duplicate":       func(value *OfficialFactoryOptions) { value.KeyPath = value.VaultPath },
		"callback":        func(value *OfficialFactoryOptions) { value.CallbackURL = "bad\ncallback" },
		"public callback": func(value *OfficialFactoryOptions) { value.CallbackURL = "https://evil.example/oauth/callback" },
		"callback query":  func(value *OfficialFactoryOptions) { value.CallbackURL += "?secret=1" },
	} {
		t.Run(name, func(t *testing.T) {
			options := base
			mutate(&options)
			if _, err := NewOfficialFactory(config, options); !errors.Is(err, ErrUnsafeTarget) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	wrong := config
	wrong.SpaceURI = "at://did:plc:other/space/email.atmos.mailbox/" + config.SpaceKey
	if _, err := NewOfficialFactory(wrong, base); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("wrong space authority error=%v", err)
	}
}

func TestOfficialFactoryAcceptsExactPublicHTTPSClientPair(t *testing.T) {
	config := validConfig(t)
	options := OfficialFactoryOptions{
		Handle:        "certification.spaces-alpha.bsky.network",
		ClientID:      "https://inbox.comail.at/certification/oauth/steady/client-metadata.json",
		CallbackURL:   "https://inbox.comail.at/certification/oauth/steady/callback",
		VaultPath:     "/private/tmp/cert-vault",
		KeyPath:       "/private/tmp/cert-key",
		SessionIDPath: "/private/tmp/cert-session",
	}
	if _, err := NewOfficialFactory(config, options); err != nil {
		t.Fatalf("exact public client pair rejected: %v", err)
	}
	for name, mutate := range map[string]func(*OfficialFactoryOptions){
		"missing client ID": func(value *OfficialFactoryOptions) { value.ClientID = "" },
		"origin mismatch":   func(value *OfficialFactoryOptions) { value.ClientID = "https://other.example/client.json" },
		"callback path":     func(value *OfficialFactoryOptions) { value.CallbackURL = "https://inbox.comail.at/other" },
		"client path":       func(value *OfficialFactoryOptions) { value.ClientID = "https://inbox.comail.at/other.json" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := options
			mutate(&changed)
			if _, err := NewOfficialFactory(config, changed); !errors.Is(err, ErrUnsafeTarget) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestOfficialFactoryAcceptsOnlyItsExactMetadataTarget(t *testing.T) {
	config := validConfig(t)
	metadataURL := func(did, key string) string {
		return "https://inbox.comail.at/certification/oauth/steady/client-metadata.json?" +
			(url.Values{"authority": {did}, "skey": {key}}).Encode()
	}
	options := OfficialFactoryOptions{
		ClientID:    metadataURL(config.RepoDID, config.SpaceKey),
		CallbackURL: "https://inbox.comail.at/certification/oauth/steady/callback",
		VaultPath:   "/private/tmp/cert-vault", KeyPath: "/private/tmp/cert-key",
		SessionIDPath: "/private/tmp/cert-session",
	}
	if _, err := NewOfficialFactory(config, options); err != nil {
		t.Fatalf("exact targeted certification metadata rejected: %v", err)
	}
	for name, mutate := range map[string]func(*OfficialFactoryOptions){
		"other authority":    func(value *OfficialFactoryOptions) { value.ClientID = metadataURL("did:plc:other", config.SpaceKey) },
		"other space":        func(value *OfficialFactoryOptions) { value.ClientID = metadataURL(config.RepoDID, "other-space") },
		"wildcard authority": func(value *OfficialFactoryOptions) { value.ClientID = metadataURL("*", config.SpaceKey) },
		"wildcard space":     func(value *OfficialFactoryOptions) { value.ClientID = metadataURL(config.RepoDID, "*") },
		"extra permission":   func(value *OfficialFactoryOptions) { value.ClientID += "&action=delete" },
		"duplicate target":   func(value *OfficialFactoryOptions) { value.ClientID += "&skey=" + config.SpaceKey },
		"missing authority": func(value *OfficialFactoryOptions) {
			value.ClientID = "https://inbox.comail.at/certification/oauth/steady/client-metadata.json?skey=" + config.SpaceKey
		},
		"callback query": func(value *OfficialFactoryOptions) { value.CallbackURL += "?skey=" + config.SpaceKey },
		"provisioning profile": func(value *OfficialFactoryOptions) {
			value.ClientID = "https://inbox.comail.at/certification/oauth/provision/client-metadata.json?" + (url.Values{"authority": {config.RepoDID}, "skey": {config.SpaceKey}}).Encode()
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := options
			mutate(&changed)
			if _, err := NewOfficialFactory(config, changed); !errors.Is(err, ErrUnsafeTarget) {
				t.Fatalf("unsafe certification metadata accepted: %v", err)
			}
		})
	}
}

func TestOfficialFactoryRevokeFailsClosedWithoutCleanupHandle(t *testing.T) {
	config := validConfig(t)
	credentialDir := t.TempDir()
	factory, err := NewOfficialFactory(config, OfficialFactoryOptions{
		Handle:        "certification.spaces-alpha.bsky.network",
		CallbackURL:   "http://127.0.0.1:49153/oauth/callback",
		VaultPath:     filepath.Join(credentialDir, "oauth.vault"),
		KeyPath:       filepath.Join(credentialDir, "oauth.key"),
		SessionIDPath: filepath.Join(credentialDir, "missing-session.id"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := factory.Revoke(t.Context(), config); err == nil {
		t.Fatal("missing cleanup handle was accepted as successful revocation")
	}
}
