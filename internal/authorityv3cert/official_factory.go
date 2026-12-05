package authorityv3cert

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/oauthcallbackrelay"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/securefile"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const officialPLCOrigin = "https://plc.directory"

type OfficialFactoryOptions struct {
	Handle        string
	ClientID      string
	CallbackURL   string
	VaultPath     string
	KeyPath       string
	SessionIDPath string
	resolver      oauthclient.IPResolver
}

// OfficialFactory opens a fresh encrypted-vault, OAuth manager, delegated
// credential exchanger, officialspaces client, and projection context for
// each phase. It retains paths and target pins, never tokens or a session ID.
type OfficialFactory struct {
	config  Config
	options OfficialFactoryOptions
}

func NewOfficialFactory(config Config, options OfficialFactoryOptions) (*OfficialFactory, error) {
	if validateConfig(config) != nil || !validOfficialFactoryOptions(config, options) {
		return nil, ErrUnsafeTarget
	}
	return &OfficialFactory{config: config, options: options}, nil
}

func (factory *OfficialFactory) Open(ctx context.Context, config Config) (Session, error) {
	if factory == nil || config != factory.config || ctx == nil {
		return nil, ErrUnsafeTarget
	}
	sessionID, err := readSessionID(factory.options.SessionIDPath)
	if err != nil {
		return nil, errors.New("authorityv3cert: open encrypted OAuth session")
	}
	vault, err := authvault.Open(factory.options.VaultPath, factory.options.KeyPath)
	if err != nil {
		return nil, errors.New("authorityv3cert: open encrypted OAuth vault")
	}
	fail := func() (Session, error) {
		_ = vault.Close()
		return nil, errors.New("authorityv3cert: construct exact official runtime")
	}
	manager, err := oauthclient.New(oauthclient.Config{
		DID: config.RepoDID, Handle: factory.options.Handle, Origin: config.Audience,
		CallbackURL: factory.options.CallbackURL, ClientID: factory.options.ClientID, SpaceKey: config.SpaceKey,
		Resolver: factory.options.resolver,
	}, vault)
	if err != nil {
		return fail()
	}
	resolver, err := spacecredential.NewDIDSigningKeyResolverWithResolver(officialPLCOrigin, false, factory.options.resolver)
	if err != nil {
		return fail()
	}
	exchanger, err := spacecredential.New(spacecredential.Config{
		SpaceURI: config.SpaceURI, SpaceHostOrigin: config.Origin, SigningKeys: resolver,
		Resolver: factory.options.resolver,
		// Open is the exact declared app-access profile for these member-list
		// spaces; it is not OAuth widening. Manager separately accepts only the
		// exact-space read/create grant over five append-only collections.
		AppAccess: spacecredential.AppAccessOpen,
	})
	if err != nil {
		return fail()
	}
	target := officialspaces.Target{
		Origin: config.Origin, SpaceURI: config.SpaceURI, RepoDID: config.RepoDID, Epoch: config.Epoch,
	}
	source, err := newSessionCredentialSource(target, manager, exchanger, sessionID)
	if err != nil {
		return fail()
	}
	client, err := officialspaces.New(officialspaces.Config{
		Origin: config.Origin, SpaceAuthorityDID: config.RepoDID, RepoDID: config.RepoDID,
		SpaceKey: config.SpaceKey, Epoch: config.Epoch, RepoSigningKeys: resolver,
		ApplicationValidatedCreateTranscriptLimit: officialspaces.MaxApplicationValidatedCreateTranscriptPaths,
		ApplicationRecordValidator:                mailboxstate.ValidateOfficialCreate,
	}, source, source)
	if err != nil {
		source.Close()
		return fail()
	}
	engine, err := authorityv3.NewOfficialEngine(client, authorityv3.Target{
		ProviderID: config.ProviderID, Origin: config.Origin, SpaceURI: config.SpaceURI,
		RepoDID: config.RepoDID, Epoch: config.Epoch,
		// The runner cannot use or emit this pre-certification placeholder as
		// activation evidence. The real evidence digest exists only after revoke.
		AuthorityCertificateSHA256:     strings.Repeat("0", 64),
		AuthorityCertificateGeneration: authorityv3.AuthorityGeneration,
	})
	if err != nil {
		source.Close()
		return fail()
	}
	return &officialSession{
		binding: expectedBinding(config), client: client, engine: engine,
		credentials: source, vault: vault,
	}, nil
}

func (factory *OfficialFactory) Revoke(ctx context.Context, config Config) error {
	if factory == nil || config != factory.config || ctx == nil {
		return ErrCleanupFailed
	}
	sessionID, err := readSessionID(factory.options.SessionIDPath)
	if err != nil {
		return errors.New("authorityv3cert: read cleanup handle")
	}
	vault, err := authvault.Open(factory.options.VaultPath, factory.options.KeyPath)
	if err != nil {
		return errors.New("authorityv3cert: open cleanup vault")
	}
	defer vault.Close() //nolint:errcheck
	manager, err := oauthclient.New(oauthclient.Config{
		DID: config.RepoDID, Handle: factory.options.Handle, Origin: config.Audience,
		CallbackURL: factory.options.CallbackURL, ClientID: factory.options.ClientID, SpaceKey: config.SpaceKey,
	}, vault)
	if err != nil {
		return errors.New("authorityv3cert: construct cleanup runtime")
	}
	if err := manager.RevokeAndDelete(ctx, sessionID); err != nil {
		return errors.New("authorityv3cert: remote OAuth cleanup was not confirmed")
	}
	if err := os.Remove(factory.options.SessionIDPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("authorityv3cert: remove local cleanup handle")
	}
	if err := syncDirectory(filepath.Dir(factory.options.SessionIDPath)); err != nil {
		return errors.New("authorityv3cert: persist local cleanup")
	}
	return nil
}

func validOfficialFactoryOptions(config Config, options OfficialFactoryOptions) bool {
	if options.Handle != "" {
		handle, handleErr := syntax.ParseHandle(options.Handle)
		if handleErr != nil || handle.String() != options.Handle {
			return false
		}
	}
	paths := []string{options.VaultPath, options.KeyPath, options.SessionIDPath}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return false
		}
		if _, duplicate := seen[path]; duplicate {
			return false
		}
		seen[path] = struct{}{}
	}
	return validOAuthClientPair(config, options.ClientID, options.CallbackURL)
}

func validOAuthClientPair(config Config, rawClientID, rawCallback string) bool {
	if rawClientID == "" {
		return validLoopbackCallback(rawCallback)
	}
	clientID, clientErr := url.Parse(rawClientID)
	callback, callbackErr := url.Parse(rawCallback)
	if !(clientErr == nil && callbackErr == nil && clientID.Scheme == "https" && callback.Scheme == "https" &&
		clientID.Host == callback.Host && clientID.Hostname() != "" && clientID.Port() == "" && clientID.User == nil && callback.User == nil &&
		clientID.Path == oauthcallbackrelay.SteadyMetadataPath && callback.Path == oauthcallbackrelay.SteadyCallbackPath &&
		clientID.Opaque == "" && callback.Opaque == "" && clientID.RawPath == "" && callback.RawPath == "" &&
		callback.RawQuery == "" && !clientID.ForceQuery && !callback.ForceQuery &&
		clientID.Fragment == "" && callback.Fragment == "") {
		return false
	}
	if clientID.RawQuery == "" {
		return true
	}
	did, key, err := oauthclient.ParseMetadataTarget(clientID.RawQuery)
	return err == nil && did == config.RepoDID && key == config.SpaceKey
}

func validLoopbackCallback(raw string) bool {
	callback, err := url.Parse(raw)
	return err == nil && callback.Scheme == "http" && callback.Hostname() == "127.0.0.1" &&
		callback.Port() != "" && callback.Path == "/oauth/callback" && callback.User == nil &&
		callback.Opaque == "" && callback.RawPath == "" && callback.RawQuery == "" &&
		!callback.ForceQuery && callback.Fragment == ""
}

func readSessionID(path string) (string, error) {
	encoded, err := securefile.Read(path, 1024)
	if err != nil {
		return "", err
	}
	if len(encoded) > 0 && encoded[len(encoded)-1] == '\n' {
		encoded = encoded[:len(encoded)-1]
	}
	value := string(encoded)
	clear(encoded)
	if !validOpaqueSessionID(value) {
		return "", errors.New("authorityv3cert: invalid encrypted OAuth session handle")
	}
	return value, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

var _ Factory = (*OfficialFactory)(nil)
