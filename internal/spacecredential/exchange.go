package spacecredential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/outboundmetrics"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

const (
	credentialEndpoint         = "com.atproto.space.authorizeSpaceSync"
	maxCredentialResponseBytes = 20 * 1024
)

var errDelegationReused = errors.New("spacecredential: delegation source attempted token reuse")

type DelegationSource interface {
	WithDelegation(ctx context.Context, exchange func(token string) error) error
}

type AppAccessProfile string

const AppAccessOpen AppAccessProfile = "open"

type Config struct {
	PrivateFixture  *oauthclient.PrivateFixture
	SpaceURI        string
	SpaceHostOrigin string
	SigningKeys     SigningKeyResolver
	Resolver        oauthclient.IPResolver
	AllowHTTP       bool
	Now             func() time.Time
	RenewalWindow   time.Duration
	AppAccess       AppAccessProfile
}

type Exchanger struct {
	atmailOnly         bool
	incomingOnly       bool
	personalOnly       bool
	fileOnly           bool
	personalCollection string
	contactsOnly       bool
	authorityOnly      bool
	repoDID            string
	repoOrigin         string
	repoClient         *http.Client
	repoKeys           RepoSigningKeyResolver
	spaceURI           string
	issuerDID          string
	origin             string
	signingKeys        SigningKeyResolver
	client             *http.Client
	now                func() time.Time
	renewalWindow      time.Duration
}

func New(config Config) (*Exchanger, error) { return newExchanger(config, mailbox.MailboxSpaceType) }

func newExchanger(config Config, spaceType string) (*Exchanger, error) {
	var issuerDID string
	var err error
	if spaceType == calendar.SpaceType || spaceType == calendar.CanonicalSpaceType {
		issuerDID, err = calendar.ParseSpaceURI(config.SpaceURI)
	} else if spaceType == calendar.PersonalSpaceType || spaceType == calendar.CanonicalPersonalSpaceType {
		issuerDID, err = calendar.ParsePersonalSpaceURI(config.SpaceURI)
	} else if spaceType == fileauthority.PersonalSpaceType {
		issuerDID, err = parseFilePersonalSpaceURI(config.SpaceURI)
	} else if spaceType == atmail.MailboxSpaceType {
		issuerDID, err = ParseAtmailSpaceURI(config.SpaceURI)
	} else if spaceType == atmail.StoreSpaceType {
		issuerDID, err = ParseAtmailStoreSpaceURI(config.SpaceURI)
	} else if spaceType == incoming.SpaceType {
		issuerDID, err = ParseIncomingSpaceURI(config.SpaceURI)
	} else if spaceType == contacts.SpaceType {
		issuerDID, err = contacts.ParseSpaceURI(config.SpaceURI)
	} else {
		issuerDID, err = validateSpaceURI(config.SpaceURI)
	}
	if err != nil {
		return nil, err
	}
	if config.SigningKeys == nil {
		return nil, errors.New("spacecredential: signing-key resolver is required")
	}
	if config.AppAccess != AppAccessOpen {
		return nil, errors.New("spacecredential: only the explicit open app-access profile is supported")
	}
	client, origin, err := pinnedRepoClient(config, config.SpaceHostOrigin)
	if err != nil {
		return nil, err
	}
	now := config.Now
	outboundmetrics.MarkPDSOrigin(origin)
	if now == nil {
		now = time.Now
	}
	renewalWindow := config.RenewalWindow
	if renewalWindow == 0 {
		renewalWindow = defaultCredentialRenewal
	}
	if renewalWindow < 0 || renewalWindow >= maxCredentialLifetime {
		return nil, errors.New("spacecredential: invalid credential renewal window")
	}
	return &Exchanger{
		personalOnly: (spaceType == calendar.PersonalSpaceType || spaceType == calendar.CanonicalPersonalSpaceType),
		fileOnly:     (spaceType == fileauthority.PersonalSpaceType),
		contactsOnly: (spaceType == contacts.SpaceType),
		atmailOnly:   spaceType == atmail.MailboxSpaceType || spaceType == atmail.StoreSpaceType,
		incomingOnly: spaceType == incoming.SpaceType,
		spaceURI:     config.SpaceURI, issuerDID: issuerDID, origin: origin,
		signingKeys: config.SigningKeys, client: client, now: now, renewalWindow: renewalWindow,
	}, nil
}

func pinnedRepoClient(config Config, repoOrigin string) (*http.Client, string, error) {
	if config.PrivateFixture != nil {
		return config.PrivateFixture.ProviderClient(repoOrigin)
	}
	return oauthclient.NewPinnedHTTPClientWithResolver(repoOrigin, config.AllowHTTP, config.Resolver)
}

func (x *Exchanger) Acquire(ctx context.Context, source DelegationSource) (*Credential, error) {
	return x.acquire(ctx, source, false)
}

// AcquireAtSignIn is Acquire for a grant that this PDS issued moments ago. It
// looks up the host while the PDS makes the delegation. The delegation still
// leaves this process only after the host check passes.
func (x *Exchanger) AcquireAtSignIn(ctx context.Context, source DelegationSource) (*Credential, error) {
	return x.acquire(ctx, source, true)
}

func (x *Exchanger) acquire(ctx context.Context, source DelegationSource, signIn bool) (result *Credential, err error) {
	stage, reason, status := "credential_configuration", "configuration", 0
	defer func() {
		if err != nil {
			var failure interface{ FailureReason() string }
			if errors.Is(err, errDelegationReused) {
				stage, reason = "credential_delegation", "delegation_reuse"
			} else if reason == "delegation" && errors.As(err, &failure) {
				reason = failure.FailureReason()
			}
			err = AcquisitionFailure(stage, reason, status, err)
		}
	}()
	if x == nil || source == nil {
		return nil, errors.New("spacecredential: delegation source is required")
	}
	issuer, err := syntax.ParseDID(x.issuerDID)
	if err != nil {
		return nil, errors.New("spacecredential: invalid pinned authority DID")
	}
	hostCtx, stopHostCheck := context.WithCancel(ctx)
	defer stopHostCheck()
	hostChecked := make(chan struct{})
	var hostReason string
	var hostErr error
	checkHosts := func() {
		defer close(hostChecked)
		if x.repoDID != "" {
			hostReason = "repo_host"
			if hostErr = x.verifyRepoHost(hostCtx); hostErr != nil {
				return
			}
		}
		if !x.repoCheckCoversSpaceHost() {
			hostReason = "space_host"
			hostErr = x.verifySpaceHost(hostCtx, issuer)
		}
	}
	if signIn {
		go checkHosts()
	} else if checkHosts(); hostErr != nil {
		stage, reason = "credential_identity", hostReason
		return nil, hostErr
	}
	stage, reason = "credential_key", "key"
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		return nil, errors.New("spacecredential: generate fresh credential signature key")
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, errors.New("spacecredential: derive credential signature key")
	}
	keyID := public.DIDKey()
	endpoint := x.origin + "/xrpc/" + credentialEndpoint
	var token string
	var usedDelegation atomic.Bool
	stage, reason = "credential_delegation", "delegation"
	err = source.WithDelegation(ctx, func(delegation string) error {
		if !usedDelegation.CompareAndSwap(false, true) {
			return errDelegationReused
		}
		if <-hostChecked; hostErr != nil {
			return hostErr
		}
		stage, reason = "credential_exchange", "request"
		body, err := json.Marshal(struct {
			Space           string `json:"space"`
			CredentialKey   string `json:"credentialKey"`
			DelegationToken string `json:"delegationToken"`
		}{spaceuri.Wire(x.spaceURI), keyID, delegation})
		if err != nil {
			return errors.New("spacecredential: encode credential request")
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return errors.New("spacecredential: construct credential request")
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Content-Type", "application/json")
		response, err := x.client.Do(request)
		if response != nil {
			status = response.StatusCode
		}
		if err != nil {
			return err
		}
		if response == nil || response.Body == nil {
			reason = "response"
			return errors.New("spacecredential: credential exchange returned no response")
		}
		defer response.Body.Close()
		if response.Request == nil || !sameOrigin(response.Request.URL, x.origin) {
			reason = "response"
			return errors.New("spacecredential: credential response target mismatch")
		}
		if response.StatusCode != http.StatusOK {
			reason = "http_status"
			// Keep only the XRPC error name; AcquisitionFailure filters it.
			var refusal struct {
				Error string `json:"error"`
			}
			data, _ := io.ReadAll(io.LimitReader(response.Body, maxRefusalBodyBytes))
			_ = json.Unmarshal(data, &refusal)
			failure := &exchangeRefusal{status: response.StatusCode, name: refusal.Error}
			if response.StatusCode == http.StatusUnauthorized {
				failure.challenge = oauthclient.AuthChallenge(response.Header.Values("WWW-Authenticate"))
			}
			if response.StatusCode == http.StatusTooManyRequests {
				retry, window := oauthclient.RateLimitSeconds(response.Header)
				failure.rateLimit = [2]int{retry + 1, window + 1}
			}
			return failure
		}
		var output struct {
			Credential string          `json:"credential"`
			SpaceRev   json.RawMessage `json:"spaceRev"`
		}
		reason = "schema"
		if err := decodeBoundedJSON(response.Body, maxCredentialResponseBytes, &output); err != nil {
			return err
		}
		if len(output.SpaceRev) > 0 {
			reason = "space_revision"
			var revision string
			if json.Unmarshal(output.SpaceRev, &revision) != nil {
				return errors.New("spacecredential: invalid space revision")
			}
			if _, err := syntax.ParseTID(revision); err != nil {
				return errors.New("spacecredential: invalid space revision")
			}
		}
		token = output.Credential
		return nil
	})
	// A wrong host explains any other failure, so it is reported first.
	if <-hostChecked; hostErr != nil {
		stage, reason = "credential_identity", hostReason
		return nil, hostErr
	}
	if err != nil {
		return nil, err
	}
	stage, reason = "credential_validation", "claims"
	claims, err := validateCredential(ctx, token, x.issuerDID, x.spaceURI, keyID, x.signingKeys, x.now())
	if err != nil {
		switch {
		case errors.Is(err, errMalformedCredential):
			reason = "credential_shape"
		case errors.Is(err, errCredentialSigningKey):
			reason = "signing_key"
		case errors.Is(err, spacesdk.ErrVerification):
			reason = "verification"
		}
		return nil, err
	}
	readOrigin, readClient := x.origin, x.client
	if x.repoDID != "" {
		readOrigin, readClient = x.repoOrigin, x.repoClient
	}
	kemKeys, _ := x.signingKeys.(repoKEMResolver)
	return &Credential{
		kemKeys:            kemKeys,
		atmailOnly:         x.atmailOnly,
		incomingOnly:       x.incomingOnly,
		personalOnly:       x.personalOnly,
		fileOnly:           x.fileOnly,
		personalCollection: x.personalCollection,
		contactsOnly:       x.contactsOnly,
		authorityOnly:      x.authorityOnly,
		repoDID:            x.repoDID,
		token:              token, key: key, spaceURI: x.spaceURI, origin: readOrigin, client: readClient,
		now: x.now, expiresAt: time.Unix(claims.ExpiresAt, 0).UTC(), renewalWindow: x.renewalWindow,
	}, nil
}

// repoCheckCoversSpaceHost reports whether verifyRepoHost has just made the
// same forced check that verifySpaceHost would make: the same DID, through the
// same DID resolver, against the same pinned origin. That resolver reads both
// hosts from the DID document's one PDS endpoint, so a second forced fetch only
// adds a PLC round trip. Other resolver types may read different fields, so
// they always get both checks.
func (x *Exchanger) repoCheckCoversSpaceHost() bool {
	if x.repoDID == "" || x.repoDID != x.issuerDID || x.repoOrigin != x.origin {
		return false
	}
	repos, ok := x.repoKeys.(*DIDSigningKeyResolver)
	spaces, sameKind := x.signingKeys.(*DIDSigningKeyResolver)
	return ok && sameKind && repos != nil && repos == spaces
}

func (x *Exchanger) verifySpaceHost(ctx context.Context, did syntax.DID) error {
	// Re-resolve for every short-lived credential acquisition. A cached DID
	// document could otherwise keep an old host authoritative indefinitely.
	var resolved string
	var err error
	if keys, ok := x.signingKeys.(*DIDSigningKeyResolver); ok {
		// Match provider preflight using the endpoint and key from one snapshot.
		resolved, _, err = keys.ResolveRepoSource(ctx, did, true)
	} else {
		resolved, err = x.signingKeys.ResolveSpaceHost(ctx, did, true)
	}
	if err != nil || !validResolvedOrigin(resolved) {
		return errors.New("spacecredential: resolved space host does not match pinned origin")
	}
	if !exactResolvedOrigin(resolved, x.origin) {
		// A read with an existing credential reports a move only when the
		// document also has a usable encryption key. Require the same here.
		if keys, ok := x.signingKeys.(repoKEMResolver); ok {
			confirmed, _, err := keys.ResolveRepoKEM(ctx, did, false)
			if err != nil || !exactResolvedOrigin(confirmed, resolved) {
				return errors.New("spacecredential: resolved space host does not match pinned origin")
			}
		}
		return repository.TargetMismatch("repo_pds_origin")
	}
	return nil
}

// A move needs a clean HTTPS origin, or loopback HTTP as in provider preflight.
func validResolvedOrigin(raw string) bool {
	origin, err := url.Parse(raw)
	if err != nil || origin.Hostname() == "" || !exactResolvedOrigin(raw, raw) {
		return false
	}
	if origin.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(origin.Hostname())
	return origin.Scheme == "http" && (strings.EqualFold(origin.Hostname(), "localhost") || (ip != nil && ip.IsLoopback()))
}

func exactResolvedOrigin(resolved, expected string) bool {
	target, err := url.Parse(resolved)
	if err != nil || target.User != nil || target.Opaque != "" || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return false
	}
	return sameOrigin(target, expected)
}

func validateSpaceURI(raw string) (string, error) {
	return validateTypedSpaceURI(raw, mailbox.MailboxSpaceType)
}

func validateTypedSpaceURI(raw, spaceType string) (string, error) {
	if !strings.HasPrefix(raw, "at://") || strings.ContainsAny(raw, "?# \t\r\n") {
		return "", errors.New("spacecredential: exact mailbox space URI is required")
	}
	parts := strings.Split(strings.TrimPrefix(raw, "at://"), "/")
	if len(parts) != 4 || parts[1] != "space" || parts[2] != spaceType {
		return "", errors.New("spacecredential: exact mailbox space URI is required")
	}
	did, err := syntax.ParseDID(parts[0])
	if err != nil {
		return "", errors.New("spacecredential: invalid space authority DID")
	}
	if _, err := syntax.ParseRecordKey(parts[3]); err != nil || parts[3] == "*" {
		return "", errors.New("spacecredential: invalid exact mailbox space key")
	}
	return did.String(), nil
}

// maxRefusalBodyBytes bounds the error reply read for its XRPC error name.
const maxRefusalBodyBytes = 4 << 10

type exchangeRefusal struct {
	status int
	// name and challenge are raw upstream values. Callers must filter them before logging.
	name, challenge string
	// rateLimit holds Retry-After and the policy window plus one; 0 is absent.
	rateLimit [2]int
}

func (e *exchangeRefusal) Error() string {
	return fmt.Sprintf("spacecredential: credential exchange failed with HTTP %d", e.status)
}
func (e *exchangeRefusal) XRPCErrorName() string       { return e.name }
func (e *exchangeRefusal) AuthChallenge() string       { return e.challenge }
func (e *exchangeRefusal) RetryAfterSeconds() int      { return e.rateLimit[0] - 1 }
func (e *exchangeRefusal) RateLimitWindowSeconds() int { return e.rateLimit[1] - 1 }

func decodeBoundedJSON(reader io.Reader, maximum int64, output any) error {
	data, err := io.ReadAll(io.LimitReader(reader, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return errors.New("spacecredential: credential response exceeded limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return errors.New("spacecredential: invalid credential response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("spacecredential: credential response contained trailing data")
	}
	return nil
}
