package main

// Read-only checks for members whose PDS moved. Neither mode writes to a PDS or
// to the admission registry. The dry run may save the session's rotated OAuth
// token and DPoP nonces, and may create the account's lock file; see
// docs/snapshot-diagnostics.md. Output names accounts by their position in the
// plan and uses fixed words only, never a DID, host, path or provider text.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/securefile"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const maxMovedAccounts = 16

// movedError is a fixed word that is safe to print.
type movedError string

func (e movedError) Error() string { return string(e) }

type movedPDSPlan struct {
	BrokerConfigFile string           `json:"brokerConfigFile,omitempty"`
	Accounts         []movedPDSMember `json:"accounts"`
}

type movedPDSMember struct {
	DID       string `json:"did"`
	OldOrigin string `json:"oldOrigin"`
	NewOrigin string `json:"newOrigin"`
	SpaceKey  string `json:"spaceKey"`
}

func readMovedPDSPlan(path string, allowHTTP bool) (movedPDSPlan, error) {
	var plan movedPDSPlan
	data, err := securefile.Read(path, maxConfigBytes)
	if err != nil {
		return plan, movedError("plan_unreadable")
	}
	if movedBadKeys(data) || decodeTransitionJSON(data, &plan) != nil {
		return plan, movedError("plan_invalid")
	}
	if len(plan.Accounts) == 0 || len(plan.Accounts) > maxMovedAccounts {
		return plan, movedError("plan_invalid")
	}
	for _, member := range plan.Accounts {
		_, didErr := syntax.ParseDID(member.DID)
		_, keyErr := syntax.ParseRecordKey(member.SpaceKey)
		if didErr != nil || keyErr != nil || member.SpaceKey == "*" || member.OldOrigin == member.NewOrigin ||
			!movedCanonicalOrigin(member.OldOrigin, allowHTTP) || !movedCanonicalOrigin(member.NewOrigin, allowHTTP) {
			return plan, movedError("plan_invalid")
		}
	}
	return plan, nil
}

// movedBadKeys reports a key that is repeated or is not spelled exactly as
// the schema names it. encoding/json matches keys case-insensitively, so an
// alias such as "NewOrigin" must be refused here.
func movedBadKeys(data []byte) bool {
	top := []string{"brokerConfigFile", "accounts"}
	account := []string{"did", "oldOrigin", "newOrigin", "spaceKey"}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var scan func(keys []string) bool
	scan = func(keys []string) bool {
		token, err := decoder.Token()
		if err != nil {
			return true
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] || !slices.Contains(keys, name) {
					return true
				}
				seen[name] = true
				var next []string
				if name == "accounts" {
					next = account
				}
				if scan(next) {
					return true
				}
			}
		case json.Delim('['):
			for decoder.More() {
				if scan(keys) {
					return true
				}
			}
		default:
			return false
		}
		_, err = decoder.Token()
		return err != nil
	}
	return scan(top)
}

// movedCanonicalOrigin accepts only an exact canonical origin, so no query,
// fragment or trailing marker can change the XRPC request.
func movedCanonicalOrigin(raw string, allowHTTP bool) bool {
	parsed, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, "?#") || parsed.ForceQuery || parsed.String() != raw || parsed.Host != strings.ToLower(parsed.Host) {
		return false
	}
	if allowHTTP && parsed.Scheme == "http" && parsed.Hostname() == "127.0.0.1" && parsed.Port() != "" && parsed.Path == "" {
		return true
	}
	return cleanPublicHTTPSOrigin(raw)
}

// runMovedPDSCheck makes only unauthenticated GET requests, each through the
// pinned transport that refuses private addresses and redirects.
func runMovedPDSCheck(ctx context.Context, plan movedPDSPlan, allowHTTP bool, out io.Writer) {
	clients := map[string]*http.Client{}
	client := func(origin string) *http.Client {
		if _, ok := clients[origin]; !ok {
			pinned, _, err := oauthclient.NewPinnedHTTPClientWithResolver(origin, allowHTTP, movedNameResolver)
			if err != nil {
				pinned = nil
			}
			clients[origin] = pinned
		}
		return clients[origin]
	}
	for index, member := range plan.Accounts {
		oldClient, newClient := client(member.OldOrigin), client(member.NewOrigin)
		oldServer, newServer := movedServerDID(ctx, oldClient, member.OldOrigin), movedServerDID(ctx, newClient, member.NewOrigin)
		same := "unknown"
		if oldServer != "" && newServer != "" {
			same = map[bool]string{true: "yes", false: "no"}[oldServer == newServer]
		}
		fmt.Fprintf(out, "account=%d old_repo=%s new_repo=%s same_server=%s new_spaces=%s\n", index+1,
			movedRepoStatus(ctx, oldClient, member.OldOrigin, member.DID), movedRepoStatus(ctx, newClient, member.NewOrigin, member.DID),
			same, movedSpacesSupport(ctx, newClient, member))
	}
}

func movedGet(ctx context.Context, client *http.Client, origin, method string, query url.Values) (*http.Response, error) {
	if client == nil {
		return nil, movedError("origin_refused")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/xrpc/"+method+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	return client.Do(request)
}

func movedRepoStatus(ctx context.Context, client *http.Client, origin, did string) string {
	response, err := movedGet(ctx, client, origin, "com.atproto.sync.getRepoStatus", url.Values{"did": {did}})
	if err != nil {
		return "error"
	}
	defer response.Body.Close()
	var body struct {
		Active bool   `json:"active"`
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	decoded := json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&body) == nil
	switch {
	case !decoded:
		return "error"
	case response.StatusCode == http.StatusOK && body.Active:
		return "active"
	case response.StatusCode == http.StatusOK && slices.Contains([]string{"deactivated", "takendown", "suspended", "deleted", "desynchronized", "throttled"}, body.Status):
		return body.Status
	case response.StatusCode == http.StatusOK:
		return "inactive"
	case response.StatusCode == http.StatusBadRequest && body.Error == "RepoNotFound":
		return "not_found"
	default:
		return "error"
	}
}

func movedServerDID(ctx context.Context, client *http.Client, origin string) string {
	response, err := movedGet(ctx, client, origin, "com.atproto.server.describeServer", url.Values{})
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	var body struct {
		DID string `json:"did"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&body) != nil {
		return ""
	}
	if _, err := syntax.ParseDID(body.DID); err != nil {
		return ""
	}
	return body.DID
}

func movedSpacesSupport(ctx context.Context, client *http.Client, member movedPDSMember) string {
	space := spaceuri.Wire("at://" + member.DID + "/space/" + mailbox.MailboxSpaceType + "/" + member.SpaceKey)
	response, err := movedGet(ctx, client, member.NewOrigin, "com.atproto.space.getSpace", url.Values{"space": {space}})
	if err != nil {
		return "unknown"
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusUnauthorized:
		return "supported"
	case spaceprovision.IsUnsupportedResponse(response):
		return "unsupported"
	default:
		return "unknown"
	}
}

// movedPDSReader returns the member's read-only mailbox view of the old PDS,
// or a fixed-word error.
type movedPDSReader func(context.Context, movedPDSMember) (officialspaces.ScopedDoer, error)

// movedNoWriter makes the dry run unable to write: every write lane fails.
type movedNoWriter struct{}

func (movedNoWriter) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("moved-PDS dry run never writes")
}

type movedOneReader struct{ doer officialspaces.ScopedDoer }

// The dry run closes the session itself, after the last read.
type movedKeepOpen struct{ officialspaces.ScopedDoer }

func (movedKeepOpen) Close() {}

func (r movedOneReader) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return movedKeepOpen{r.doer}, nil
}

// runMovedPDSDryRun reads the old Space as the member and prints counts,
// sizes and one digest over (collection, rkey, CID). It never prints values.
func runMovedPDSDryRun(ctx context.Context, plan movedPDSPlan, acquire movedPDSReader, allowHTTP bool, out io.Writer) {
	for index, member := range plan.Accounts {
		fmt.Fprintf(out, "account=%d %s\n", index+1, movedReadOne(ctx, member, acquire, allowHTTP))
	}
}

func movedReadOne(ctx context.Context, member movedPDSMember, acquire movedPDSReader, allowHTTP bool) string {
	doer, err := acquire(ctx, member)
	if err != nil {
		return movedFailure("session", err)
	}
	defer doer.Close()
	client, err := officialspaces.New(officialspaces.Config{
		Origin: member.OldOrigin, SpaceAuthorityDID: member.DID, RepoDID: member.DID, SpaceKey: member.SpaceKey,
		Epoch: officialspaces.PinnedEpoch, AllowHTTP: allowHTTP, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate,
	}, movedNoWriter{}, movedOneReader{doer})
	if err != nil {
		return "session=unknown read=failed step=configuration"
	}
	records, err := client.InspectRecords(ctx, "", false)
	if err != nil {
		return movedFailure("list_records", err)
	}
	counts := map[string][2]int{}
	lines := make([]string, 0, len(records))
	invalid, blobs, blobBytes := 0, 0, 0
	for _, record := range records {
		count := counts[record.Collection]
		counts[record.Collection] = [2]int{count[0] + 1, count[1] + len(record.Value)}
		lines = append(lines, record.Collection+"\x00"+record.RKey+"\x00"+record.CID)
		if client.ValidateApplicationCreate(officialspaces.Create{Collection: record.Collection, RKey: record.RKey, Value: record.Value}) != nil {
			invalid++
		}
		if record.Collection != mailbox.MessageCollection {
			continue
		}
		var message mailbox.MessageRecord
		if json.Unmarshal(record.Value, &message) != nil {
			continue
		}
		raw, err := client.GetBlob(ctx, message.Raw.Ref.Link)
		if err != nil {
			return movedFailure("get_blob", err)
		}
		if int64(len(raw)) != message.Size || mailbox.RawSHA256(raw) != message.SHA256 {
			clear(raw)
			return "session=alive read=failed step=blob_mismatch"
		}
		blobs, blobBytes = blobs+1, blobBytes+len(raw)
		clear(raw)
	}
	slices.Sort(lines)
	digest := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	result := fmt.Sprintf("session=alive records=%d invalid_records=%d blobs=%d blob_bytes=%d digest=sha256:%s",
		len(records), invalid, blobs, blobBytes, hex.EncodeToString(digest[:]))
	collections := make([]string, 0, len(counts))
	for collection := range counts {
		collections = append(collections, collection)
	}
	slices.Sort(collections)
	for _, collection := range collections {
		result += fmt.Sprintf(" %s=%d/%dB", strings.TrimPrefix(collection, "email.atmos."), counts[collection][0], counts[collection][1])
	}
	return result
}

// movedFailure names a failed step with fixed words, a status and a known
// XRPC error name only.
func movedFailure(step string, err error) string {
	var word movedError
	switch {
	case errors.Is(err, oauthclient.ErrReauthorizationRequired):
		return "session=dead step=" + step
	case errors.Is(err, authvault.ErrAccountBusy):
		return "session=busy step=" + step
	case errors.As(err, &word):
		return "session=unchecked state=" + string(word)
	case step == "session":
		return "session=refused step=session"
	}
	line := "session=unknown read=failed step=" + step
	var provider *officialspaces.ProviderError
	if errors.As(err, &provider) {
		line = fmt.Sprintf("session=alive read=failed step=%s upstream_status=%d", step, provider.Status)
		if code := provider.KnownCode(); code != "" {
			line += " upstream_error=" + code
		}
	}
	var status interface{ HTTPStatus() int }
	if provider == nil && errors.As(err, &status) {
		line += fmt.Sprintf(" upstream_status=%d", status.HTTPStatus())
	}
	var failure interface{ FailureReason() string }
	if errors.As(err, &failure) {
		line += " reason=" + failure.FailureReason()
	}
	return line
}

// movedRequireOwner refuses to run unless this process is the owner of the
// vault, its key and their directory, and can write that directory. A root
// or read-only run would replace or fail to save the live broker's vault.
func movedRequireOwner(euid int, vaultFile, keyFile string) error {
	for _, path := range []string{vaultFile, keyFile, filepath.Dir(vaultFile), filepath.Dir(keyFile)} {
		info, err := os.Stat(path)
		if err != nil {
			return movedError("vault_unavailable")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != euid || (info.IsDir() && info.Mode().Perm()&0o200 == 0) {
			return movedError("owner_mismatch")
		}
	}
	return nil
}

var movedEUID = os.Geteuid

// movedNameResolver is nil in production, like the broker's own managers.
var movedNameResolver oauthclient.IPResolver

// openMovedPDSReader resumes the stored Inbox-login session for each account
// from the broker's vault, read-only and without session cleanup.
func openMovedPDSReader(ctx context.Context, configPath string, resolve func(context.Context, string) (string, error)) (movedPDSReader, func(), error) {
	configured, err := loadConfig(configPath)
	if err != nil {
		return nil, nil, movedError("config_invalid")
	}
	if err := movedRequireOwner(movedEUID(), configured.VaultFile, configured.VaultKeyFile); err != nil {
		return nil, nil, err
	}
	shared := os.Getenv("COMAIL_INBOX_SHARED_OAUTH")
	if shared != "0" && shared != "1" {
		return nil, nil, movedError("environment_unset")
	}
	if resolve == nil {
		resolver, err := spacecredential.NewDIDSigningKeyResolver(configured.PLCOrigin, false)
		if err != nil {
			return nil, nil, movedError("config_invalid")
		}
		resolve = func(ctx context.Context, did string) (string, error) {
			host, _, err := resolver.ResolveRepoSource(ctx, syntax.DID(did), true)
			return host, err
		}
	}
	return newMovedReader(ctx, configured, shared == "1", resolve)
}

// newMovedReader opens the vault only beside a running lock-aware broker and
// returns the per-account acquire with every guard.
func newMovedReader(ctx context.Context, configured config, shared bool, resolve func(context.Context, string) (string, error)) (movedPDSReader, func(), error) {
	// Only a running broker that takes account locks and serves this exact
	// vault is safe to run beside. Check before opening: opening creates a
	// lock file next to the vault.
	if !authvault.LockAwareBrokerRunning(configured.VaultFile) {
		return nil, nil, movedError("broker_not_lock_aware")
	}
	vault, err := authvault.OpenWithoutMigration(configured.VaultFile, configured.VaultKeyFile)
	if err != nil {
		return nil, nil, movedError("vault_unavailable")
	}
	if vault.UseAccountLocks() != nil {
		_ = vault.Close()
		return nil, nil, movedError("broker_not_lock_aware")
	}
	registry, err := onboardingbroker.OpenExistingAdmissionRegistry(ctx, vault, configured.accountLimit())
	if err != nil {
		_ = vault.Close()
		return nil, nil, movedError("vault_unavailable")
	}
	inbox, err := newInboxLoginRuntime(configured, vault, shared)
	if err != nil || inbox == nil {
		_ = vault.Close()
		return nil, nil, movedError("config_invalid")
	}
	acquire := func(ctx context.Context, member movedPDSMember) (officialspaces.ScopedDoer, error) {
		if !vault.LockAwareBrokerRunning() {
			return nil, movedError("broker_not_lock_aware")
		}
		// Hold the account for every check and the resume. The session's own
		// lock shares this hold in this process and keeps it until Close.
		release, err := vault.LockAccount(ctx, member.DID)
		if err != nil {
			return nil, err
		}
		defer release()
		admissions, err := registry.Snapshot(ctx)
		if err != nil {
			return nil, movedError("vault_unavailable")
		}
		index := slices.IndexFunc(admissions, func(a onboardingbroker.Admission) bool { return a.Account.DID == member.DID })
		if index < 0 || admissions[index].Account.PDSOrigin != member.OldOrigin || admissions[index].Account.SpaceKey != member.SpaceKey {
			return nil, movedError("admission_mismatch")
		}
		if err := movedState(ctx, resolve, member); err != nil {
			return nil, err
		}
		admission := admissions[index]
		account := admission.Account
		legacyID := configured.BrokerOrigin + admission.SteadyMetadataPath
		clientID, err := inboxClientID(legacyID)
		if err != nil {
			return nil, movedError("admission_mismatch")
		}
		if _, err := vault.GetRecord(ctx, inboxClientKeyRecordName(clientID)); err != nil {
			return nil, movedError("client_key_missing")
		}
		manager, err := inbox.manager(ctx, account, oauthclient.Config{
			DID: account.DID, Handle: account.Handle, Origin: account.PDSOrigin, SpaceKey: account.SpaceKey,
			CallbackURL: configured.BrokerOrigin + "/oauth/steady/callback", ClientID: legacyID,
			Resolver: movedNameResolver,
		})
		if err != nil {
			return nil, movedError("manager_unavailable")
		}
		id, err := onboardingbroker.ReadySessionID(ctx, vault, account)
		if err != nil {
			return nil, movedError("no_ready_session")
		}
		return manager.AcquireInboxMailReader(ctx, id)
	}
	return acquire, func() { _ = vault.Close() }, nil
}

// movedState reads only an account whose DID document names the plan's new
// PDS. The live broker refuses such an account before it resumes the session;
// the account lock covers any other path.
func movedState(ctx context.Context, resolve func(context.Context, string) (string, error), member movedPDSMember) error {
	current, err := resolve(ctx, member.DID)
	if err != nil {
		return movedError("did_unresolved")
	}
	switch strings.TrimSuffix(current, "/") {
	case member.OldOrigin:
		return movedError("not_moved")
	case member.NewOrigin:
		return nil
	default:
		return movedError("plan_mismatch")
	}
}

// movedQuietLogs drops the standard logger: Go's HTTP transport writes raw
// bytes from a misbehaving server there, which could carry account data.
func movedQuietLogs() { log.SetOutput(io.Discard) }

// movedPDSMain runs one moved-PDS mode. set holds every flag given on the
// command line, so an empty value still selects and fails this mode.
func movedPDSMain(set map[string]string) int {
	movedQuietLogs()
	checkPath, check := set["moved-pds-check"]
	dryRunPath, dryRun := set["moved-pds-dry-run"]
	if check == dryRun || len(set) != 1 || !safeAbsolutePath(checkPath+dryRunPath) {
		fmt.Fprintln(os.Stderr, "comail-spaces-broker: moved-pds: usage")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	plan, err := readMovedPDSPlan(checkPath+dryRunPath, false)
	if err == nil && check != (plan.BrokerConfigFile == "") {
		err = movedError("plan_invalid")
	}
	if err == nil && check {
		runMovedPDSCheck(ctx, plan, false, os.Stdout)
	} else if err == nil {
		var acquire movedPDSReader
		var closeVault func()
		if !safeAbsolutePath(plan.BrokerConfigFile) {
			err = movedError("plan_invalid")
		} else if acquire, closeVault, err = openMovedPDSReader(ctx, plan.BrokerConfigFile, nil); err == nil {
			defer closeVault()
			runMovedPDSDryRun(ctx, plan, acquire, false, os.Stdout)
		}
	}
	if err != nil {
		word := "failed"
		var fixed movedError
		if errors.As(err, &fixed) {
			word = string(fixed)
		}
		fmt.Fprintln(os.Stderr, "comail-spaces-broker: moved-pds:", word)
		return 1
	}
	return 0
}
