package main

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/atmailapi"
	"github.com/comail-atproto/space-host/internal/atmospheremail"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const (
	atmailBridgeKind = "atmail-bridge"
	// The proposal recommends to look up a public record again after this time.
	atmailRecordTime = 5 * time.Minute
)

func newAtmailBridgeAccountsRuntime(origin string, c filesConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) (*groupwareAccountsRuntime, func()) {
	vault := &dropbatVault{file: c.VaultFile, key: c.VaultKeyFile}
	runtime := &groupwareAccountsRuntime{origin: origin, kind: atmailBridgeKind, apiPrefix: atmospheremail.BridgePrefix, directory: directory,
		profile: func(account onboardingbroker.Account) string { return atmailBridgeProfile(account.DID) },
		build: func(account onboardingbroker.Account) groupwareRuntime {
			member := &atmosphereMailRuntime{did: account.DID, pdsOrigin: account.PDSOrigin, files: c, options: options, vault: vault,
				config: oauthclient.Config{ClientID: origin + oauthclient.SharedInboxMetadataPath, CallbackURL: origin + oauthclient.AtmosphereMailCallbackPath}}
			return newAtmailBridgeRuntime(member)
		}, handlers: map[string]groupwareRuntime{}}
	return runtime, func() { runtime.Close(); vault.close() }
}

// atmailBridgeName stands for the member's mailbox in a signed request of Inbox.
// The real key of the Space is in the member's public record.
func atmailBridgeName(did string) string {
	return "at://" + did + "/space/" + atmail.MailboxSpaceType + "/bridge"
}

func atmailBridgeProfile(did string) string {
	return groupwareAccountProfile(atmailBridgeKind, atmailBridgeName(did))
}

// atmailBridgeRuntime lets one member exchange mail with apps that use Paul
// Frazee's proposal. They allow it apart from Atmosphere Mail, and it has its own
// session. Their public record says which mailbox is theirs, so a mailbox that
// another app opened for them is used, and stays when they leave.
type atmailBridgeRuntime struct {
	*atmosphereMailRuntime
	mu      sync.Mutex
	own     string // the member's Space, as their public record named it at ownTime
	ownTime time.Time
}

func newAtmailBridgeRuntime(member *atmosphereMailRuntime) *atmailBridgeRuntime {
	b := &atmailBridgeRuntime{atmosphereMailRuntime: member}
	member.format = openMailFormat{
		manager: func(config oauthclient.Config, store *authvault.Store) (atmosphereMailManager, error) {
			return oauthclient.NewAtmailBridge(config, store)
		},
		profile: atmailBridgeProfile(member.did),
		open:    b.open,
		close:   b.close,
		mailbox: b.mailbox,
	}
	return b
}

func (b *atmailBridgeRuntime) discover(ctx context.Context, did string) (atmailapi.Destination, error) {
	// This only reads, so the session that writes is not needed.
	client, err := atmailapi.NewClient(b.pdsOrigin, b.did, b.options.repoKeys, b.options.network, b.options.allowHTTP, new(oauthclient.SessionDoer))
	if err != nil {
		return atmailapi.Destination{}, err
	}
	return client.Discover(ctx, did)
}

// space returns the member's own mailbox. ErrNoDeclaration means that nobody can find
// it, because their public record is gone or another app made one that is no use here.
func (b *atmailBridgeRuntime) space(ctx context.Context) (string, error) {
	b.mu.Lock()
	own := b.own
	if time.Since(b.ownTime) > atmailRecordTime {
		own = ""
	}
	b.mu.Unlock()
	if own != "" {
		return own, nil
	}
	found, err := b.discover(ctx, b.did)
	if unusable(err) {
		err = atmailapi.ErrNoDeclaration
	}
	if err != nil {
		return "", err
	}
	b.remember(found.SpaceURI)
	return found.SpaceURI, nil
}

// unusable is an answer that does not change by another try.
func unusable(err error) bool {
	return errors.Is(err, atmailapi.ErrUnsupported) || errors.Is(err, atmailapi.ErrBadDeclaration)
}

func (b *atmailBridgeRuntime) remember(space string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.own, b.ownTime = space, time.Now()
}

// comailMailboxKey is the key of the mailbox that Comail opens for a member. It is
// always the same, so that Comail can close it also when the public record no longer
// names it. Another app needs the mailbox that it opened itself, so Comail never
// closes or changes that one.
func comailMailboxKey(did string) string {
	sum := sha256.Sum256([]byte("comail-mailbox\x00" + did))
	return "comail-" + strings.ToLower(base32.StdEncoding.EncodeToString(sum[:10]))
}

func (b *atmailBridgeRuntime) comailMailbox() string {
	return "at://" + b.did + "/space/" + atmail.MailboxSpaceType + "/" + comailMailboxKey(b.did)
}

func spaceKeyOf(space string) string { return space[strings.LastIndex(space, "/")+1:] }

func (b *atmailBridgeRuntime) open(ctx context.Context, doer *oauthclient.SessionDoer) error {
	own := b.comailMailbox()
	switch found, err := b.discover(ctx, b.did); {
	case err == nil && found.SpaceURI != own:
		b.remember(found.SpaceURI)
		return nil
	case err != nil && !errors.Is(err, atmailapi.ErrNoDeclaration):
		return err // Comail does not replace a record that it does not understand.
	}
	space, err := b.atmosphereMailRuntime.space(doer, atmail.MailboxSpaceType, comailMailboxKey(b.did))
	if err != nil {
		return err
	}
	if _, err := space.Ensure(ctx); err != nil {
		return err
	}
	limits := atmail.BridgeLimits()
	if err := space.EnsureAtmailDeclaration(ctx, &limits); err != nil {
		return err
	}
	b.remember(own)
	return nil
}

func (b *atmailBridgeRuntime) close(ctx context.Context, doer *oauthclient.SessionDoer) error {
	space, err := b.atmosphereMailRuntime.space(doer, atmail.MailboxSpaceType, comailMailboxKey(b.did))
	if err != nil {
		return err
	}
	if err := space.CloseAtmailMailbox(ctx); err != nil {
		return err
	}
	switch found, err := b.discover(ctx, b.did); {
	case err == nil && found.SpaceURI == b.comailMailbox():
		if err := space.RemoveAtmailDeclaration(ctx); err != nil {
			return err
		}
	case err != nil && !errors.Is(err, atmailapi.ErrNoDeclaration) && !unusable(err):
		return err
	}
	b.remember("")
	return nil
}

// Senders puts the mailbox in front of the cursor. In another mailbox the cursor means
// nothing, so the list starts again there.
func (b *atmailBridgeRuntime) Senders(ctx context.Context, after string) ([]officialspaces.IncomingSender, string, error) {
	own, err := b.space(ctx)
	if errors.Is(err, atmailapi.ErrNoDeclaration) {
		err = atmospheremail.ErrNotJoined
	}
	if err != nil {
		return nil, "", err
	}
	start := spaceKeyOf(own) + "/"
	cursor, same := strings.CutPrefix(after, start)
	if !same {
		cursor = ""
	}
	senders, next, err := b.atmosphereMailRuntime.Senders(ctx, cursor)
	return senders, start + next, err
}

func (b *atmailBridgeRuntime) mailbox(ctx context.Context) (*officialspaces.IncomingMailbox, error) {
	space, err := b.space(ctx)
	if errors.Is(err, atmailapi.ErrNoDeclaration) {
		err = atmospheremail.ErrNotJoined
	}
	if err != nil {
		return nil, err
	}
	session := func(ctx context.Context) (*oauthclient.SessionDoer, error) {
		session, err := b.session(ctx)
		return session.InSpace(spaceKeyOf(space)), err
	}
	lanes := b.lanes(space, session, spacecredential.NewAtmailAuthority, spacecredential.NewAtmail)
	return officialspaces.NewAtmailIncoming(lanes.config, lanes.senders, lanes.deliveries)
}

// Joined also needs the public record, because another app of the member can
// remove or replace it.
func (b *atmailBridgeRuntime) Joined(ctx context.Context) (bool, error) {
	joined, err := b.atmosphereMailRuntime.Joined(ctx)
	if err != nil || !joined {
		return false, err
	}
	_, err = b.space(ctx)
	if errors.Is(err, atmailapi.ErrNoDeclaration) {
		return false, nil
	}
	return err == nil, err
}

func (b *atmailBridgeRuntime) Letter(ctx context.Context, sender string, key officialspaces.IncomingKey) (letter atmail.Letter, err error) {
	err = b.read(ctx, func(mailbox *officialspaces.IncomingMailbox) error {
		letter, err = mailbox.Letter(ctx, sender, key)
		return err
	})
	if err != nil {
		return letter, err
	}
	// An answer names messages of the member. Their own copies, which are in the
	// sender's mailbox, say which emails those were.
	var out *officialspaces.AtmailOutgoing
	for index, parent := range letter.Parents {
		if parent.Sender != b.did {
			continue
		}
		if out == nil {
			out, err = b.outgoing(ctx, sender)
			if errors.Is(err, atmospheremail.ErrNoMailbox) {
				break // They can't be answered any more, but what they wrote still arrives.
			}
			if err != nil {
				return atmail.Letter{}, err
			}
		}
		own, err := out.Own(ctx, parent.MessageID)
		if err != nil {
			return atmail.Letter{}, err
		}
		if own != nil && own.EnvelopeCID == parent.EnvelopeCID {
			letter.Parents[index].EmailID = own.EmailID()
		}
	}
	return letter, nil
}

func (b *atmailBridgeRuntime) outgoing(ctx context.Context, recipient string) (*officialspaces.AtmailOutgoing, error) {
	found, err := b.discover(ctx, recipient)
	if errors.Is(err, atmailapi.ErrNoDeclaration) || unusable(err) {
		return nil, atmospheremail.ErrNoMailbox
	}
	if err != nil {
		return nil, err
	}
	return officialspaces.NewAtmailOutgoing(officialspaces.OutgoingConfig{Origin: b.pdsOrigin, SenderDID: b.did, SpaceURI: found.SpaceURI, AllowHTTP: b.options.allowHTTP},
		found.Limits, spaceWriter(func(ctx context.Context) (officialspaces.ScopedDoer, error) { return b.session(ctx) }))
}

func (b *atmailBridgeRuntime) SendLetter(ctx context.Context, delivery atmospheremail.LetterDelivery) error {
	if delivery.CreatedAt.IsZero() {
		return atmospheremail.ErrInvalid
	}
	if err := b.mustHaveJoined(ctx); err != nil {
		return err
	}
	out, err := b.outgoing(ctx, delivery.Recipient)
	if err != nil {
		return err
	}
	// Only the member's own host answers here, so a refusal is about what they allowed.
	return notJoined(out.Leave(ctx, delivery.Letter, delivery.CreatedAt, b.others(ctx, delivery)...))
}

// maxOthers limits how many mailboxes Comail looks in for an earlier message.
const maxOthers = 10

// others returns the mailboxes of the other recipients, if the message answers one that
// Comail has to look up. Each recipient must get the same message, also one who was
// not part of the conversation before.
func (b *atmailBridgeRuntime) others(ctx context.Context, delivery atmospheremail.LetterDelivery) []*officialspaces.AtmailOutgoing {
	if !slices.ContainsFunc(delivery.Letter.Parents, func(parent atmail.LetterRef) bool { return parent.EnvelopeCID == "" }) {
		return nil
	}
	var others []*officialspaces.AtmailOutgoing
	people := slices.Concat(delivery.Letter.To, delivery.Letter.Cc)
	slices.Sort(people)
	for _, did := range slices.Compact(people) {
		if did == delivery.Recipient || did == b.did || len(others) == maxOthers {
			continue
		}
		if out, err := b.outgoing(ctx, did); err == nil { // One who can't be reached now must not hold up the others.
			others = append(others, out)
		}
	}
	return others
}

func (b *atmailBridgeRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	key, err := readContactsAssertionKey(b.files.InboxAssertionKeyFile)
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	atmospheremail.Handler{Key: key, Bridge: b, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: b.files.InboxIssuer, ActorDID: b.did,
		SpaceURI: atmailBridgeName(b.did), ProfileID: b.format.profile, Epoch: atmospheremail.BridgeEpoch}}.ServeHTTP(w, r)
}
