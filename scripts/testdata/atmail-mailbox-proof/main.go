// Command atmail-mailbox-proof checks synthetic deliveries on a disposable PDS.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/atmailapi"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/comail-atproto/space-host/scripts/testdata/internal/pdsproof"
)

const spaceKey = "atmail-proof"

type accountFile struct {
	DID       string `json:"did"`
	AccessJWT string `json:"accessJwt"`
}

type proofOutput struct {
	Provisioned                     bool `json:"provisioned"`
	DeliveryPublished               bool `json:"deliveryPublished"`
	DeliveryRead                    bool `json:"deliveryRead"`
	OwnDeliveryReconciled           bool `json:"ownDeliveryReconciled"`
	StoreRetainedAndRead            bool `json:"storeRetainedAndRead"`
	InvalidSenderRejected           bool `json:"invalidSenderRejected"`
	OtherWriterRead                 bool `json:"otherWriterRead"`
	ThirdAccountReadRejected        bool `json:"thirdAccountReadRejected"`
	SenderOtherDeliveryReadRejected bool `json:"senderOtherDeliveryReadRejected"`
	OptOutBlocksCachedWrite         bool `json:"optOutBlocksCachedWrite"`
}

type published struct {
	URI, CID string
	Message  atmail.Message
}

func main() {
	var origin, plcOrigin, senderPath, recipientPath, thirdPath string
	flag.StringVar(&origin, "origin", "https://pds-proof.test", "exact disposable PDS origin")
	flag.StringVar(&plcOrigin, "plc-origin", "http://127.0.0.1:3001", "exact disposable PLC origin")
	flag.StringVar(&senderPath, "sender-file", "/tmp/sender.json", "synthetic sender account")
	flag.StringVar(&recipientPath, "recipient-file", "/tmp/recipient.json", "synthetic recipient account")
	flag.StringVar(&thirdPath, "third-file", "/tmp/third.json", "synthetic third account")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	result, err := run(ctx, origin, plcOrigin, senderPath, recipientPath, thirdPath)
	if encodeErr := json.NewEncoder(os.Stdout).Encode(result); encodeErr != nil {
		os.Exit(1)
	}
	if err != nil {
		// Only fixed step names cross this boundary, never upstream error text.
		fmt.Fprintln(os.Stderr, "atmail mailbox proof failed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, origin, plcOrigin, senderPath, recipientPath, thirdPath string) (proofOutput, error) {
	var result proofOutput
	var accounts [3]accountFile
	for i, path := range []string{senderPath, recipientPath, thirdPath} {
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &accounts[i]) != nil || accounts[i].AccessJWT == "" {
			return result, errors.New("read synthetic accounts")
		}
		did, err := syntax.ParseDID(accounts[i].DID)
		if err != nil || did.Method() != "plc" {
			return result, errors.New("invalid synthetic account")
		}
	}
	sender, recipient, third := accounts[0], accounts[1], accounts[2]
	if sender.DID == recipient.DID || sender.DID == third.DID || recipient.DID == third.DID {
		return result, errors.New("accounts must be distinct")
	}
	owner, err := pdsproof.NewBearerDoer(origin, recipient.AccessJWT)
	if err != nil {
		return result, errors.New("construct owner session")
	}
	defer owner.Close()
	if err := provision(ctx, origin, recipient.DID, owner); err != nil {
		return result, errors.New("provision and verify recipient")
	}
	result.Provisioned = true
	space := "at://" + recipient.DID + "/space/" + atmail.MailboxSpaceType + "/" + spaceKey
	resolver, err := spacecredential.NewPLCSigningKeyResolver(plcOrigin, true)
	if err != nil {
		return result, errors.New("construct signing key resolver")
	}
	authority := &credentialReaderSource{origin: origin, space: space, token: recipient.AccessJWT, resolver: resolver, authority: true}
	repos := *authority
	repos.authority = false
	mailbox, err := officialspaces.NewAtmailMailbox(officialspaces.AtmailMailboxConfig{
		Origin: origin, SpaceURI: space, Epoch: officialspaces.AtmailMailboxPinnedEpoch, AllowHTTP: true, RepoSigningKeys: resolver,
	}, authority, &repos)
	if err != nil {
		return result, errors.New("construct recipient reader")
	}
	message := atmail.Message{
		ID: "c1d7a0b2-7f35-4c1e-8a64-20b9d3e5f781", Sender: sender.DID, To: []string{recipient.DID},
		Subject: "Synthetic Atmail proof", Markdown: "Hello **recipient**.", CreatedAt: time.Now().UTC(),
		Extensions: map[string]any{"labProof": map[string]any{"text": "preserved extension"}},
	}
	target := officialspaces.Target{Origin: origin, SpaceURI: space, RepoDID: sender.DID, Epoch: officialspaces.AtmailMailboxPinnedEpoch}
	writer := pdsproof.NewWriterSource(origin, sender.AccessJWT)
	sent, err := publish(ctx, writer, target, message, "delivery")
	if err != nil {
		return result, errors.New("publish sender delivery")
	}
	result.DeliveryPublished = true
	read, err := mailbox.ReadDeliveries(ctx)
	if err != nil || verifyRead(read, []published{sent}, 0) != nil {
		return result, errors.New("read exact sender delivery")
	}
	result.DeliveryRead = true
	senderDoer, err := pdsproof.NewBearerDoer(origin, sender.AccessJWT)
	if err != nil {
		return result, errors.New("construct sender session")
	}
	defer senderDoer.Close()
	senderClient, err := atmailapi.NewClient(origin, sender.DID, resolver, nil, true, senderDoer)
	if err != nil {
		return result, errors.New("construct sender atmail client")
	}
	reconciled, found, err := senderClient.GetOwnDelivery(ctx, space, "delivery", sent.CID)
	if err != nil || !found || reconciled.CID != sent.CID || reconciled.URI != spaceuri.Wire(sent.URI) {
		return result, errors.New("reconcile own delivery")
	}
	result.OwnDeliveryReconciled = true
	storeSpace := "at://" + recipient.DID + "/space/" + atmail.StoreSpaceType + "/" + spaceKey
	storeProv, err := spaceprovision.New(spaceprovision.Config{Origin: origin, DID: recipient.DID, SpaceKey: spaceKey, SpaceType: atmail.StoreSpaceType, AllowHTTP: true}, owner)
	if err != nil {
		return result, errors.New("construct store provisioner")
	}
	if _, err := storeProv.Ensure(ctx); err != nil {
		return result, errors.New("provision recipient store")
	}
	ownerClient, err := atmailapi.NewClient(origin, recipient.DID, resolver, nil, true, owner)
	if err != nil {
		return result, errors.New("construct recipient atmail client")
	}
	pair, err := atmail.BuildImportedPair(recipient.DID, read.Deliveries[0].Delivery, spaceuri.Wire(read.Deliveries[0].URI), read.Deliveries[0].CID, time.Now().UTC())
	if err != nil {
		return result, errors.New("build imported pair")
	}
	if err := ownerClient.CommitPair(ctx, storeSpace, pair); err != nil {
		return result, errors.New("commit imported pair")
	}
	storeReaderSource := &storeCredentialSource{origin: origin, space: storeSpace, token: recipient.AccessJWT, resolver: resolver}
	atmailStore, err := officialspaces.NewAtmailStore(officialspaces.AtmailMailboxConfig{
		Origin: origin, SpaceURI: storeSpace, Epoch: officialspaces.AtmailStorePinnedEpoch, AllowHTTP: true, RepoSigningKeys: resolver,
	}, storeReaderSource)
	if err != nil {
		return result, errors.New("construct recipient store reader")
	}
	storeRead, err := atmailStore.ReadStore(ctx)
	if err != nil || len(storeRead.Items) != 1 || storeRead.Items[0].RecordKey != pair.RecordKey || storeRead.Items[0].Mail.EnvelopeCID != pair.EnvelopeCID || storeRead.Items[0].Mail.Message.ID != message.ID {
		return result, errors.New("read retained item from store")
	}
	result.StoreRetainedAndRead = true
	forged := message
	forged.Sender = third.DID
	forged.ID = "58df650a-6542-4b79-a560-7ee3c893d016"
	if _, err := publish(ctx, writer, target, forged, "forged"); err != nil {
		return result, errors.New("publish forged sender probe")
	}
	read, err = mailbox.ReadDeliveries(ctx)
	if err != nil || verifyRead(read, []published{sent}, 1) != nil {
		return result, errors.New("exclude forged sender delivery")
	}
	result.InvalidSenderRejected = true
	other := message
	other.Sender = third.DID
	other.ID = "de7fa7bb-ce40-4b1d-aea6-960071ca0f73"
	target.RepoDID = third.DID
	otherSent, err := publish(ctx, pdsproof.NewWriterSource(origin, third.AccessJWT), target, other, "other-delivery")
	if err != nil {
		return result, errors.New("publish other writer delivery")
	}
	read, err = mailbox.ReadDeliveries(ctx)
	if err != nil || verifyRead(read, []published{sent, otherSent}, 1) != nil {
		return result, errors.New("read both writers before privacy probes")
	}
	result.OtherWriterRead = true
	for _, probe := range []struct {
		account   accountFile
		repo, key string
		passed    *bool
	}{
		{third, sender.DID, "delivery", &result.ThirdAccountReadRejected},
		{sender, third.DID, "other-delivery", &result.SenderOtherDeliveryReadRejected},
	} {
		reader := *authority
		reader.token = probe.account.AccessJWT
		credential, err := reader.AcquireReader(ctx, officialspaces.Target{Origin: origin, SpaceURI: space, RepoDID: recipient.DID, Epoch: officialspaces.AtmailMailboxPinnedEpoch})
		if credential != nil {
			credential.Close()
		}
		if !credentialDenied(err) {
			return result, errors.New("non-reader credential refusal")
		}
		doer, err := pdsproof.NewBearerDoer(origin, probe.account.AccessJWT)
		if err != nil {
			return result, errors.New("construct privacy probe session")
		}
		err = requireReadDenied(ctx, doer, origin, space, probe.repo, probe.key)
		doer.Close()
		if err != nil {
			return result, errors.New("cross-writer bearer read refusal")
		}
		*probe.passed = true
	}
	mailboxProv, err := spaceprovision.New(spaceprovision.Config{Origin: origin, DID: recipient.DID, SpaceKey: spaceKey, SpaceType: atmail.MailboxSpaceType, AllowHTTP: true}, owner)
	if err != nil {
		return result, errors.New("construct mailbox opt-out provisioner")
	}
	if err := mailboxProv.DisableAtmailMailbox(ctx); err != nil {
		return result, errors.New("disable recipient mailbox")
	}
	if _, err := senderClient.Discover(ctx, recipient.DID); !errors.Is(err, atmailapi.ErrNoDeclaration) {
		return result, errors.New("declaration still advertised after opt-out")
	}
	// Prove mailbox permissions reject writes even with a cached mailbox URI:
	// provision and immediately disable sender's mailbox, then let third write
	// to the cached URI; sender's mailbox authority must admit zero writers.
	if err := provision(ctx, origin, sender.DID, senderDoer); err != nil {
		return result, errors.New("provision sender mailbox for opt-out check")
	}
	senderMailboxProv, err := spaceprovision.New(spaceprovision.Config{Origin: origin, DID: sender.DID, SpaceKey: spaceKey, SpaceType: atmail.MailboxSpaceType, AllowHTTP: true}, senderDoer)
	if err != nil {
		return result, errors.New("construct sender opt-out provisioner")
	}
	if err := senderMailboxProv.DisableAtmailMailbox(ctx); err != nil {
		return result, errors.New("disable sender mailbox")
	}
	senderSpace := "at://" + sender.DID + "/space/" + atmail.MailboxSpaceType + "/" + spaceKey
	afterOptOut := message
	afterOptOut.Sender = third.DID
	afterOptOut.To = []string{sender.DID}
	afterOptOut.ID = "9b2a6cc1-1111-4000-8000-000000000099"
	cachedTarget := officialspaces.Target{Origin: origin, SpaceURI: senderSpace, RepoDID: third.DID, Epoch: officialspaces.AtmailMailboxPinnedEpoch}
	// A sender PDS accepts a local write into the sender's own repo and notifies
	// the recipient's Space authority; the disabled mailbox policy must refuse
	// that notification so zero writers or deliveries appear on the authority.
	_, _ = publish(ctx, pdsproof.NewWriterSource(origin, third.AccessJWT), cachedTarget, afterOptOut, "after-opt-out")
	senderAuth := &credentialReaderSource{origin: origin, space: senderSpace, token: sender.AccessJWT, resolver: resolver, authority: true}
	senderRepos := *senderAuth
	senderRepos.authority = false
	senderMailbox, err := officialspaces.NewAtmailMailbox(officialspaces.AtmailMailboxConfig{
		Origin: origin, SpaceURI: senderSpace, Epoch: officialspaces.AtmailMailboxPinnedEpoch, AllowHTTP: true, RepoSigningKeys: resolver,
	}, senderAuth, &senderRepos)
	if err != nil {
		return result, errors.New("construct sender mailbox reader")
	}
	afterRead, err := senderMailbox.ReadDeliveries(ctx)
	if err != nil || len(afterRead.Deliveries) != 0 || afterRead.Invalid != 0 || afterRead.Unsupported != 0 {
		return result, errors.New("disabled mailbox admitted cached-declaration write")
	}
	result.OptOutBlocksCachedWrite = true
	return result, nil
}

func provision(ctx context.Context, origin, did string, doer spaceprovision.Doer) error {
	client, err := spaceprovision.New(spaceprovision.Config{Origin: origin, DID: did, SpaceKey: spaceKey, SpaceType: atmail.MailboxSpaceType, AllowHTTP: true}, doer)
	if err != nil {
		return err
	}
	if _, err := client.Ensure(ctx); err != nil {
		return err
	}
	if err := client.EnsureAtmailDeclaration(ctx, nil); err != nil {
		return err
	}
	return client.Verify(ctx)
}

func publish(ctx context.Context, source officialspaces.WriterSource, target officialspaces.Target, message atmail.Message, rkey string) (published, error) {
	raw, err := atmail.Delivery(message, message.CreatedAt)
	if err != nil {
		return published{}, err
	}
	value, err := atdata.UnmarshalJSON(raw)
	if err != nil {
		return published{}, err
	}
	id, _, err := atmail.CID(value)
	if err != nil {
		return published{}, err
	}
	expected := published{URI: target.SpaceURI + "/" + target.RepoDID + "/" + atmail.DeliveryCollection + "/" + rkey, CID: id.String(), Message: message}
	body, err := json.Marshal(map[string]any{"space": spaceuri.Wire(target.SpaceURI), "repo": target.RepoDID, "collection": atmail.DeliveryCollection, "rkey": rkey, "record": raw, "validate": false})
	if err != nil {
		return published{}, err
	}
	writer, err := source.AcquireWriter(ctx, target)
	if err != nil {
		return published{}, err
	}
	defer writer.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.Origin+"/xrpc/com.atproto.space.createRecord", bytes.NewReader(body))
	if err != nil {
		return published{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := writer.Do(ctx, request, "com.atproto.space.createRecord")
	if err != nil {
		return published{}, err
	}
	defer response.Body.Close()
	var receipt struct{ URI, CID, ValidationStatus string }
	if response.StatusCode != http.StatusOK || decodeJSON(response.Body, &receipt) != nil || receipt.URI != spaceuri.Wire(expected.URI) || receipt.CID != expected.CID {
		return published{}, errors.New("delivery receipt did not match")
	}
	return expected, nil
}

func verifyRead(read officialspaces.AtmailRead, expected []published, invalid int) error {
	if len(read.Deliveries) != len(expected) || read.Invalid != invalid || read.Unsupported != 0 || len(read.UnavailableWriters) != 0 {
		return errors.New("delivery counts did not match")
	}
	seen := make(map[string]bool)
	for _, want := range expected {
		matched := false
		for _, got := range read.Deliveries {
			message := got.Delivery.Message
			if got.URI == want.URI && !seen[got.URI] && got.CID == want.CID && message.Sender == want.Message.Sender && message.ID == want.Message.ID && message.Markdown == want.Message.Markdown && message.Subject == want.Message.Subject && reflect.DeepEqual(message.Extensions, want.Message.Extensions) {
				seen[got.URI], matched = true, true
				break
			}
		}
		if !matched {
			return errors.New("delivery content did not match")
		}
	}
	return nil
}

func requireReadDenied(ctx context.Context, doer spaceprovision.Doer, origin, space, repo, rkey string) error {
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {repo}, "collection": {atmail.DeliveryCollection}, "rkey": {rkey}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/xrpc/com.atproto.space.getRecord?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	response, err := doer.Do(ctx, request, "com.atproto.space.getRecord")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var failure struct{ Error, Message string }
	if response.StatusCode != http.StatusBadRequest || decodeJSON(response.Body, &failure) != nil || failure.Error != "RepoNotFound" {
		return errors.New("cross-writer read was not refused")
	}
	return nil
}

func credentialDenied(err error) bool {
	var failure *spacecredential.AcquisitionError
	return errors.As(err, &failure) && failure.Stage() == "credential_exchange" && failure.Reason() == "http_status" && failure.HTTPStatus() == http.StatusBadRequest && failure.UpstreamError() == "SpaceNotFound"
}

type credentialReaderSource struct {
	origin, space, token string
	resolver             *spacecredential.PLCSigningKeyResolver
	authority            bool
}

func (s *credentialReaderSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	owner, err := spacecredential.ParseAtmailSpaceURI(s.space)
	if err != nil || target.SpaceURI != s.space || target.Epoch != officialspaces.AtmailMailboxPinnedEpoch || s.authority && (target.RepoDID != owner || target.Origin != s.origin) {
		return nil, repository.ErrTarget
	}
	config := spacecredential.Config{SpaceURI: s.space, SpaceHostOrigin: s.origin, SigningKeys: s.resolver, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen}
	var exchanger *spacecredential.Exchanger
	if s.authority {
		exchanger, err = spacecredential.NewAtmailAuthority(config)
	} else {
		exchanger, err = spacecredential.NewAtmail(spacecredential.AtmailConfig{Config: config, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: s.resolver})
	}
	if err != nil {
		return nil, err
	}
	return exchanger.Acquire(ctx, pdsproof.NewDelegationSource(s.origin, s.token, spaceuri.Wire(s.space)))
}

type storeCredentialSource struct {
	origin, space, token string
	resolver             *spacecredential.PLCSigningKeyResolver
}

func (s *storeCredentialSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	owner, err := spacecredential.ParseAtmailStoreSpaceURI(s.space)
	if err != nil || target.SpaceURI != s.space || target.Epoch != officialspaces.AtmailStorePinnedEpoch || target.RepoDID != owner {
		return nil, repository.ErrTarget
	}
	config := spacecredential.Config{SpaceURI: s.space, SpaceHostOrigin: s.origin, SigningKeys: s.resolver, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen}
	exchanger, err := spacecredential.NewAtmailStore(spacecredential.AtmailConfig{Config: config, RepoDID: owner, RepoOrigin: s.origin, RepoSigningKeys: s.resolver})
	if err != nil {
		return nil, err
	}
	return exchanger.Acquire(ctx, pdsproof.NewDelegationSource(s.origin, s.token, spaceuri.Wire(s.space)))
}

func decodeJSON(reader io.Reader, output any) error {
	data, err := io.ReadAll(io.LimitReader(reader, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return errors.New("invalid proof response")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return errors.New("invalid proof response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing proof response")
	}
	return nil
}
