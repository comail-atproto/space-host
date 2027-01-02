package calendarapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/contactstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestPersonalContactsWriteReadbackRetryTombstoneAndActorIsolation(t *testing.T) {
	ctx := context.Background()
	aliceProvider := newContactAPITestProvider(t, sourceAPITestActor)
	bob := "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	bobProvider := newContactAPITestProvider(t, bob)
	alice := newContactAPI(t, aliceProvider)
	bobAPI := newContactAPI(t, bobProvider)
	initial, err := alice.Read(ctx)
	if err != nil || initial.Revision() == "" || len(initial.List()) != 0 {
		t.Fatalf("initial authenticated contact recovery: state=%v err=%v", initial, err)
	}
	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	create := contactstate.ContactRequest{RequestID: "contact-api-create-0001", BaseState: initial.Revision(), Operation: contactstate.CreateContact, ContactID: contactID,
		Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Ada"}]},"emails":{"home":{"address":"ada@example.test"}},"phones":{"home":{"number":"+1-555-0100"}},"custom":{"x-comail-note":"private"}}`)}
	aliceProvider.loseNextWrite = true
	created, err := alice.Apply(ctx, create)
	if err != nil || len(created.List()) != 1 || aliceProvider.writeCount != 1 {
		t.Fatalf("lost write reply was not resolved by independent complete readback: state=%v writes=%d err=%v", created, aliceProvider.writeCount, err)
	}
	restarted := newContactAPI(t, aliceProvider)
	recovered, err := restarted.Read(ctx)
	if err != nil || recovered.Revision() != created.Revision() {
		t.Fatalf("restart did not recover the accepted contact state: state=%v err=%v", recovered, err)
	}
	if retry, retryErr := restarted.Apply(ctx, create); retryErr != nil || retry.Revision() != recovered.Revision() || aliceProvider.writeCount != 1 {
		t.Fatalf("exact retry was not answered from full canonical history: state=%v writes=%d err=%v", retry, aliceProvider.writeCount, retryErr)
	}
	updatedCard := json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Ada"},{"kind":"surname","value":"Lovelace"}]},"emails":{"home":{"address":"ada@example.test"},"work":{"address":"ada@work.example.test"}},"phones":{"home":{"number":"+1-555-0100"},"work":{"number":"+1-555-0101"}},"kind":"group","members":{"urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7":true}}`)
	update := contactstate.ContactRequest{RequestID: "contact-api-update-0001", BaseState: recovered.Revision(), Operation: contactstate.UpdateContact, ContactID: contactID, Card: updatedCard}
	updated, err := restarted.Apply(ctx, update)
	if err != nil || aliceProvider.writeCount != 2 {
		t.Fatalf("bounded JSContact group update: state=%v writes=%d err=%v", updated, aliceProvider.writeCount, err)
	}
	contact, ok := updated.Get(contactID)
	var recoveredCard map[string]any
	if ok {
		_ = json.Unmarshal(contact.Card, &recoveredCard)
	}
	members, _ := recoveredCard["members"].(map[string]any)
	if !ok || contact.Deleted || members["urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7"] != true || !strings.Contains(string(contact.Card), "surname") {
		t.Fatalf("supported group/custom card properties were not preserved: %#v", contact)
	}
	stale := create
	stale.RequestID = "contact-api-stale-0001"
	if _, err := restarted.Apply(ctx, stale); !errors.Is(err, contactstate.ErrConflict) {
		t.Fatalf("stale base was accepted: %v", err)
	}
	remove := contactstate.ContactRequest{RequestID: "contact-api-delete-0001", BaseState: updated.Revision(), Operation: contactstate.DeleteContact, ContactID: contactID}
	deleted, err := restarted.Apply(ctx, remove)
	if err != nil || aliceProvider.writeCount != 3 {
		t.Fatalf("delete tombstone write: state=%v writes=%d err=%v", deleted, aliceProvider.writeCount, err)
	}
	contact, ok = deleted.Get(contactID)
	if !ok || !contact.Deleted || len(deleted.List()) != 0 {
		t.Fatalf("delete did not recover as a tombstone: %#v", contact)
	}
	resurrect := update
	resurrect.RequestID = "contact-api-resurrect-0001"
	resurrect.BaseState = deleted.Revision()
	if _, err := restarted.Apply(ctx, resurrect); !errors.Is(err, contactstate.ErrTombstone) {
		t.Fatalf("deleted contact was restored: %v", err)
	}
	other, err := bobAPI.Read(ctx)
	if err != nil || len(other.List()) != 0 || len(bobProvider.records) != 0 || len(aliceProvider.records) != 6 {
		t.Fatalf("actor contact histories were not isolated: bob=%v aliceRecords=%d bobRecords=%d err=%v", other, len(aliceProvider.records), len(bobProvider.records), err)
	}
}

func TestPersonalContactsRejectsIncompleteMalformedAndForeignHistory(t *testing.T) {
	t.Run("missing operation claim", func(t *testing.T) {
		provider := newContactAPITestProvider(t, sourceAPITestActor)
		api := newContactAPI(t, provider)
		initial, err := api.Read(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		request := contactAPICreate("contact-api-incomplete-0001", initial.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada")
		if _, err := api.Apply(context.Background(), request); err != nil {
			t.Fatal(err)
		}
		for key := range provider.records {
			if strings.HasPrefix(key, contacts.OperationCollection+"/") {
				delete(provider.records, key)
				break
			}
		}
		if _, err := api.Read(context.Background()); err == nil {
			t.Fatal("incomplete revision/claim history was acknowledged")
		}
	})
	t.Run("malformed signed record", func(t *testing.T) {
		provider := newContactAPITestProvider(t, sourceAPITestActor)
		api := newContactAPI(t, provider)
		initial, err := api.Read(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		request := contactAPICreate("contact-api-malformed-0001", initial.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada")
		if _, err := api.Apply(context.Background(), request); err != nil {
			t.Fatal(err)
		}
		for key := range provider.records {
			if strings.HasPrefix(key, contacts.ContactCollection+"/") {
				provider.records[key] = json.RawMessage(`{"$type":`)
				break
			}
		}
		if _, err := api.Read(context.Background()); err == nil {
			t.Fatal("malformed authenticated history was acknowledged")
		}
	})
	t.Run("foreign actor payload", func(t *testing.T) {
		provider := newContactAPITestProvider(t, sourceAPITestActor)
		api := newContactAPI(t, provider)
		initial, err := api.Read(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		request := contactAPICreate("contact-api-foreign-0001", initial.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada")
		if _, err := api.Apply(context.Background(), request); err != nil {
			t.Fatal(err)
		}
		for key, value := range provider.records {
			if strings.HasPrefix(key, contacts.ContactCollection+"/") {
				var envelope map[string]any
				if err := json.Unmarshal(value, &envelope); err != nil {
					t.Fatal(err)
				}
				payload := envelope["payload"].(map[string]any)
				payload["actorDid"] = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
				provider.records[key], _ = json.Marshal(envelope)
				break
			}
		}
		if _, err := api.Read(context.Background()); err == nil {
			t.Fatal("foreign actor history was acknowledged")
		}
	})
}

func TestPersonalContactsDoesNotAcknowledgeWithoutIndependentReadback(t *testing.T) {
	ctx := context.Background()
	provider := newContactAPITestProvider(t, sourceAPITestActor)
	api := newContactAPI(t, provider)
	initial, err := api.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	request := contactAPICreate("contact-api-readback-0001", initial.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada")
	provider.loseNextWrite = true
	provider.denyReaderAfterNextWrite = true
	if state, err := api.Apply(ctx, request); !errors.Is(err, contactapi.ErrUnavailable) || state != nil || provider.writeCount != 1 {
		t.Fatalf("write was acknowledged without independent recovery: state=%v writes=%d err=%v", state, provider.writeCount, err)
	}
	provider.readerDenied = false
	restarted := newContactAPI(t, provider)
	if state, err := restarted.Apply(ctx, request); err != nil || len(state.List()) != 1 || provider.writeCount != 1 {
		t.Fatalf("exact retry did not recover the already committed write: state=%v writes=%d err=%v", state, provider.writeCount, err)
	}
}

func TestPersonalContactsConcurrentRequestsCannotAcknowledgeForks(t *testing.T) {
	ctx := context.Background()
	provider := newContactAPITestProvider(t, sourceAPITestActor)
	first := newContactAPI(t, provider)
	second := newContactAPI(t, provider)
	base, err := first.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	requests := []contactstate.ContactRequest{
		contactAPICreate("contact-api-race-0000001", base.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada"),
		contactAPICreate("contact-api-race-0000002", base.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Grace"),
	}
	start := make(chan struct{})
	type result struct {
		state *contactstate.State
		err   error
	}
	results := make(chan result, 2)
	var wait sync.WaitGroup
	for index, api := range []*contactapi.PersonalContacts{first, second} {
		wait.Add(1)
		go func(index int, api *contactapi.PersonalContacts) {
			defer wait.Done()
			<-start
			state, applyErr := api.Apply(ctx, requests[index])
			results <- result{state: state, err: applyErr}
		}(index, api)
	}
	close(start)
	wait.Wait()
	close(results)
	accepted, conflicts := 0, 0
	for result := range results {
		if result.err == nil {
			accepted++
		} else if errors.Is(result.err, contactstate.ErrConflict) {
			conflicts++
		} else {
			t.Fatalf("concurrent request returned unexpected error: %v", result.err)
		}
	}
	state, err := first.Read(ctx)
	if accepted != 1 || conflicts != 1 || err != nil || len(state.List()) != 1 || provider.writeCount != 1 || len(provider.records) != 2 {
		t.Fatalf("conflicting requests were acknowledged: accepted=%d conflicts=%d state=%v writes=%d records=%d err=%v", accepted, conflicts, state, provider.writeCount, len(provider.records), err)
	}
}

func TestPersonalContactsReadbackPreservesBoundedJSContact(t *testing.T) {
	provider := newContactAPITestProvider(t, sourceAPITestActor)
	api := newContactAPI(t, provider)
	initial, err := api.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	card, _ := json.Marshal(map[string]any{"@type": "Card", "version": "1.0", "uid": id, "kind": "group", "members": map[string]any{"urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7": true}, "notes": map[string]any{"custom-note": map[string]any{"note": strings.Repeat("x", 48<<10)}}})
	request := contactstate.ContactRequest{RequestID: "contact-api-bound-00001", BaseState: initial.Revision(), Operation: contactstate.CreateContact, ContactID: id, Card: card}
	state, err := api.Apply(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	contact, ok := state.Get(id)
	var recoveredCard map[string]any
	if ok {
		_ = json.Unmarshal(contact.Card, &recoveredCard)
	}
	notes, _ := recoveredCard["notes"].(map[string]any)
	note, _ := notes["custom-note"].(map[string]any)
	members, _ := recoveredCard["members"].(map[string]any)
	noteText, _ := note["note"].(string)
	if !ok || len(contact.Card) < 48<<10 || recoveredCard["kind"] != "group" || len(members) != 1 || len(noteText) != 48<<10 || provider.writeCount != 1 {
		t.Fatalf("bounded card did not survive write and complete authenticated rebuild: cardBytes=%d writes=%d", len(contact.Card), provider.writeCount)
	}
}

func newContactAPITestProvider(t *testing.T, actor string) *sourceAPITestProvider {
	t.Helper()
	provider := newSourceAPITestProvider(t, actor)
	provider.target = officialspaces.Target{Origin: provider.target.Origin, SpaceURI: "at://" + actor + "/space/" + contacts.SpaceType + "/contacts-test", RepoDID: actor, Epoch: contacts.PinnedEpoch}
	return provider
}

func contactAPICreate(requestID, base, id, name string) contactstate.ContactRequest {
	return contactstate.ContactRequest{RequestID: requestID, BaseState: base, Operation: contactstate.CreateContact, ContactID: id,
		Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","name":{"components":[{"kind":"given","value":"` + name + `"}]}}`)}
}

func newContactAPI(t *testing.T, provider *sourceAPITestProvider) *contactapi.PersonalContacts {
	t.Helper()
	client, err := officialspaces.NewContacts(officialspaces.Config{
		Origin: provider.target.Origin, SpaceAuthorityDID: provider.actor, RepoDID: provider.actor,
		SpaceKey: "contacts-test", Epoch: contacts.PinnedEpoch, RepoSigningKeys: sourceAPIKeyResolver{provider: provider},
		ApplicationRecordValidator: contactstate.ValidateCreate,
	}, sourceAPIProviderSource{provider: provider}, sourceAPIProviderSource{provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	acl, err := calendarmembership.NewContactsPersonal(calendarmembership.Config{Origin: provider.target.Origin, SpaceURI: provider.target.SpaceURI, Epoch: contacts.PinnedEpoch}, provider.actor, sourceAPIACLDoer{provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	api, err := contactapi.NewPersonal(provider.actor, client, acl)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

// A contact that the PDS refuses for its limit is told apart from an outage, so
// that webmail can say when to try again.
func TestPersonalContactsKeepThePDSWriteLimit(t *testing.T) {
	provider := newContactAPITestProvider(t, sourceAPITestActor)
	limited := &writeRateLimitDoer{provider: provider, retryAfter: "90"}
	client, err := officialspaces.NewContacts(officialspaces.Config{
		Origin: provider.target.Origin, SpaceAuthorityDID: provider.actor, RepoDID: provider.actor,
		SpaceKey: "contacts-test", Epoch: contacts.PinnedEpoch, RepoSigningKeys: sourceAPIKeyResolver{provider: provider},
		ApplicationRecordValidator: contactstate.ValidateCreate,
	}, limited, limited)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := calendarmembership.NewContactsPersonal(calendarmembership.Config{Origin: provider.target.Origin, SpaceURI: provider.target.SpaceURI, Epoch: contacts.PinnedEpoch}, provider.actor, sourceAPIACLDoer{provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	api, err := contactapi.NewPersonal(provider.actor, client, acl)
	if err != nil {
		t.Fatal(err)
	}
	book, err := api.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, err = api.Apply(t.Context(), contactAPICreate("contact-api-limited-1", book.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada"))
	refused := repository.RateLimit(err)
	if refused == nil {
		t.Fatal(err)
	}
	if seconds, _ := refused.RetryAfterSeconds(); seconds != 90 || limited.writes != 1 {
		t.Fatal(seconds, limited.writes)
	}
}
