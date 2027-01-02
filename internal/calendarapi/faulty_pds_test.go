package calendarapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// faultyPDS is the signed fake PDS of this package with calendar writes that a
// test can delay or drop.
type faultyPDS struct {
	*sourceAPITestProvider
	// onWrite sees a batch before it is saved. save commits it, now or later.
	// Without a response or an error the batch is saved and answered.
	onWrite func(collections []string, save func()) (*http.Response, error)
}

func newFaultyPDS(t *testing.T) *faultyPDS {
	t.Helper()
	p := newSourceAPITestProvider(t, sourceAPITestActor)
	p.target.SpaceURI = "at://" + sourceAPITestActor + "/space/" + calendar.SpaceType + "/primary"
	p.target.Epoch = officialspaces.CalendarPinnedEpoch
	return &faultyPDS{sourceAPITestProvider: p}
}

func (p *faultyPDS) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return faultyPDSDoer{p}, nil
}

func (p *faultyPDS) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return faultyPDSDoer{p}, nil
}

type faultyPDSDoer struct{ pds *faultyPDS }

func (faultyPDSDoer) Close() {}

func (d faultyPDSDoer) Do(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	p := d.pds
	if endpoint != "com.atproto.space.applyWrites" {
		return sourceAPIProviderDoer{provider: p.sourceAPITestProvider}.Do(ctx, r, endpoint)
	}
	var input struct {
		Writes []struct {
			Collection string          `json:"collection"`
			RKey       string          `json:"rkey"`
			Value      json.RawMessage `json:"value"`
		} `json:"writes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		return nil, err
	}
	collections, results := []string{}, []map[string]string{}
	p.mu.Lock()
	for _, write := range input.Writes {
		if p.records[write.Collection+"/"+write.RKey] != nil {
			p.mu.Unlock()
			return sourceAPIResponse(r, http.StatusBadRequest, "application/json", []byte(`{"error":"RecordAlreadyExists"}`)), nil
		}
		collections = append(collections, write.Collection)
		results = append(results, map[string]string{"$type": "com.atproto.space.applyWrites#createResult", "uri": spaceuri.Wire(p.target.SpaceURI) + "/" + p.actor + "/" + write.Collection + "/" + write.RKey, "cid": "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
	}
	p.mu.Unlock()
	save := func() {
		creates := make([]officialspaces.Create, 0, len(input.Writes))
		for _, write := range input.Writes {
			creates = append(creates, officialspaces.Create{Collection: write.Collection, RKey: write.RKey, Value: write.Value})
		}
		p.save(creates...)
	}
	if p.onWrite != nil {
		if response, err := p.onWrite(collections, save); response != nil || err != nil {
			if response != nil {
				response.Request = r
			}
			return response, err
		}
	}
	save()
	body, _ := json.Marshal(map[string]any{"results": results})
	return sourceAPIResponse(r, http.StatusOK, "application/json", body), nil
}

func (p *faultyPDS) save(creates ...officialspaces.Create) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, create := range creates {
		p.records[create.Collection+"/"+create.RKey] = append(json.RawMessage(nil), create.Value...)
	}
	p.writeCount++
}

func (p *faultyPDS) calendar(t *testing.T) (*AccountBackend, Actor) {
	t.Helper()
	client, err := officialspaces.NewCalendar(officialspaces.Config{Origin: p.target.Origin, SpaceAuthorityDID: p.actor, RepoDID: p.actor, SpaceKey: "primary", Epoch: p.target.Epoch,
		RepoSigningKeys: sourceAPIKeyResolver{provider: p.sourceAPITestProvider}, ApplicationRecordValidator: calendarstate.ValidateCreate}, p, p)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewAccountBackend(client, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	return backend, Actor{DID: p.actor, Owner: true}
}

func inventedEvent(title string) map[string]any {
	return map[string]any{"title": title, "description": "", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false}
}
