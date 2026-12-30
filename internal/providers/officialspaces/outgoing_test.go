package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

type outgoingWriter func(*http.Request, string) (*http.Response, error)

func (f outgoingWriter) AcquireWriter(_ context.Context, target Target) (ScopedDoer, error) {
	if target.Origin != "https://sender.example" || target.RepoDID != testDID || target.SpaceURI != incomingSpace {
		return nil, repository.ErrTarget
	}
	return &scriptedDoer{handle: f}, nil
}

// outgoingPDS plays the sender's own host.
type outgoingPDS struct {
	t      *testing.T
	kept   map[string]string // record key to CID
	upload int
	// lost drops the answer of a create that worked.
	lost  bool
	wrong string
	calls []string
}

func (p *outgoingPDS) outgoing() *Outgoing {
	p.t.Helper()
	only := func(endpoints ...string) outgoingWriter {
		return func(r *http.Request, endpoint string) (*http.Response, error) {
			for _, allowed := range endpoints {
				if endpoint == allowed {
					return p.answer(r, endpoint)
				}
			}
			p.t.Error("the wrong sign-in was used for", endpoint)
			return nil, errors.New("refused")
		}
	}
	outgoing, err := NewOutgoing(OutgoingConfig{Origin: "https://sender.example", SenderDID: testDID, SpaceURI: incomingSpace}, only(uploadBlobEndpoint), only(createRecordEndpoint, getRecordEndpoint))
	if err != nil {
		p.t.Fatal(err)
	}
	return outgoing
}

func (p *outgoingPDS) uri(key string) string {
	return spaceuri.Wire(incomingSpace + "/" + testDID + "/" + incoming.DeliveryCollection + "/" + key)
}

func (p *outgoingPDS) answer(r *http.Request, endpoint string) (*http.Response, error) {
	p.calls = append(p.calls, strings.TrimPrefix(endpoint, "com.atproto."))
	switch endpoint {
	case uploadBlobEndpoint:
		if p.upload != 0 {
			return jsonResponse(r, p.upload, `{"error":"ScopeMissingError"}`), nil
		}
		data, _ := io.ReadAll(r.Body)
		return jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"message/rfc822","size":%d}}`, testBlobCID(p.t, data), len(data))), nil
	case createRecordEndpoint:
		var input struct {
			Space, Repo, Collection, RKey string
			Validate                      *bool
			Record                        json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Space != spaceuri.Wire(incomingSpace) || input.Repo != testDID || input.Collection != incoming.DeliveryCollection || input.Validate == nil || *input.Validate {
			p.t.Errorf("create %+v %v", input, err)
		}
		if p.kept[input.RKey] != "" {
			return jsonResponse(r, http.StatusBadRequest, `{"error":"InvalidRequest"}`), nil
		}
		value, err := atdata.UnmarshalJSON(input.Record)
		if err != nil || len(value) != 3 || value["$type"] != incoming.DeliveryCollection {
			p.t.Error("record", string(input.Record), err)
		}
		id, _, _ := atmail.CID(value)
		p.kept[input.RKey] = id.String()
		if p.lost {
			return nil, errors.New("connection reset")
		}
		if p.wrong != "" {
			return jsonResponse(r, http.StatusOK, p.wrong), nil
		}
		return jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"uri":%q,"cid":%q}`, p.uri(input.RKey), id)), nil
	case getRecordEndpoint:
		key := r.URL.Query().Get("rkey")
		if p.kept[key] == "" {
			return jsonResponse(r, http.StatusBadRequest, `{"error":"RecordNotFound"}`), nil
		}
		return jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"uri":%q,"cid":%q,"value":{}}`, p.uri(key), p.kept[key])), nil
	}
	return nil, errors.New("unexpected " + endpoint)
}

func TestOutgoingLeavesOneDeliveryHoweverOftenItIsRepeated(t *testing.T) {
	const at = "2026-12-30T01:00:00.000Z"
	p := &outgoingPDS{t: t, kept: map[string]string{}, lost: true}
	outgoing := p.outgoing()
	if err := outgoing.Leave(t.Context(), "trip", at, []byte(incomingEmail)); err == nil {
		t.Fatal("a lost answer was reported as delivered")
	}
	p.lost, p.calls = false, nil
	for range 2 {
		if err := outgoing.Leave(t.Context(), "trip", at, []byte(incomingEmail)); err != nil || len(p.kept) != 1 {
			t.Fatal(err, p.kept)
		}
	}
	if len(p.calls) != 6 || p.calls[2] != "space.getRecord" {
		t.Fatal(p.calls)
	}
	if err := outgoing.Leave(t.Context(), "trip", at, []byte("Subject: another\r\n\r\n")); !errors.Is(err, ErrDeliveryConflict) {
		t.Fatal("another email took over the key", err)
	}
	if err := outgoing.Leave(t.Context(), "trip", "2026-12-30T02:00:00.000Z", []byte(incomingEmail)); !errors.Is(err, ErrDeliveryConflict) {
		t.Fatal("another time took over the key", err)
	}
	p.calls = nil
	if err := outgoing.Leave(t.Context(), "second", at, []byte(incomingEmail)); err != nil || len(p.kept) != 2 || len(p.calls) != 2 {
		t.Fatal(err, p.calls)
	}
}

func TestOutgoingRefusesWhatItCannotTrust(t *testing.T) {
	const at = "2026-12-30T01:00:00.000Z"
	for name, test := range map[string]struct {
		key, at string
		email   []byte
		pds     outgoingPDS
		want    error
	}{
		"bad key":          {"a/b", at, []byte(incomingEmail), outgoingPDS{}, mailbox.ErrInvalidRecord},
		"bad time":         {"trip", "today", []byte(incomingEmail), outgoingPDS{}, mailbox.ErrInvalidRecord},
		"empty":            {"trip", at, nil, outgoingPDS{}, mailbox.ErrInvalidRecord},
		"too large":        {"trip", at, make([]byte, mailbox.MaxRawMessageBytes+1), outgoingPDS{}, mailbox.ErrMessageTooLarge},
		"sign-in ended":    {"trip", at, []byte(incomingEmail), outgoingPDS{upload: http.StatusForbidden}, ErrDeliveryUpload},
		"other receipt":    {"trip", at, []byte(incomingEmail), outgoingPDS{wrong: `{"uri":"at:space/did:plc:x/email.atmos.incoming/primary/did:plc:x/email.atmos.delivery/trip","cid":"` + testCID + `"}`}, mailbox.ErrIntegrity},
		"other content":    {"trip", at, []byte(incomingEmail), outgoingPDS{wrong: `{"uri":"` + (&outgoingPDS{}).uri("trip") + `","cid":"` + testCID + `"}`}, mailbox.ErrIntegrity},
		"sign-in is named": {"trip", at, []byte(incomingEmail), outgoingPDS{upload: http.StatusForbidden}, ErrReauthorizationRequired},
	} {
		p := test.pds
		p.t, p.kept = t, map[string]string{}
		if err := p.outgoing().Leave(t.Context(), test.key, test.at, test.email); !errors.Is(err, test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, config := range []OutgoingConfig{
		{Origin: "https://sender.example", SenderDID: testDID, SpaceURI: strings.Replace(incomingSpace, "incoming", "mailbox", 1)},
		{Origin: "https://sender.example", SenderDID: "anna", SpaceURI: incomingSpace},
		{Origin: "http://sender.example", SenderDID: testDID, SpaceURI: incomingSpace},
	} {
		if _, err := NewOutgoing(config, outgoingWriter(nil), outgoingWriter(nil)); !errors.Is(err, repository.ErrTarget) {
			t.Error(config, err)
		}
	}
}
