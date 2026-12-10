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

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

type atmailScriptSource struct {
	check            func(Target) bool
	handle           func(*http.Request, string) (*http.Response, error)
	acquired, closed int
}

func (s *atmailScriptSource) AcquireReader(_ context.Context, target Target) (ScopedDoer, error) {
	if !s.check(target) {
		return nil, repository.ErrTarget
	}
	s.acquired++
	return &scriptedDoer{handle: s.handle, closed: func() { s.closed++ }}, nil
}

func TestAtmailReadValidationAndLimits(t *testing.T) {
	for _, mode := range []string{"valid and invalid", "writer bound", "record bound", "aggregate record bound", "byte bound", "unverified", "wrong URI", "wrong CID", "transport", "unsafe origin", "missing key", "removed writer", "canceled", "response bound", "exact record limit", "exact writer limit", "one failed writer"} {
		t.Run(mode, func(t *testing.T) {
			valid := atmailTestDelivery(t, testDID)
			values := map[string]json.RawMessage{"valid": valid}
			switch mode {
			case "valid and invalid":
				values["forged"] = atmailTestDelivery(t, testSpaceDID)
				values["future"] = json.RawMessage(strings.Replace(string(valid), `"version":1`, `"version":2`, 1))
				values["malformed"] = json.RawMessage(`{"$type":"network.atmail.delivery"}`)
				values["wrong-type"] = json.RawMessage(`{"$type":"network.atmail.mail"}`)
			case "byte bound":
				values = map[string]json.RawMessage{"oversized": json.RawMessage(`{"$type":"network.atmail.delivery","padding":"` + strings.Repeat("x", int(atmail.Ceilings().DeliveryBytes)) + `"}`)}
			case "record bound", "aggregate record bound", "exact record limit":
				values = map[string]json.RawMessage{}
				n := 1001
				if mode == "exact record limit" {
					n = 1000
				}
				if mode == "aggregate record bound" {
					n = 501
				}
				for i := 0; i < n; i++ {
					values[fmt.Sprintf("record-%04d", i)] = valid
				}
			}
			dids := []string{testDID}
			if mode == "valid and invalid" {
				dids = append(dids, "did:example:unavailable")
			}
			if mode == "aggregate record bound" || mode == "one failed writer" {
				dids = append(dids, testSpaceDID)
			}
			if mode == "writer bound" || mode == "exact writer limit" {
				n := 101
				if mode == "exact writer limit" {
					n = 100
				}
				dids = make([]string, n)
				for i := range dids {
					dids[i] = fmt.Sprintf("did:example:writer%d", i)
				}
			}
			pages := atmailTestPages(t, dids...)
			if mode == "removed writer" {
				pages = []json.RawMessage{json.RawMessage(inventoryPage(t, inventoryEntry(testDID, 1, 1))), json.RawMessage(inventoryPage(t, removedInventoryEntry(testDID, 2))), json.RawMessage(inventoryPage(t))}
			}
			page := 0
			authority := &atmailScriptSource{check: func(target Target) bool {
				return target == (Target{Origin: "https://authority.example", SpaceURI: atmailTestSpace, RepoDID: testSpaceDID, Epoch: AtmailMailboxPinnedEpoch})
			}, handle: func(r *http.Request, endpoint string) (*http.Response, error) {
				if endpoint != "com.atproto.space.listWriters" || r.URL.Query().Get("space") != spaceuri.Wire(atmailTestSpace) {
					t.Fatal("wrong authority request")
				}
				body := pages[page]
				page++
				return jsonResponse(r, http.StatusOK, string(body)), nil
			}}
			encoded := map[string][]byte{}
			cids := map[string]string{}
			var inventory []map[string]string
			for rkey, raw := range values {
				value, err := atdata.UnmarshalJSON(raw)
				if err != nil {
					t.Fatal(err)
				}
				cid, data, err := atmail.CID(value)
				if err != nil {
					t.Fatal(err)
				}
				encoded[rkey], cids[rkey] = data, cid.String()
				inventory = append(inventory, map[string]string{"collection": atmail.DeliveryCollection, "rkey": rkey, "cid": cid.String()})
			}
			recordReads := 0
			writer := &atmailScriptSource{check: func(target Target) bool {
				return target.Origin == "https://writer.example" && target.SpaceURI == atmailTestSpace && target.Epoch == AtmailMailboxPinnedEpoch
			}, handle: func(r *http.Request, endpoint string) (*http.Response, error) {
				if mode == "response bound" && endpoint == getRecordEndpoint {
					return nil, spacecredential.ErrReadResponseLimit
				}
				if mode == "transport" || mode == "one failed writer" && r.URL.Query().Get("repo") == testSpaceDID {
					return nil, errors.New("private transport error")
				}
				if r.URL.Query().Get("collection") != atmail.DeliveryCollection || r.URL.Query().Get("space") != spaceuri.Wire(atmailTestSpace) {
					t.Fatal("wrong repository target")
				}
				switch endpoint {
				case listRecordsEndpoint:
					data, err := json.Marshal(map[string]any{"records": inventory})
					if err != nil {
						t.Fatal(err)
					}
					return jsonResponse(r, http.StatusOK, string(data)), nil
				case getRecordEndpoint:
					recordReads++
					rkey := r.URL.Query().Get("rkey")
					uri := atmailTestSpace + "/" + r.URL.Query().Get("repo") + "/" + atmail.DeliveryCollection + "/" + rkey
					response := jsonResponse(r, http.StatusOK, `{}`)
					if mode == "unverified" {
						return response, nil
					}
					if mode == "wrong URI" {
						uri += "-other"
					}
					cid := cids[rkey]
					if mode == "wrong CID" {
						cid = testCID
					}
					response.Body = &spacesdk.RecordBody{ReadCloser: io.NopCloser(strings.NewReader("{}")), Record: spacesdk.VerifiedRecord{URI: uri, CID: cid, Value: encoded[rkey]}}
					return response, nil
				default:
					t.Fatal("unexpected writer method")
					return nil, nil
				}
			}}
			private, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			public, err := private.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			keys := &atmailFixtureKeys{authorityOrigin: "https://authority.example", writerOrigin: "https://writer.example", issuer: public}
			if mode == "unsafe origin" {
				keys.writerOrigin = "http://public.example"
			}
			if mode == "missing key" {
				keys.issuer = nil
			}
			mailbox, err := NewAtmailMailbox(AtmailMailboxConfig{Origin: keys.authorityOrigin, SpaceURI: atmailTestSpace, Epoch: AtmailMailboxPinnedEpoch, RepoSigningKeys: keys}, authority, writer)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			result, err := mailbox.ReadDeliveries(ctx)
			switch mode {
			case "writer bound", "record bound", "aggregate record bound", "byte bound", "response bound":
				if !errors.Is(err, ErrAtmailReadLimit) || len(result.Deliveries) != 0 || len(result.UnavailableWriters) != 0 {
					t.Fatalf("limit did not fail closed: %v", err)
				}
			case "exact record limit":
				if err != nil || len(result.Deliveries) != 1000 {
					t.Fatalf("exact record limit refused: %v", err)
				}
			case "exact writer limit":
				if err != nil || result.Invalid != 100 || len(keys.calls) != 100 {
					t.Fatalf("exact writer limit refused: %v", err)
				}
			case "one failed writer":
				if err != nil || len(result.Deliveries) != 1 || len(result.UnavailableWriters) != 1 || result.UnavailableWriters[0] != testSpaceDID {
					t.Fatalf("writer failure blocked other writer: %v", err)
				}
			case "canceled":
				if !errors.Is(err, context.Canceled) || len(result.Deliveries) != 0 {
					t.Fatalf("cancellation lost: %v", err)
				}
			case "valid and invalid":
				if err != nil || len(result.Deliveries) != 1 || result.Invalid != 3 || result.Unsupported != 1 || len(result.UnavailableWriters) != 1 {
					t.Fatalf("read result: valid=%d invalid=%d unsupported=%d unavailable=%d err=%v", len(result.Deliveries), result.Invalid, result.Unsupported, len(result.UnavailableWriters), err)
				}
				got := result.Deliveries[0]
				if got.CID != cids["valid"] || got.URI != atmailTestSpace+"/"+testDID+"/"+atmail.DeliveryCollection+"/valid" || got.Delivery.Message.Sender != testDID {
					t.Fatal("wrong delivery provenance")
				}
			case "removed writer":
				if err != nil || len(result.Deliveries) != 0 || writer.acquired != 0 || len(keys.calls) != 0 {
					t.Fatalf("removed writer was read: %v", err)
				}
			default:
				if err != nil || len(result.Deliveries) != 0 || len(result.UnavailableWriters) != 1 {
					t.Fatalf("failed writer returned mail: %v", err)
				}
			}
			if mode == "writer bound" && (writer.acquired != 0 || len(keys.calls) != 0) {
				t.Fatal("writer bound checked after resolution")
			}
			if mode == "record bound" && recordReads != 0 {
				t.Fatal("record bound checked after value fetch")
			}
			if authority.acquired != authority.closed || writer.acquired != writer.closed {
				t.Fatal("reader not closed")
			}
		})
	}
}

func TestAtmailProfileRejectsOtherEpochsAndTargets(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := key.PublicKey()
	keys := &discoveryTestResolver{key: public, origin: "https://writer.example"}
	reader := &atmailScriptSource{}
	valid := Config{Origin: "https://writer.example", SpaceAuthorityDID: testSpaceDID, SpaceKey: "inbox", RepoDID: testDID, Epoch: AtmailMailboxPinnedEpoch, RepoSigningKeys: keys}
	for _, alter := range []func(*Config){func(c *Config) { c.Epoch = CalendarPinnedEpoch }, func(c *Config) { c.Epoch = PinnedEpoch }, func(c *Config) { c.SpaceKey = "*" }, func(c *Config) { c.SpaceAuthorityDID = "invalid" }, func(c *Config) { c.RepoDID = "invalid" }, func(c *Config) { c.RepoSigningKeys = nil }, func(c *Config) { c.Origin = "http://public.example"; c.AllowHTTP = true }} {
		config := valid
		alter(&config)
		if _, err := NewAtmail(config, reader); !errors.Is(err, repository.ErrTarget) {
			t.Fatalf("invalid repository config accepted: %v", err)
		}
	}
	client, err := NewAtmail(valid, reader)
	if err != nil {
		t.Fatal(err)
	}
	if client.Target() != (Target{Origin: valid.Origin, SpaceURI: atmailTestSpace, RepoDID: testDID, Epoch: AtmailMailboxPinnedEpoch}) {
		t.Fatal("wrong Atmail target")
	}
	for _, collection := range []string{atmail.DeliveryCollection, "network.atmail.mail", "email.atmos.message"} {
		if allowedCollectionForEpoch(collection, AtmailMailboxPinnedEpoch) != (collection == atmail.DeliveryCollection) {
			t.Fatal("Atmail collection boundary changed")
		}
		if allowedCollectionForEpoch(atmail.DeliveryCollection, CalendarPinnedEpoch) || allowedCollectionForEpoch(atmail.DeliveryCollection, PinnedEpoch) {
			t.Fatal("old profile accepted Atmail")
		}
	}
}
