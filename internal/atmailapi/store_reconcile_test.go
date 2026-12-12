package atmailapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/golang-jwt/jwt/v5"
)

func signedAtmailRequest(t *testing.T, priv ed25519.PrivateKey, config fileapi.HandlerConfig, route, body string) *http.Request {
	t.Helper()
	target := "/atmail/api/v1/" + route
	digest := sha256.Sum256([]byte(body))
	now := time.Now()
	claims := fileapi.ActorClaims{
		SpaceURI:      config.SpaceURI,
		OwnerDID:      config.ActorDID,
		Epoch:         config.Epoch,
		ProfileID:     config.ProfileID,
		Method:        http.MethodPost,
		RequestTarget: target,
		BodySHA256:    hex.EncodeToString(digest[:]),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    config.Issuer,
			Subject:   config.ActorDID,
			Audience:  jwt.ClaimStrings{Audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
			ID:        "synthetic-request-123",
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://broker.example"+target, strings.NewReader(body))
	req.RequestURI = target
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestPinnedSendReconcilesLostResponseAndBlocksRedirect(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fileapi.HandlerConfig{
		Issuer:    "https://inbox.example",
		ActorDID:  actor,
		SpaceURI:  "at://" + actor + "/space/network.atmail.mailbox/atmail",
		ProfileID: "profile-1",
		Epoch:     officialspaces.AtmailMailboxPinnedEpoch,
	}
	pinnedSpace := "at://" + recipient + "/space/network.atmail.mailbox/atmail"
	movedSpace := "at://" + recipient + "/space/network.atmail.mailbox/moved"

	publishCalls := 0
	storedDeliveries := map[string]Receipt{}
	currentDiscovered := pinnedSpace
	var retained []atmail.PreparedPair

	h, err := NewHandler(cfg, pub, Backend{
		Verify:    func(context.Context) error { return nil },
		Provision: func(context.Context) error { return nil },
		Discover: func(_ context.Context, did string) (Destination, error) {
			if currentDiscovered == "" {
				return Destination{}, ErrNoDeclaration
			}
			return Destination{SpaceURI: currentDiscovered, Limits: atmail.Ceilings()}, nil
		},
		CheckDelivery: func(_ context.Context, space, key, expectedCID string) (Receipt, bool, error) {
			rec, ok := storedDeliveries[space+"|"+key]
			if !ok {
				return Receipt{}, false, nil
			}
			if rec.CID != expectedCID {
				return Receipt{}, false, ErrConflict
			}
			return rec, true, nil
		},
		Publish: func(_ context.Context, space, key string, record json.RawMessage) (Receipt, error) {
			publishCalls++
			val, _ := atdata.UnmarshalJSON(record)
			cid, _, _ := atmail.CID(val)
			rec := Receipt{URI: spaceuri.Wire(space) + "/" + actor + "/network.atmail.delivery/" + key, CID: cid.String()}
			storedDeliveries[space+"|"+key] = rec
			return rec, nil
		},
		Read: func(context.Context) (officialspaces.AtmailRead, error) { return officialspaces.AtmailRead{}, nil },
		Retain: func(_ context.Context, pair atmail.PreparedPair) error {
			retained = append(retained, pair)
			return nil
		},
		ReadStore: func(context.Context) (officialspaces.AtmailStoreRead, error) {
			return officialspaces.AtmailStoreRead{DeletedKeys: map[string]bool{}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial pinned send publishes once and saves one Sent copy.
	body := `{"to":["` + recipient + `"],"pinnedMailboxes":{"` + recipient + `":"` + spaceuri.Wire(pinnedSpace) + `"},"subject":"Hello","markdown":"Body","idempotencyKey":"send-1","createdAt":"2026-12-09T12:00:00Z","saveSentCopy":true}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedAtmailRequest(t, priv, cfg, "send", body))
	if rec.Code != 200 || publishCalls != 1 || len(retained) != 1 {
		t.Fatalf("initial send: code=%d publishCalls=%d retained=%d body=%s", rec.Code, publishCalls, len(retained), rec.Body.String())
	}

	// 2. Retry after lost response reconciles existing delivery with zero second publish, even if recipient moved mailbox afterwards.
	currentDiscovered = movedSpace
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, signedAtmailRequest(t, priv, cfg, "send", body))
	if rec2.Code != 200 || publishCalls != 1 {
		t.Fatalf("reconcile retry: code=%d publishCalls=%d body=%s", rec2.Code, publishCalls, rec2.Body.String())
	}
	var out2 struct {
		EnvelopeCID string            `json:"envelopeCid"`
		Results     []recipientResult `json:"results"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil || out2.EnvelopeCID == "" || len(out2.Results) != 1 || out2.Results[0].Status != "published" {
		t.Fatalf("unexpected reconcile result: %s", rec2.Body.String())
	}

	// 3. New send pinned to old mailbox when recipient already moved must NOT redirect to movedSpace.
	body3 := `{"to":["` + recipient + `"],"pinnedMailboxes":{"` + recipient + `":"` + spaceuri.Wire(pinnedSpace) + `"},"subject":"Hello","markdown":"Body","idempotencyKey":"send-2","createdAt":"2026-12-09T12:00:00Z","saveSentCopy":true}`
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, signedAtmailRequest(t, priv, cfg, "send", body3))
	if rec3.Code != 200 || publishCalls != 1 {
		t.Fatalf("moved mailbox send: code=%d publishCalls=%d body=%s", rec3.Code, publishCalls, rec3.Body.String())
	}
	var out3 struct {
		SentSaved bool              `json:"sentSaved"`
		Results   []recipientResult `json:"results"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &out3); err != nil || out3.SentSaved || len(out3.Results) != 1 || out3.Results[0].Status != "mailbox_changed" {
		t.Fatalf("expected mailbox_changed without redirect: %s", rec3.Body.String())
	}
}

func TestDiscoverDisableImportAndStoreRoutes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fileapi.HandlerConfig{
		Issuer:    "https://inbox.example",
		ActorDID:  actor,
		SpaceURI:  "at://" + actor + "/space/network.atmail.mailbox/atmail",
		ProfileID: "profile-1",
		Epoch:     officialspaces.AtmailMailboxPinnedEpoch,
	}
	disabled := false
	discoverErr := error(nil)
	stored := map[string]officialspaces.AtmailStoredItem{}

	// Build a valid incoming delivery from recipient -> actor.
	msg := atmail.Message{
		ID:        "e44c7a2c-6395-4556-bbc6-a93ceb6eb35d",
		Sender:    recipient,
		To:        []string{actor},
		Subject:   "From Bob",
		Markdown:  "Plain text hello",
		CreatedAt: mustTime(t),
	}
	rawDel, err := atmail.Delivery(msg, mustTime(t))
	if err != nil {
		t.Fatal(err)
	}
	delObj, _ := atdata.UnmarshalJSON(rawDel)
	delCID, _, _ := atmail.CID(delObj)
	parsedDel, err := atmail.ReadDelivery(cfg.SpaceURI, recipient, rawDel, atmail.Ceilings())
	if err != nil {
		t.Fatal(err)
	}
	delURI := spaceuri.Wire(cfg.SpaceURI) + "/" + recipient + "/network.atmail.delivery/rkey1"

	h, err := NewHandler(cfg, pub, Backend{
		Verify:    func(context.Context) error { return nil },
		Provision: func(context.Context) error { return nil },
		Disable:   func(context.Context) error { disabled = true; return nil },
		Discover: func(_ context.Context, did string) (Destination, error) {
			if discoverErr != nil {
				return Destination{}, discoverErr
			}
			return Destination{SpaceURI: "at://" + did + "/space/network.atmail.mailbox/atmail", Limits: atmail.Ceilings()}, nil
		},
		Publish: func(context.Context, string, string, json.RawMessage) (Receipt, error) { return Receipt{}, nil },
		Read: func(context.Context) (officialspaces.AtmailRead, error) {
			return officialspaces.AtmailRead{
				Deliveries: []officialspaces.AtmailDelivery{{URI: delURI, CID: delCID.String(), Delivery: parsedDel}},
			}, nil
		},
		Retain: func(_ context.Context, pair atmail.PreparedPair) error {
			if _, exists := stored[pair.RecordKey]; exists {
				return ErrAlreadyExists
			}
			mailRec, err := atmail.ReadStoredMail(actor, pair.RecordKey, pair.Mail)
			if err != nil {
				return err
			}
			stateRec, err := atmail.ReadStoredState(pair.RecordKey, pair.State)
			if err != nil {
				return err
			}
			stored[pair.RecordKey] = officialspaces.AtmailStoredItem{
				RecordKey: pair.RecordKey,
				MailCID:   "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				StateCID:  "bafyreibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Mail:      mailRec,
				State:     stateRec,
			}
			return nil
		},
		ReadStore: func(context.Context) (officialspaces.AtmailStoreRead, error) {
			items := make([]officialspaces.AtmailStoredItem, 0, len(stored))
			for _, item := range stored {
				items = append(items, item)
			}
			return officialspaces.AtmailStoreRead{Items: items, DeletedKeys: map[string]bool{}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Temporary lookup failure returns 503 so caller defers instead of falling back to SMTP.
	discoverErr = errors.New("dns timeout")
	r := httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "discover", `{"did":"`+recipient+`"}`))
	if r.Code != 503 {
		t.Fatalf("temporary discover error returned %d, want 503", r.Code)
	}
	discoverErr = nil
	r = httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "discover", `{"did":"`+recipient+`"}`))
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"status":"eligible"`) {
		t.Fatalf("discover eligible: code=%d body=%s", r.Code, r.Body.String())
	}

	// Import retains once, second import reports duplicate.
	r = httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "import", `{}`))
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"imported":1`) {
		t.Fatalf("first import: code=%d body=%s", r.Code, r.Body.String())
	}
	r = httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "import", `{}`))
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"duplicates":1`) {
		t.Fatalf("second import: code=%d body=%s", r.Code, r.Body.String())
	}

	// store/list and store/get return the exact retained item.
	r = httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "store/list", `{}`))
	if r.Code != 200 || !strings.Contains(r.Body.String(), parsedDel.EnvelopeCID) {
		t.Fatalf("store/list: code=%d body=%s", r.Code, r.Body.String())
	}
	wantKey, _ := atmail.MailRecordKey(recipient, msg.ID)
	r = httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "store/get", `{"recordKey":"`+wantKey+`"}`))
	if r.Code != 200 || !strings.Contains(r.Body.String(), parsedDel.EnvelopeCID) || !strings.Contains(r.Body.String(), msg.ID) {
		t.Fatalf("store/get: code=%d body=%s", r.Code, r.Body.String())
	}

	// Disable opts out via backend.
	r = httptest.NewRecorder()
	h.ServeHTTP(r, signedAtmailRequest(t, priv, cfg, "disable", `{}`))
	if r.Code != 200 || !disabled {
		t.Fatalf("disable: code=%d disabled=%v", r.Code, disabled)
	}
}
