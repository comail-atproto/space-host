package calendarapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/communitycalendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

type writeRateLimitDoer struct {
	provider   *sourceAPITestProvider
	retryAfter string
	mu         sync.Mutex
	reads      int
	writes     int
}

func (d *writeRateLimitDoer) AcquireWriter(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target != d.provider.target {
		return nil, ErrAccess
	}
	return d, nil
}

func (d *writeRateLimitDoer) AcquireReader(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target != d.provider.target {
		return nil, ErrAccess
	}
	return d, nil
}

func (d *writeRateLimitDoer) Close() {}

func (d *writeRateLimitDoer) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	d.mu.Lock()
	switch endpoint {
	case "com.atproto.space.getRepo":
		d.reads++
	case "com.atproto.space.applyWrites":
		d.writes++
		retry := d.retryAfter
		d.mu.Unlock()
		resp := sourceAPIResponse(request, http.StatusTooManyRequests, "application/json", []byte(`{"error":"RateLimitExceeded","message":"private upstream detail"}`))
		resp.Header.Set("Retry-After", retry)
		return resp, nil
	}
	d.mu.Unlock()
	return sourceAPIProviderDoer{provider: d.provider}.Do(ctx, request, endpoint)
}

type staticPublicResolver struct{ origin string }

func (r staticPublicResolver) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return r.origin, nil, nil
}

type publicWriterStub struct{ doer *publicRateLimitDoer }

func (s publicWriterStub) Acquire(context.Context) (communitycalendar.AuthenticatedDoer, error) {
	return s.doer, nil
}

type publicRateLimitDoer struct{ client *http.Client }

func (d *publicRateLimitDoer) Do(_ context.Context, req *http.Request, _ string) (*http.Response, error) {
	return d.client.Do(req)
}

func (*publicRateLimitDoer) Close() {}

func TestAccountCalendarWritesPreserveRateLimitAndSkipReadback(t *testing.T) {
	publicServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xrpc/com.atproto.repo.getRecord":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"RecordNotFound"}`))
		case "/xrpc/com.atproto.repo.createRecord":
			w.Header().Set("Retry-After", "75")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"RateLimitExceeded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer publicServer.Close()

	publicClient, err := communitycalendar.New(staticPublicResolver{publicServer.URL}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := publicClient.WithWriter(sourceAPITestActor, publicServer.URL, publicWriterStub{&publicRateLimitDoer{publicServer.Client()}}); err != nil {
		t.Fatal(err)
	}

	provider := newSourceAPITestProvider(t, sourceAPITestActor)
	provider.target.SpaceURI = "at://" + sourceAPITestActor + "/space/" + calendar.SpaceType + "/primary"
	provider.target.Epoch = officialspaces.CalendarPinnedEpoch
	provider.records[calendar.PolicyCollection+"/policy-one"] = json.RawMessage(`{"$type":"` + calendar.PolicyCollection + `","payload":{"id":"policy-one","members":[{"did":"` + sourceAPITestActor + `","role":"owner"}]}}`)
	provider.records[calendar.RevisionCollection+"/revision-one"] = json.RawMessage(`{"$type":"` + calendar.RevisionCollection + `","payload":{"id":"revision-one","policy":"policy-one","accepted":[],"event":{"id":"event-one","uid":"event-one@example.test","title":"Existing event","description":"","start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT1H","showWithoutTime":false,"status":"confirmed"}}}`)

	doer := &writeRateLimitDoer{provider: provider, retryAfter: "90"}
	client, err := officialspaces.NewCalendar(officialspaces.Config{
		Origin:                     provider.target.Origin,
		SpaceAuthorityDID:          sourceAPITestActor,
		RepoDID:                    sourceAPITestActor,
		SpaceKey:                   "primary",
		Epoch:                      provider.target.Epoch,
		RepoSigningKeys:            sourceAPIKeyResolver{provider: provider},
		ApplicationRecordValidator: calendarstate.ValidateCreate,
	}, doer, doer)
	if err != nil {
		t.Fatal(err)
	}
	calendarID := CalendarID(provider.target.SpaceURI)
	backend := &AccountBackend{
		CanonicalBackend: &CanonicalBackend{
			ownerDID:          sourceAPITestActor,
			spaceURI:          provider.target.SpaceURI,
			calendarID:        calendarID,
			owner:             client,
			ownerLock:         new(sync.Mutex),
			timestampedWrites: true,
		},
		public: publicClient,
	}

	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := AssertionConfig{
		Issuer:         "https://inbox.example",
		Audience:       CalendarAudience,
		CalendarID:     calendarID,
		SpaceURI:       provider.target.SpaceURI,
		OwnerDID:       sourceAPITestActor,
		OwnerProfileID: "owner-profile",
		Epoch:          provider.target.Epoch,
	}
	handler, err := NewHandler(cfg, publicKey, backend, nil)
	if err != nil {
		t.Fatal(err)
	}

	tokenCounter := 0
	call := func(method, path, body, retryAfter string) *httptest.ResponseRecorder {
		t.Helper()
		tokenCounter++
		doer.mu.Lock()
		doer.retryAfter = retryAfter
		doer.mu.Unlock()
		digest := sha256.Sum256([]byte(body))
		now := time.Now()
		claims := ActorClaims{
			CalendarID:    cfg.CalendarID,
			SpaceURI:      cfg.SpaceURI,
			OwnerDID:      cfg.OwnerDID,
			Epoch:         cfg.Epoch,
			ProfileID:     cfg.OwnerProfileID,
			Method:        method,
			RequestTarget: path,
			BodySHA256:    hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    cfg.Issuer,
				Subject:   sourceAPITestActor,
				Audience:  jwt.ClaimStrings{cfg.Audience},
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
				ID:        "synthetic-write-rate-limit-000" + string(rune('0'+tokenCounter)),
			},
		}
		token, signErr := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(privateKey)
		if signErr != nil {
			t.Fatal(signErr)
		}
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		retryAfter string
	}{
		{
			name:       "create event",
			method:     http.MethodPost,
			path:       "/calendar/api/v1/events",
			body:       `{"requestId":"create-rate-limit-0001","event":{"title":"Imported","description":"","start":"2030-03-05T10:00:00","timeZone":"America/New_York","duration":"PT1H","showWithoutTime":false}}`,
			retryAfter: "90",
		},
		{
			name:       "update event",
			method:     http.MethodPut,
			path:       "/calendar/api/v1/events/event-one",
			body:       `{"requestId":"update-rate-limit-0001","baseRevision":"revision-one","patch":{"title":"Updated"}}`,
			retryAfter: "45",
		},
		{
			name:       "rsvp event",
			method:     http.MethodPost,
			path:       "/calendar/api/v1/events/event-one/rsvp",
			body:       `{"requestId":"rsvp-rate-limit-0001","baseRevision":"revision-one","status":"accepted"}`,
			retryAfter: "30",
		},
		{
			name:       "cancel event",
			method:     http.MethodDelete,
			path:       "/calendar/api/v1/events/event-one",
			body:       `{"requestId":"cancel-rate-limit-0001","baseRevision":"revision-one"}`,
			retryAfter: "60",
		},
		{
			name:       "publish public event",
			method:     http.MethodPost,
			path:       "/calendar/api/v1/public/events",
			body:       `{"requestId":"publish-rate-limit-0001","name":"Public meetup","startsAt":"2030-03-05T10:00:00Z"}`,
			retryAfter: "75",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doer.mu.Lock()
			doer.reads, doer.writes = 0, 0
			doer.mu.Unlock()

			rec := call(tc.method, tc.path, tc.body, tc.retryAfter)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("status=%d want 429 body=%s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Retry-After"); got != tc.retryAfter {
				t.Fatalf("Retry-After=%q want %q", got, tc.retryAfter)
			}
			if !bytes.Contains(rec.Body.Bytes(), []byte(`"rate_limited"`)) {
				t.Fatalf("unexpected body=%s", rec.Body.String())
			}
			if bytes.Contains(rec.Body.Bytes(), []byte("private")) {
				t.Fatalf("upstream detail leaked: %s", rec.Body.String())
			}
			doer.mu.Lock()
			reads, writes := doer.reads, doer.writes
			doer.mu.Unlock()
			if tc.name != "publish public event" && writes != 1 {
				t.Fatalf("writes=%d want 1", writes)
			}
			// CreateEvent reads once before writing and must not read again after a 429.
			if tc.name == "create event" && reads != 1 {
				t.Fatalf("create event did extra readback after 429: reads=%d want 1", reads)
			}
		})
	}
}
