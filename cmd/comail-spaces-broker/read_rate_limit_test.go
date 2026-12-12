package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/contactstate"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/golang-jwt/jwt/v5"
)

type rateLimitHTTPDoer struct{ client *http.Client }

func (d rateLimitHTTPDoer) Do(ctx context.Context, r *http.Request, _ string) (*http.Response, error) {
	return d.client.Do(r.WithContext(ctx))
}
func (rateLimitHTTPDoer) Close() {}

type readRateLimitFixture struct {
	handler http.Handler
	source  *calendarOwnerSource
	claims  jwt.MapClaims
	key     ed25519.PrivateKey
	doer    rateLimitHTTPDoer
	path    string
	calls   atomic.Int32
	denied  atomic.Bool
	skip    atomic.Int32
}

func newReadRateLimitFixture(t *testing.T, api, endpoint, retry string, status int) *readRateLimitFixture {
	t.Helper()
	f := &readRateLimitFixture{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if strings.HasSuffix(r.URL.Path, endpoint) && f.skip.Add(-1) < 0 {
			w.Header().Set("Retry-After", retry)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"RateLimitExceeded","message":"private body https://secret.example/path"}`))
			return
		}
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.getSpace":
			_ = json.NewEncoder(w).Encode(map[string]any{"space": r.URL.Query().Get("space"), "policy": map[string]string{"$type": "com.atproto.memberspace.policy"}})
		case "/xrpc/com.atproto.memberspace.listMembers":
			if f.denied.Load() {
				_, _ = w.Write([]byte(`{"members":[{"did":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","read":true,"write":true}]}`))
			} else {
				_, _ = w.Write([]byte(`{"members":[]}`))
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"RepoNotFound"}`))
		}
	}))
	t.Cleanup(server.Close)
	client, _, err := oauthclient.NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	f.doer = rateLimitHTTPDoer{client}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.key = key
	private, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	repoPublic, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := officialspaces.Config{Origin: server.URL, SpaceAuthorityDID: testAccountDID, RepoDID: testAccountDID, SpaceKey: "personal", AllowHTTP: true, RepoSigningKeys: calendarKeys{origin: server.URL, public: repoPublic}}
	switch api {
	case "calendar", "calendar-membership":
		cfg.Epoch, cfg.ApplicationRecordValidator = officialspaces.CalendarPinnedEpoch, calendarstate.ValidateCreate
	case "contacts":
		cfg.Epoch, cfg.ApplicationRecordValidator = contacts.PinnedEpoch, contactstate.ValidateCreate
	case "files":
		cfg.Epoch, cfg.ApplicationRecordValidator = officialspaces.FilePersonalPinnedEpoch, func(string, string, string, json.RawMessage) error { return nil }
	}
	spaceType := map[string]string{"calendar": calendar.SpaceType, "calendar-membership": calendar.SpaceType, "contacts": contacts.SpaceType, "files": fileauthority.PersonalSpaceType}[api]
	target := officialspaces.Target{Origin: server.URL, SpaceURI: "at://" + testAccountDID + "/space/" + spaceType + "/personal", RepoDID: testAccountDID, Epoch: cfg.Epoch}
	source := &calendarOwnerSource{target: target, exchange: func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		return f.doer, nil
	}}
	f.source = source
	acquire := func(context.Context) (officialspaces.ScopedDoer, error) { return f.doer, nil }
	f.claims = jwt.MapClaims{"iss": "https://inbox.example", "sub": testAccountDID, "space_uri": target.SpaceURI, "owner_did": testAccountDID, "epoch": cfg.Epoch, "profile_id": "read-profile", "jti": "synthetic-read-request-001"}
	switch api {
	case "calendar", "calendar-membership":
		source.acquire = func(ctx context.Context) (calendarOwnerSession, error) {
			var err error
			if api == "calendar" {
				var inspector *spaceprovision.Client
				inspector, err = spaceprovision.New(spaceprovision.Config{Origin: server.URL, DID: testAccountDID, SpaceKey: "personal", SpaceType: calendar.SpaceType, AllowHTTP: true}, f.doer)
				if err == nil {
					err = inspector.Verify(ctx)
				}
			} else {
				var inspector *calendarmembership.Client
				inspector, err = calendarmembership.New(calendarmembership.Config{Origin: server.URL, SpaceURI: target.SpaceURI, Epoch: target.Epoch, AllowHTTP: true}, f.doer)
				if err == nil {
					_, err = inspector.Inspect(ctx)
				}
			}
			if err != nil {
				return nil, err
			}
			return &sharedAccountSession{release: func() {}, do: f.doer.Do}, nil
		}
		owner, err := officialspaces.NewCalendar(cfg, source, source)
		if err != nil {
			t.Fatal(err)
		}
		backend, err := calendarapi.NewAccountBackend(owner, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		id := calendarapi.CalendarID(target.SpaceURI)
		f.handler, err = calendarapi.NewHandler(calendarapi.AssertionConfig{Issuer: "https://inbox.example", Audience: calendarapi.CalendarAudience, CalendarID: id, SpaceURI: target.SpaceURI, OwnerDID: testAccountDID, OwnerProfileID: "read-profile", Epoch: target.Epoch}, public, backend, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.claims["aud"], f.claims["calendar_id"] = calendarapi.CalendarAudience, id
		f.path = "/calendar/api/v1/calendars"
	case "contacts":
		client, err := officialspaces.NewContacts(cfg, source, source)
		if err != nil {
			t.Fatal(err)
		}
		access := &contactsPersonalAccess{target: target, acquire: acquire, allowHTTP: true}
		authority, err := contactapi.NewPersonal(testAccountDID, client, access)
		if err != nil {
			t.Fatal(err)
		}
		f.handler, err = contactapi.NewLazyHandler(contactapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: testAccountDID, SpaceURI: target.SpaceURI, ProfileID: "read-profile", AddressBookID: "personal-contacts", Epoch: target.Epoch}, public, func(context.Context) (*contactapi.PersonalContacts, error) { return authority, nil })
		if err != nil {
			t.Fatal(err)
		}
		f.claims["aud"], f.claims["address_book_id"] = contactapi.ContactsAudience, "personal-contacts"
		f.path = "/contacts/api/v1/book"
	case "files":
		client, err := officialspaces.NewFilePersonal(officialspaces.FilePersonalConfig{Config: cfg, PrivateByteTransportQualified: true}, source, source)
		if err != nil {
			t.Fatal(err)
		}
		fileTarget, err := fileauthority.NewTarget(server.URL, testAccountDID, "personal")
		if err != nil {
			t.Fatal(err)
		}
		store, err := client.NewStore(fileTarget)
		if err != nil {
			t.Fatal(err)
		}
		authority, err := fileauthority.New(fileTarget, store, fileauthority.Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
		if err != nil {
			t.Fatal(err)
		}
		f.handler, err = fileapi.NewHandler(fileapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: testAccountDID, SpaceURI: target.SpaceURI, ProfileID: "read-profile", Epoch: target.Epoch}, public, authority, &filesPersonalAccess{target: target, acquire: acquire, allowHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		f.claims["aud"] = fileapi.FilesAudience
		f.path = "/files/api/v1/inventory"
	}
	t.Cleanup(source.cache.Drop)
	return f
}

func (f *readRateLimitFixture) read(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	now := time.Now()
	digest := sha256.Sum256(nil)
	f.claims["iat"], f.claims["exp"] = now.Unix(), now.Add(45*time.Second).Unix()
	f.claims["method"], f.claims["request_target"], f.claims["body_sha256"] = http.MethodGet, f.path, hex.EncodeToString(digest[:])
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, f.claims).SignedString(f.key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, f.path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func TestReadAPIsReturnRateLimits(t *testing.T) {
	for _, api := range []string{"calendar", "calendar-membership", "contacts", "files"} {
		for _, endpoint := range []string{"com.atproto.space.getLatestCommit", "com.atproto.space.getSpace", "com.atproto.memberspace.listMembers"} {
			t.Run(api+"/"+endpoint, func(t *testing.T) {
				f := newReadRateLimitFixture(t, api, endpoint, "120", http.StatusTooManyRequests)
				for range 2 {
					before := f.calls.Load()
					w := f.read(t)
					if w.Code != 429 || w.Header().Get("Retry-After") != "120" {
						t.Errorf("status=%d Retry-After=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
					}
					if f.calls.Load() <= before {
						t.Error("read did not reach upstream")
					}
					if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "secret.example") || strings.Contains(w.Body.String(), "access denied") {
						t.Error("rate limit exposed private data or denial")
					}
				}
			})
		}
	}
}

func TestReadAPIsClampRetryAfter(t *testing.T) {
	for _, api := range []string{"calendar", "contacts", "files"} {
		for _, endpoint := range []string{"com.atproto.space.getLatestCommit", "com.atproto.memberspace.listMembers"} {
			t.Run(api+"/"+endpoint, func(t *testing.T) {
				f := newReadRateLimitFixture(t, api, endpoint, "9999999999999999999999999999999", 429)
				w := f.read(t)
				if w.Code != 429 || w.Header().Get("Retry-After") != "86400" {
					t.Fatalf("status=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
				}
			})
		}
	}
}

func TestReadAPIsKeepRealDenials(t *testing.T) {
	for _, api := range []string{"contacts", "files"} {
		t.Run(api, func(t *testing.T) {
			f := newReadRateLimitFixture(t, api, "unused", "", 429)
			f.denied.Store(true)
			w := f.read(t)
			if w.Code != 403 || w.Header().Get("Retry-After") != "" {
				t.Fatalf("status=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
			}
		})
	}
}

func TestReadAPIsKeepEmptyRepositoryRateLimits(t *testing.T) {
	for _, api := range []string{"contacts", "files"} {
		t.Run(api, func(t *testing.T) {
			f := newReadRateLimitFixture(t, api, "com.atproto.space.getLatestCommit", "120", 429)
			f.skip.Store(1)
			w := f.read(t)
			if w.Code != 429 || w.Header().Get("Retry-After") == "" {
				t.Fatalf("status=%d Retry-After=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
			}
		})
	}
}

func TestCalendarRateLimitKeepsBorrowedAccess(t *testing.T) {
	f := newReadRateLimitFixture(t, "calendar", "com.atproto.space.getSpace", "120", 429)
	reader := &countedReader{expires: time.Now().Add(time.Hour)}
	lease, err := f.source.cache.Acquire(t.Context(), "configured-grant", func(context.Context) (spacecredential.Reader, error) { return reader, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	w := f.read(t)
	if w.Code != 429 {
		t.Errorf("status=%d body=%s", w.Code, w.Body.String())
	}
	response, err := lease.Do(t.Context(), nil, "com.atproto.space.getLatestCommit")
	if err != nil {
		t.Fatalf("rate limit invalidated an active member's access: %v", err)
	}
	response.Body.Close()
	if reader.closed.Load() != 0 {
		t.Fatal("rate limit closed a valid credential")
	}
}

func TestReadAPIsKeepOtherErrorStatuses(t *testing.T) {
	for _, api := range []string{"calendar", "contacts", "files"} {
		for _, endpoint := range []string{"com.atproto.space.getLatestCommit", "com.atproto.memberspace.listMembers"} {
			for _, status := range []int{403, 503} {
				t.Run(api+"/"+endpoint+"/"+strconv.Itoa(status), func(t *testing.T) {
					f := newReadRateLimitFixture(t, api, endpoint, "120", status)
					want := 503
					if api == "contacts" && endpoint == "com.atproto.memberspace.listMembers" || api == "files" && (status == 403 || endpoint == "com.atproto.memberspace.listMembers") {
						want = 403
					}
					w := f.read(t)
					if w.Code != want || w.Header().Get("Retry-After") != "" {
						t.Fatalf("status=%d want=%d Retry-After=%q", w.Code, want, w.Header().Get("Retry-After"))
					}
				})
			}
		}
	}
}

func TestReadAPIsBoundMissingInvalidAndDateRetryAfter(t *testing.T) {
	for _, api := range []string{"calendar", "contacts", "files"} {
		for _, endpoint := range []string{"com.atproto.space.getLatestCommit", "com.atproto.memberspace.listMembers"} {
			for _, test := range []struct {
				name, value string
				min, max    int
			}{
				{"missing", "", 1, 1}, {"invalid", "private-delay", 1, 1}, {"negative", "-1", 1, 1}, {"zero", "0", 0, 0}, {"seconds", " 5 ", 5, 5},
				{"date", time.Now().Add(120 * time.Second).UTC().Format(http.TimeFormat), 119, 120},
				{"future date", "Fri, 31 Dec 9999 23:59:59 GMT", 86400, 86400},
			} {
				t.Run(api+"/"+endpoint+"/"+test.name, func(t *testing.T) {
					f := newReadRateLimitFixture(t, api, endpoint, test.value, 429)
					w := f.read(t)
					seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
					if w.Code != 429 || err != nil || seconds < test.min || seconds > test.max {
						t.Fatalf("status=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
					}
				})
			}
		}
	}
}

func TestCalendarAccessDriftDropsBorrowedReader(t *testing.T) {
	f := newReadRateLimitFixture(t, "calendar", "unused", "", 429)
	reader := &countedReader{expires: time.Now().Add(time.Hour)}
	lease, err := f.source.cache.Acquire(t.Context(), "configured-grant", func(context.Context) (spacecredential.Reader, error) { return reader, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	f.denied.Store(true)
	if _, err := f.source.AcquireReader(t.Context(), f.source.target); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("foreign member: %v", err)
	}
	response, err := lease.Do(t.Context(), nil, "com.atproto.space.getLatestCommit")
	if response != nil {
		response.Body.Close()
	}
	if !errors.Is(err, spacecredential.ErrCredentialClosed) || reader.callsDo.Load() != 0 {
		t.Fatalf("access drift retained borrower: err=%v calls=%d", err, reader.callsDo.Load())
	}
}
