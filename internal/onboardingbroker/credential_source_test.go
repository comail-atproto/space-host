package onboardingbroker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestOfficialCredentialSourceUsesOnlyTheExactReadySessionAndTarget(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	putReadyRecord(t, store, account, "ready-session", nil)
	member := &fakeMemberDoer{}
	runtime := &fakeReadySessionRuntime{member: member}
	issuer := &fakeReaderIssuer{}
	source, err := newOfficialCredentialSource(account, store, runtime, issuer)
	if err != nil {
		t.Fatal(err)
	}

	writer, err := source.AcquireWriter(t.Context(), source.Target())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.sessionID != "ready-session" || member.closed {
		t.Fatalf("session=%q closed=%t", runtime.sessionID, member.closed)
	}
	request, _ := http.NewRequest(http.MethodPost, account.PDSOrigin+"/xrpc/com.atproto.space.applyWrites", strings.NewReader("{}"))
	response, err := writer.Do(t.Context(), request, "com.atproto.space.applyWrites")
	if err != nil || response.StatusCode != http.StatusNoContent {
		t.Fatalf("writer response=%v err=%v", response, err)
	}
	_ = response.Body.Close()
	writer.Close()
	if !member.closed {
		t.Fatal("writer close did not clear the resumed member session")
	}

	wrong := source.Target()
	wrong.RepoDID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	if _, err := source.AcquireWriter(t.Context(), wrong); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("wrong target error = %v", err)
	}
	if runtime.calls != 1 {
		t.Fatalf("wrong target reached OAuth runtime: calls=%d", runtime.calls)
	}
}

func TestOfficialCredentialSourceSerializesMemberSessionUse(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	putReadyRecord(t, store, account, "ready-session", nil)
	runtime := &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}
	source, err := newOfficialCredentialSource(account, store, runtime, &fakeReaderIssuer{})
	if err != nil {
		t.Fatal(err)
	}

	first, err := source.AcquireWriter(t.Context(), source.Target())
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan officialspaces.ScopedDoer, 1)
	errs := make(chan error, 1)
	go func() {
		writer, acquireErr := source.AcquireWriter(context.Background(), source.Target())
		if acquireErr != nil {
			errs <- acquireErr
			return
		}
		acquired <- writer
	}()
	select {
	case <-acquired:
		t.Fatal("second member session was acquired before the first was closed")
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(50 * time.Millisecond):
	}
	first.Close()
	select {
	case second := <-acquired:
		second.Close()
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("second acquisition did not resume after close")
	}
	if runtime.calls != 2 {
		t.Fatalf("resume calls=%d", runtime.calls)
	}
}

func TestOfficialCredentialSourceDerivesFreshReaderAndClosesMember(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	putReadyRecord(t, store, account, "ready-session", nil)
	member := &fakeMemberDoer{}
	reader := &fakeScopedDoer{}
	issuer := &fakeReaderIssuer{reader: reader, exchange: func() {
		if !member.closed {
			t.Error("the exchange kept the OAuth session that a sign-in waits for")
		}
	}}
	source, err := newOfficialCredentialSource(account, store, &fakeReadySessionRuntime{member: member}, issuer)
	if err != nil {
		t.Fatal(err)
	}

	acquired, err := source.AcquireReader(t.Context(), source.Target())
	if err != nil {
		t.Fatal(err)
	}
	if !member.closed || issuer.delegations != 1 || reader.closed {
		t.Fatalf("member_closed=%t delegations=%d reader=%T reader_closed=%t", member.closed, issuer.delegations, acquired, reader.closed)
	}
	acquired.Close()
	if reader.closed {
		t.Fatal("caller closed the reader the source still reuses")
	}
}

func TestOfficialCredentialSourceReusesReaderUntilItAgesOrSessionChanges(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	putReadyRecord(t, store, account, "ready-session", nil)
	issuer := &fakeReaderIssuer{fresh: true}
	runtime := &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}
	source, err := newOfficialCredentialSource(account, store, runtime, issuer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	source.now = func() time.Time { return now }
	request, _ := http.NewRequest(http.MethodGet, "https://spaces.example/xrpc/com.atproto.space.getLatestCommit", nil)
	read := func() {
		t.Helper()
		reader, err := source.AcquireReader(t.Context(), source.Target())
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		if _, err := reader.Do(t.Context(), request, "com.atproto.space.getLatestCommit"); err != nil && !errors.Is(err, repository.ErrRevoked) {
			t.Fatal(err)
		}
	}

	read()
	read()
	if issuer.delegations != 1 {
		t.Fatalf("two reads within the reuse window exchanged %d delegations", issuer.delegations)
	}
	now = now.Add(readerReuse)
	read()
	if issuer.delegations != 2 || !issuer.issued[0].closed {
		t.Fatalf("aged reader: delegations=%d first_closed=%t", issuer.delegations, issuer.issued[0].closed)
	}
	putReadyRecord(t, store, account, "replacement-session", nil)
	read()
	if issuer.delegations != 3 || runtime.sessionID != "replacement-session" {
		t.Fatalf("changed session: delegations=%d session=%q", issuer.delegations, runtime.sessionID)
	}
	issuer.issued[2].err = repository.ErrRevoked
	read()
	read()
	if issuer.delegations != 4 || !issuer.issued[2].closed {
		t.Fatalf("revoked reader: delegations=%d closed=%t", issuer.delegations, issuer.issued[2].closed)
	}
}

func TestSteadyRedemptionReusesOnlyItsExactReadyReader(t *testing.T) {
	for _, mode := range []string{"matching", "session changed", "account changed", "proof failed"} {
		t.Run(mode, func(t *testing.T) {
			account := testOfficialAccount()
			store := newCredentialTestStore(t)
			member := &fakeMemberDoer{}
			issuer := &fakeReaderIssuer{fresh: true}
			source, err := newOfficialCredentialSource(account, store, &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}, issuer)
			if err != nil {
				t.Fatal(err)
			}
			defer source.dropReader(nil)
			proofErr := errors.New("synthetic proof failure")
			prove := func(ctx context.Context, sessionID string, retain bool) error {
				issued := source.now()
				reader, err := issuer.AcquireReader(ctx, member)
				if err != nil {
					return err
				}
				defer func() {
					if reader != nil {
						reader.Close()
					}
				}()
				if retain && mode == "proof failed" {
					return proofErr
				}
				if retain && mode == "session changed" {
					putReadyRecord(t, store, account, "replacement-session", nil)
				}
				if retain && mode == "account changed" {
					changed := account
					changed.SpaceKey = "other"
					if source.CacheReadyReader(ctx, changed, sessionID, reader, issued) {
						t.Fatal("accepted another account's reader")
					}
				} else if retain && source.CacheReadyReader(ctx, account, sessionID, reader, issued) {
					reader = nil
				}
				return nil
			}
			const origin = "https://broker.example.test"
			runtime := OAuthRuntime{
				Account: account, ProvisioningMetadataPath: "/oauth/client/test/provision.json", SteadyMetadataPath: "/oauth/client/test/steady.json",
				Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + "/oauth/client/test/provision.json", RedirectURIs: []string{origin + "/oauth/provision/callback"}}},
				Steady: &stubSteadyOAuth{metadata: oauth.ClientMetadata{ClientID: origin + "/oauth/client/test/steady.json", RedirectURIs: []string{origin + "/oauth/steady/callback"}},
					session: &oauth.ClientSession{Data: &oauth.ClientSessionData{SessionID: "ready-session"}}},
				ProveSteady: func(ctx context.Context, id string) error { return prove(ctx, id, false) },
				ProveReady:  func(ctx context.Context, id string) error { return prove(ctx, id, true) },
				InitializeReady: func(ctx context.Context) error {
					reader, err := source.AcquireReader(ctx, source.Target())
					if err != nil {
						return err
					}
					defer reader.Close()
					request, _ := http.NewRequest(http.MethodGet, account.PDSOrigin+"/xrpc/com.atproto.space.getLatestCommit", nil)
					response, err := reader.Do(ctx, request, "com.atproto.space.getLatestCommit")
					if err == nil {
						response.Body.Close()
					}
					return err
				},
			}
			driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{runtime})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := driver.FinishSteady(t.Context(), account, url.Values{}); err != nil {
				t.Fatal(err)
			}
			if issuer.delegations != 1 || !issuer.issued[0].closed || source.reader != nil {
				t.Fatal("callback retained its credential")
			}
			putReadyRecord(t, store, account, "ready-session", nil)
			err = driver.CheckSteady(t.Context(), account, "ready-session")
			if mode == "proof failed" {
				if !errors.Is(err, proofErr) || issuer.delegations != 2 || !issuer.issued[1].closed || source.reader != nil {
					t.Fatalf("failed proof: err=%v exchanges=%d", err, issuer.delegations)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 2 // One callback exchange and one redemption exchange.
			if mode != "matching" {
				want++
				if !issuer.issued[1].closed {
					t.Fatal("unused proof credential was not closed")
				}
			}
			if issuer.delegations != want || issuer.issued[len(issuer.issued)-1].closed {
				t.Fatalf("exchanges=%d want=%d; cached reader closed=%t", issuer.delegations, want, issuer.issued[len(issuer.issued)-1].closed)
			}
		})
	}
}

func TestReaderRenewsExpiredCredentialAndNeverRenewsAfterRevocation(t *testing.T) {
	first := &renewalTestReader{renew: true}
	second := &renewalTestReader{err: repository.ErrRevoked}
	acquisitions := 0
	reader := &renewingReader{current: first, acquire: func(context.Context) (officialspaces.ScopedDoer, error) {
		acquisitions++
		return second, nil
	}}
	request, _ := http.NewRequest(http.MethodGet, "https://spaces.example/xrpc/com.atproto.space.listRecords", nil)
	for range 2 {
		if _, err := reader.Do(t.Context(), request, "com.atproto.space.listRecords"); !errors.Is(err, repository.ErrRevoked) {
			t.Fatalf("reader error = %v", err)
		}
	}
	if acquisitions != 1 || !first.closed || second.calls != 1 {
		t.Fatalf("acquisitions=%d old_closed=%t calls=%d", acquisitions, first.closed, second.calls)
	}
	reader.Close()
	if !second.closed {
		t.Fatal("reader did not clear the replacement credential")
	}
}

func TestCachedProofReaderKeepsReuseAndRenewalLimits(t *testing.T) {
	for _, mode := range []string{"reusable", "member busy", "aged", "needs renewal", "session replaced", "ready removed"} {
		t.Run(mode, func(t *testing.T) {
			account := testOfficialAccount()
			store := newCredentialTestStore(t)
			putReadyRecord(t, store, account, "ready-session", nil)
			issuer := &fakeReaderIssuer{fresh: true}
			source, err := newOfficialCredentialSource(account, store, &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}, issuer)
			if err != nil {
				t.Fatal(err)
			}
			defer source.dropReader(nil)
			now := time.Now()
			source.now = func() time.Time { return now }
			if mode == "member busy" {
				writer, err := source.AcquireWriter(t.Context(), source.Target())
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Close()
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			proof := &renewalTestReader{}
			if !source.CacheReadyReader(ctx, account, "ready-session", proof, now) {
				t.Fatal("exact ready proof was not cached")
			}
			switch mode {
			case "aged":
				now = now.Add(readerReuse)
			case "needs renewal":
				proof.renew = true
			case "session replaced":
				putReadyRecord(t, store, account, "replacement-session", nil)
			case "ready removed":
				if err := store.DeleteRecord(t.Context(), readyRecordName(account.DID)); err != nil {
					t.Fatal(err)
				}
			}
			reader, err := source.AcquireReader(t.Context(), source.Target())
			if mode == "ready removed" {
				if !errors.Is(err, oauthclient.ErrReauthorizationRequired) || !proof.closed || issuer.delegations != 0 {
					t.Fatalf("removed ready record: err=%v closed=%t exchanges=%d", err, proof.closed, issuer.delegations)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			reader.Close()
			want := 1
			if mode == "reusable" || mode == "member busy" {
				want = 0
			}
			if issuer.delegations != want || proof.closed != (want == 1) {
				t.Fatalf("exchanges=%d want=%d proof_closed=%t", issuer.delegations, want, proof.closed)
			}
		})
	}
}

type renewalTestReader struct {
	renew, closed bool
	err           error
	calls         int
}

func (r *renewalTestReader) NeedsRenewal(time.Time) bool { return r.renew }
func (r *renewalTestReader) Close()                      { r.closed = true }
func (r *renewalTestReader) Do(context.Context, *http.Request, string) (*http.Response, error) {
	r.calls++
	return nil, r.err
}

func TestOfficialCredentialSourceFailsClosedWithoutValidReadyState(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	runtime := &fakeReadySessionRuntime{member: &fakeMemberDoer{}}
	source, err := newOfficialCredentialSource(account, store, runtime, &fakeReaderIssuer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.AcquireWriter(t.Context(), source.Target()); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatalf("missing ready state error = %v", err)
	}
	if runtime.calls != 0 {
		t.Fatalf("missing ready state resumed OAuth: calls=%d", runtime.calls)
	}

	if err := store.SetRecord(t.Context(), readyRecordName(account.DID), []byte(`{"version":1,"sessionId":"forged"}`), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := source.AcquireReader(t.Context(), source.Target()); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatalf("invalid ready state error = %v", err)
	}
	if runtime.calls != 0 {
		t.Fatalf("invalid ready state resumed OAuth: calls=%d", runtime.calls)
	}
}

type fakeReadySessionRuntime struct {
	err       error
	mu        sync.Mutex
	member    *fakeMemberDoer
	newMember func() *fakeMemberDoer
	sessionID string
	calls     int
}

func (r *fakeReadySessionRuntime) ResumeMember(_ context.Context, sessionID string) (memberSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.sessionID = sessionID
	if r.err != nil {
		return nil, r.err
	}
	if r.newMember != nil {
		return r.newMember(), nil
	}
	return r.member, nil
}

type fakeReaderIssuer struct {
	calls       int
	err         error
	reader      *fakeScopedDoer
	fresh       bool
	issued      []*fakeScopedDoer
	delegations int
	exchange    func()
}

func (i *fakeReaderIssuer) AcquireReader(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
	i.calls++
	if i.err != nil {
		return nil, i.err
	}
	if err := source.WithDelegation(ctx, func(token string) error {
		if token != "synthetic-delegation" {
			return errors.New("unexpected delegation")
		}
		i.delegations++
		if i.exchange != nil {
			i.exchange()
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if i.reader == nil || i.fresh {
		i.reader = &fakeScopedDoer{}
	}
	i.issued = append(i.issued, i.reader)
	return i.reader, nil
}

type fakeMemberDoer struct {
	closed bool
}

func (d *fakeMemberDoer) Do(_ context.Context, request *http.Request, _ string) (*http.Response, error) {
	if d.closed {
		return nil, errors.New("closed")
	}
	return &http.Response{StatusCode: http.StatusNoContent, Request: request, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func (d *fakeMemberDoer) WithDelegation(_ context.Context, exchange func(string) error) error {
	if d.closed {
		return errors.New("closed")
	}
	return exchange("synthetic-delegation")
}

func (d *fakeMemberDoer) Close() { d.closed = true }

type fakeScopedDoer struct {
	closed bool
	err    error
}

func (d *fakeScopedDoer) Do(_ context.Context, request *http.Request, _ string) (*http.Response, error) {
	if d.closed {
		return nil, errors.New("closed")
	}
	if d.err != nil {
		return nil, d.err
	}
	return &http.Response{StatusCode: http.StatusNoContent, Request: request, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func (d *fakeScopedDoer) Close() { d.closed = true }

func newCredentialTestStore(t *testing.T) *authvault.Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testOfficialAccount() Account {
	return Account{
		DID: "did:plc:rfwhywgeym2ek7ioeyxkvsn6", Handle: "scott.spaces-alpha.bsky.network",
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}
}

func TestReadySessionIDBindsSharedGrantToExactReadyAccount(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	if _, err := ReadySessionID(t.Context(), store, account); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatalf("missing ready session: %v", err)
	}
	putReadyRecord(t, store, account, "shared-session", nil)
	id, err := ReadySessionID(t.Context(), store, account)
	if err != nil || id != "shared-session" {
		t.Fatal("did not select ready session")
	}
	changed := account
	changed.PDSOrigin = "https://other.example"
	if _, err := ReadySessionID(t.Context(), store, changed); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatal("substituted account selected session")
	}
	if err := store.DeleteRecord(t.Context(), readyRecordName(account.DID)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadySessionID(t.Context(), store, account); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatal("removed ready session remained available")
	}
}

func TestMailboxReplacementUsesFreshGrantAndKeepsGroupwareGrant(t *testing.T) {
	old := testOfficialAccount()
	store := newCredentialTestStore(t)
	putReadyRecord(t, store, old, "old-shared-session", nil)
	replacement := old
	replacement.PreviousPDSOrigin = old.PDSOrigin
	replacement.PDSOrigin = "https://replacement.example"
	replacement.MailboxReplacementID = "0123456789abcdef0123456789abcdef"

	if _, err := ReadySessionID(t.Context(), store, replacement); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatalf("replacement reused the old mailbox grant: %v", err)
	}
	putReadyRecord(t, store, replacement, "new-mail-session", nil)
	for _, view := range []struct {
		account Account
		session string
	}{
		{replacement, "new-mail-session"},
		{replacement.GroupwareAccount(), "old-shared-session"},
	} {
		if got, err := ReadySessionID(t.Context(), store, view.account); err != nil || got != view.session {
			t.Fatalf("read %q, %v, want %q", got, err, view.session)
		}
	}
	replacement.MailboxReplacementID = "fedcba9876543210fedcba9876543210"
	if _, err := ReadySessionID(t.Context(), store, replacement); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		t.Fatalf("a later replacement reused an existing grant: %v", err)
	}
}

type lifetimeReader struct {
	fakeScopedDoer
	expires time.Time
}

func (r *lifetimeReader) ExpiresAt() time.Time { return r.expires }
func (r *lifetimeReader) NeedsRenewal(now time.Time) bool {
	return !now.Add(30 * time.Second).Before(r.expires)
}

type lifetimeIssuer struct {
	now   *time.Time
	calls int
}

func (i *lifetimeIssuer) AcquireReader(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
	i.calls++
	if err := source.WithDelegation(ctx, func(string) error { return nil }); err != nil {
		return nil, err
	}
	return &lifetimeReader{expires: i.now.Add(10 * time.Minute)}, nil
}
func TestMailboxHourlyExchangeCounts(t *testing.T) {
	for _, test := range []struct {
		name     string
		readers  int
		interval time.Duration
	}{
		{"idle submission checks", 1, time.Minute}, {"active webmail", 3, time.Minute}, {"inventory blob workers", 4, time.Minute},
		{"idle sweep fifteen minutes", 1, 15 * time.Minute}, {"idle sweep one hour", 1, time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			account := testOfficialAccount()
			store := newCredentialTestStore(t)
			putReadyRecord(t, store, account, "ready-session", nil)
			now := time.Now()
			issuer := &lifetimeIssuer{now: &now}
			source, err := newOfficialCredentialSource(account, store, &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}, issuer)
			if err != nil {
				t.Fatal(err)
			}
			source.now = func() time.Time { return now }
			for elapsed := time.Duration(0); elapsed < time.Hour; elapsed += test.interval {
				for range test.readers {
					r, err := source.AcquireReader(t.Context(), source.Target())
					if err != nil {
						t.Fatal(err)
					}
					r.Close()
				}
				now = now.Add(test.interval)
			}
			t.Logf("getDelegationToken=%d authorizeSpaceSync=%d per hour", issuer.calls, issuer.calls)
			want := min(6, int(time.Hour/test.interval))
			if issuer.calls != want {
				t.Fatalf("exchanges/hour=%d; want %d", issuer.calls, want)
			}
		})
	}
}

func TestConcurrentBlobViewsShareRevocation(t *testing.T) {
	current := &renewalTestReader{err: repository.ErrRevoked}
	exchanges := 0
	reader := &renewingReader{current: current, acquire: func(context.Context) (officialspaces.ScopedDoer, error) {
		exchanges++
		return &renewalTestReader{}, nil
	}}
	first, second := reader.ConcurrentReader(), reader.ConcurrentReader()
	if _, err := first.Do(t.Context(), nil, ""); !errors.Is(err, repository.ErrRevoked) {
		t.Fatal(err)
	}
	current.renew = true
	for _, view := range []spacecredential.Reader{second, reader} {
		if _, err := view.Do(t.Context(), nil, ""); !errors.Is(err, repository.ErrRevoked) {
			t.Fatalf("revoked view retried: %v", err)
		}
	}
	if exchanges != 0 {
		t.Fatalf("revoked operation exchanged %d credentials", exchanges)
	}
}

func TestConcurrentBlobViewsShareRenewalAndClose(t *testing.T) {
	first, next := &renewalTestReader{}, &renewalTestReader{}
	exchanges := 0
	reader := &renewingReader{current: first, acquire: func(context.Context) (officialspaces.ScopedDoer, error) {
		exchanges++
		return next, nil
	}}
	views := []spacecredential.Reader{reader.ConcurrentReader(), reader.ConcurrentReader(), reader}
	first.renew = true
	for _, view := range views {
		if _, err := view.Do(t.Context(), nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	reader.Close()
	if exchanges != 1 || !first.closed || !next.closed {
		t.Fatalf("exchanges=%d old closed=%t new closed=%t", exchanges, first.closed, next.closed)
	}
	for _, view := range views {
		if _, err := view.Do(t.Context(), nil, ""); !errors.Is(err, repository.ErrUnauthorized) {
			t.Fatalf("closed view still usable: %v", err)
		}
	}
}

type activeRenewalReader struct {
	renew   atomic.Bool
	closed  atomic.Bool
	started chan struct{}
	release chan struct{}
}

func (r *activeRenewalReader) NeedsRenewal(time.Time) bool { return r.renew.Load() }
func (r *activeRenewalReader) Close()                      { r.closed.Store(true) }
func (r *activeRenewalReader) Do(context.Context, *http.Request, string) (*http.Response, error) {
	if r.started != nil {
		close(r.started)
		<-r.release
	}
	if r.closed.Load() {
		return nil, spacecredential.ErrCredentialClosed
	}
	return nil, nil
}

func TestConcurrentBlobRenewalWaitsForActiveCall(t *testing.T) {
	first := &activeRenewalReader{started: make(chan struct{}), release: make(chan struct{})}
	next := &activeRenewalReader{}
	var exchanges atomic.Int32
	reader := &renewingReader{current: first, acquire: func(context.Context) (officialspaces.ScopedDoer, error) {
		exchanges.Add(1)
		return next, nil
	}}
	defer reader.Close()
	one, two := reader.ConcurrentReader(), reader.ConcurrentReader()
	done := make(chan error, 2)
	go func() { _, err := one.Do(t.Context(), nil, ""); done <- err }()
	<-first.started
	first.renew.Store(true)
	go func() { _, err := two.Do(t.Context(), nil, ""); done <- err }()
	select {
	case err := <-done:
		close(first.release)
		<-done
		t.Fatalf("renewal completed under active call: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if first.closed.Load() {
		t.Error("closed credential under active call")
	}
	close(first.release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if exchanges.Load() != 1 {
		t.Fatalf("exchanges=%d; want 1", exchanges.Load())
	}
	one.Close()
	two.Close()
	if next.closed.Load() {
		t.Fatal("borrower closed owner's replacement")
	}
	reader.Close()
	if !first.closed.Load() || !next.closed.Load() {
		t.Fatal("renewed credentials leaked")
	}
}
