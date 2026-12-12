package officialspaces

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestReadSourceAuthenticatedLargeRepository(t *testing.T) {
	const count = 25_001
	fixture := startDeltaFixture(t, count)
	fixture.setMode(t, "base")

	snapshot, err := fixture.client(t, false).ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := len(snapshot.Records()); got != count {
		t.Fatalf("snapshot contains %d records, want %d", got, count)
	}
	if err := snapshot.ValidateSeal(); err != nil {
		t.Fatal(err)
	}
}

func TestReadErrorKeepsSnapshotForIncrementalRefresh(t *testing.T) {
	fixture := startDeltaFixture(t, 3)
	for _, readErr := range []error{ErrSourceChanged, ErrReadResponseVerification} {
		t.Run(readErr.Error(), func(t *testing.T) {
			fixture.setMode(t, "base")
			client := fixture.client(t, true)
			base := readCachedSnapshot(t, client)
			reduction := &testSnapshotReduction{bytes: 4096}
			if _, err := base.Reduce(t.Context(), func() (SnapshotReducedState, error) { return reduction, nil }); err != nil {
				t.Fatal(err)
			}
			err := client.withSourceAuthenticatedRepository(t.Context(), func(source *SourceAuthenticatedRepository, reader ScopedDoer) error {
				fixture.setMode(t, "normal")
				after, err := client.readVerifiedSourceCommit(t.Context(), reader)
				if err != nil {
					return err
				}
				if source.matchesCommit(after) {
					t.Fatal("trailing head did not advance")
				}
				return readErr
			})
			if !errors.Is(err, readErr) {
				t.Fatal(err)
			}
			key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID, trailingHeadCheck: true}
			sourceSnapshots.mu.Lock()
			entry := sourceSnapshots.entries[key]
			kept := entry != nil && entry.Value.(cachedSnapshot).snapshot == base.cachedSource && entry.Value.(cachedSnapshot).reduced == reduction
			sourceSnapshots.mu.Unlock()
			if !kept {
				t.Error("read error discarded valid snapshot A or its reduction")
			}
			fixture.setMode(t, "normal")
			next := readCachedSnapshot(t, client)
			stats := fixture.stats(t)
			t.Logf("refresh requests: %+v", stats)
			if next.SnapshotID() == base.SnapshotID() || stats.Repos != 0 || stats.Ops != 1 || stats.Latest != 2 {
				t.Fatalf("next read did not incrementally refresh to B: %+v", stats)
			}
		})
	}
}

func TestNovemberSnapshotDelta(t *testing.T) {
	fixture := startDeltaFixture(t, 3)
	for _, tc := range []struct {
		mode                         string
		latest, pages, records, full int
		err                          error
	}{
		{mode: "normal", latest: 2, pages: 1},
		{mode: "split", latest: 2, pages: 2},
		{mode: "missing", latest: 2, pages: 1, records: 1},
		{mode: "gap", latest: 3, pages: 1, full: 1},
		{mode: "moved", latest: 4, pages: 1, full: 1},
		{mode: "moved-during-value", latest: 4, pages: 1, records: 1, full: 1},
		{mode: "unsupported", latest: 3, pages: 1, full: 1},
		{mode: "wrong-path", latest: 3, pages: 1, full: 1},
		{mode: "wrong-prev", latest: 3, pages: 1, full: 1},
		{mode: "wrong-rev", latest: 3, pages: 1, full: 1},
		{mode: "wrong-cid", latest: 3, pages: 1, full: 1},
		{mode: "wrong-value", latest: 3, pages: 1, full: 1},
		{mode: "wrong-fetched-cid", latest: 3, pages: 1, records: 1, full: 1},
		{mode: "cursor", latest: 3, pages: 1, full: 1},
		{mode: "page-count", latest: 3, pages: 1, full: 1},
		{mode: "page-bytes", latest: 3, pages: 1, full: 1},
		{mode: "page-budget", latest: 3, pages: 32, full: 1},
		{mode: "byte-budget", latest: 3, pages: 10, full: 1},
		{mode: "bad-mac", latest: 1, pages: 3, err: ErrReadResponseVerification},
		{mode: "wrong-target", latest: 1, pages: 2, err: ErrReadResponseVerification},
		{mode: "revoked", latest: 1, pages: 1, err: repository.ErrRevoked},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			fixture.setMode(t, "base")
			client := fixture.client(t, true)
			base := readCachedSnapshot(t, client)
			baseRecords := base.Records()
			fixture.setMode(t, tc.mode)
			got, err := client.ReadSourceAuthenticatedRepository(t.Context())
			stats := fixture.stats(t)
			if stats.Latest != tc.latest || stats.Ops != tc.pages || stats.Records != tc.records || stats.Repos != tc.full {
				t.Errorf("requests = %+v, want latest=%d ops=%d records=%d repos=%d", stats, tc.latest, tc.pages, tc.records, tc.full)
			}
			if base.ValidateSeal() != nil || !reflect.DeepEqual(baseRecords, base.Records()) {
				t.Fatal("refresh changed the previously published snapshot")
			}
			if tc.err != nil {
				if got != nil || !errors.Is(err, tc.err) {
					t.Fatalf("snapshot=%v error=%v, want %v", got, err, tc.err)
				}
				fixture.setMode(t, "base")
				readCachedSnapshot(t, client)
				if fixture.stats(t).Repos != 1 {
					t.Fatal("failed refresh left a cache entry")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkDeltaParity(t, got, readCachedSnapshot(t, fixture.client(t, false)))
			if tc.mode == "normal" {
				fixture.setMode(t, "chained")
				chained := readCachedSnapshot(t, client)
				if stats := fixture.stats(t); stats.Ops != 1 || stats.Repos != 0 {
					t.Fatalf("second refresh lost the updated accumulator: %+v", stats)
				}
				checkDeltaParity(t, chained, readCachedSnapshot(t, fixture.client(t, false)))
			}
		})
	}
}

func checkDeltaParity(t *testing.T, got, want *SourceAuthenticatedRepository) {
	t.Helper()
	if got.ValidateSeal() != nil || got.seal != want.seal ||
		got.SnapshotID() != want.SnapshotID() || got.CommitCID() != want.CommitCID() || got.IndexCID() != want.IndexCID() ||
		!reflect.DeepEqual(got.Records(), want.Records()) {
		t.Fatal("refresh differs from a full verified read")
	}
}

func TestDeltaValueRequiresCanonicalPathType(t *testing.T) {
	const collection = "email.atmos.message"
	canonical := []byte("\xa1\x65$type\x73" + collection)
	nonCanonical := []byte("\xa1\x78\x05$type\x73" + collection)
	if !validDeltaValue(collection, dagCBORCID(t, canonical), canonical) {
		t.Fatal("canonical value was rejected")
	}
	if validDeltaValue("email.atmos.folderOperation", dagCBORCID(t, canonical), canonical) {
		t.Fatal("matching CID accepted a value with the wrong $type")
	}
	if validDeltaValue(collection, dagCBORCID(t, nonCanonical), nonCanonical) {
		t.Fatal("matching CID accepted a noncanonical value")
	}
}

func BenchmarkNovemberSnapshotRefresh(b *testing.B) {
	fixture := startDeltaFixture(b, 10_000)
	for _, name := range []string{"full", "delta"} {
		b.Run(name, func(b *testing.B) {
			client := fixture.client(b, true)
			key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
			wireBytes := 0
			b.ResetTimer()
			b.StopTimer()
			for range b.N {
				sourceSnapshots.invalidate(key)
				fixture.setMode(b, "base")
				if _, err := client.ReadSourceAuthenticatedRepository(b.Context()); err != nil {
					b.Fatal(err)
				}
				if name == "full" {
					sourceSnapshots.invalidate(key)
				}
				fixture.setMode(b, "append")

				b.StartTimer()
				if _, err := client.ReadSourceAuthenticatedRepository(b.Context()); err != nil {
					b.Fatal(err)
				}
				b.StopTimer()

				stats := fixture.stats(b)
				if name == "full" && (stats.Repos != 1 || stats.Ops != 0) ||
					name == "delta" && (stats.Repos != 0 || stats.Ops != 1) {
					b.Fatalf("benchmarked the wrong path: %+v", stats)
				}
				wireBytes += stats.Bytes
			}
			b.ReportMetric(float64(wireBytes)/float64(b.N), "wire-B/op")
		})
	}
}

type deltaFixture struct {
	origin   string
	exchange *spacecredential.Exchanger
	keys     deltaFixtureKeys
}

type deltaFixtureKeys struct {
	snapshotTestResolver
	kem atcrypto.PublicKey
}

func (r deltaFixtureKeys) ResolveCredentialKey(context.Context, syntax.DID, string, bool) (atcrypto.PublicKey, error) {
	return r.key, nil
}
func (r deltaFixtureKeys) ResolveSpaceHost(context.Context, syntax.DID, bool) (string, error) {
	return r.origin, nil
}
func (r deltaFixtureKeys) ResolveRepoKEM(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return r.origin, r.kem, nil
}

type fixtureDelegation struct{}

func (fixtureDelegation) WithDelegation(_ context.Context, exchange func(string) error) error {
	return exchange("synthetic")
}

type deltaFixtureReader struct {
	exchange *spacecredential.Exchanger
	id       string
}

func (r deltaFixtureReader) SnapshotReaderDID() string { return r.id }
func (r deltaFixtureReader) AcquireReader(ctx context.Context, _ Target) (ScopedDoer, error) {
	return r.exchange.Acquire(ctx, fixtureDelegation{})
}

func startDeltaFixture(t testing.TB, count int) deltaFixture {
	t.Helper()
	// The Nix Go check has the built SDK bundle only. CI runs this fixture
	// after installing the pinned npm packages.
	if _, err := os.Stat("../../spacesdk/node_modules/@atproto/space/package.json"); errors.Is(err, os.ErrNotExist) {
		t.Skip("synthetic PDS fixture requires the pinned npm packages")
	} else if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "../../spacesdk/testdata/repo-delta.mjs", strconv.Itoa(count))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var info struct{ Origin, Issuer, KEM string }
	if err := json.Unmarshal(line, &info); err != nil {
		t.Fatal(err)
	}
	issuer, err := atcrypto.ParsePublicDIDKey(info.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := atcrypto.ParsePublicDIDKey(info.KEM)
	if err != nil {
		t.Fatal(err)
	}
	keys := deltaFixtureKeys{snapshotTestResolver{info.Origin, issuer}, kem}
	exchange, err := spacecredential.New(spacecredential.Config{
		SpaceURI: testSpaceURI, SpaceHostOrigin: info.Origin, AllowHTTP: true,
		SigningKeys: keys, AppAccess: spacecredential.AppAccessOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	return deltaFixture{info.Origin, exchange, keys}
}

func (f deltaFixture) client(t testing.TB, cache bool) *Client {
	t.Helper()
	reader := deltaFixtureReader{exchange: f.exchange}
	if cache {
		reader.id = testSpaceDID
	}
	client, err := New(Config{
		Origin: f.origin, SpaceAuthorityDID: testSpaceDID, RepoDID: testSpaceDID, SpaceKey: "primary",
		Epoch: PinnedEpoch, AllowHTTP: true, RepoSigningKeys: f.keys, ApplicationRecordValidator: acceptTestApplicationRecord,
	}, &scriptedWriterSource{}, reader)
	if err != nil {
		t.Fatal(err)
	}
	if cache {
		t.Cleanup(func() { sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: reader.id}) })
	}
	return client
}

type deltaFixtureStats struct{ Latest, Repos, Ops, Records, Bytes int }

func (f deltaFixture) setMode(t testing.TB, mode string) {
	t.Helper()
	f.control(t, http.MethodPost, "?mode="+mode)
}
func (f deltaFixture) stats(t testing.TB) deltaFixtureStats {
	t.Helper()
	return f.control(t, http.MethodGet, "")
}
func (f deltaFixture) control(t testing.TB, method, query string) deltaFixtureStats {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.origin+"/fixture"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var stats deltaFixtureStats
	if resp.StatusCode != http.StatusOK {
		t.Fatal(fmt.Errorf("fixture control returned HTTP %d", resp.StatusCode))
	}
	if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	return stats
}
