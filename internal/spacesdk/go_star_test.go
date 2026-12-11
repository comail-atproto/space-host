package spacesdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"io"
	"maps"
	"sort"
	"sync"
	"testing"
	"time"
)

func checkSTARParity(t testing.TB, o *workerOracle, input map[string]any, body []byte, common bool) {
	t.Helper()
	want, accepted := referenceRead(t, o, input, body)
	fast, ok := verifyGoSTAR(input, bufio.NewReader(bytes.NewReader(body)))
	if ok && !accepted {
		t.Fatal("Go accepted SDK rejection")
	}
	if common && (!accepted || !ok) {
		t.Fatalf("common STAR did not finish in Go: SDK=%v Go=%v", accepted, ok)
	}
	if ok {
		if err := sameJSON("fast STAR", fast, want); err != nil {
			t.Fatal(err)
		}
	}
	var got json.RawMessage
	err := readGoRepoWithSDK(t.Context(), input, bytes.NewReader(body), &got)
	if (err == nil) != accepted {
		t.Fatalf("STAR acceptance: Go=%v SDK=%v", err, accepted)
	}
	if accepted {
		if err := sameJSON("STAR fallback", got, want); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoSTARParity(t *testing.T) {
	o := startOracle(t)
	for _, account := range []string{"a", "b"} {
		for _, variant := range []string{"", "bad-mac", "wrong-kem", "other-commit", "mac-other-repo", "wrong-version", "bad-rev", "changed-data", "commit-extension", "cbor-proto", "type-mismatch", "star-type", "star-rev", "star-version", "star-omit", "star-add", "star-change", "star-order", "star-repeat", "star-path", "star-cbor", "star-nonmap", "star-meta-limit", "star-key-limit", "star-value-limit", "star-empty"} {
			t.Run(account+"/"+variant, func(t *testing.T) {
				c := o.verifyCall(t, account, "repo", variant)
				checkSTARParity(t, o, c.Input, c.Body, variant == "")
			})
		}
	}
}

func starCandidate(t testing.TB, o *workerOracle, req map[string]any) (map[string]any, []byte) {
	t.Helper()
	req["op"] = "star"
	var c struct {
		Input map[string]any
		Body  []byte
	}
	o.must(t, req, &c)
	return c.Input, c.Body
}

func TestGoSTARAuthenticatedCandidates(t *testing.T) {
	o := startOracle(t)
	for _, req := range []map[string]any{
		{}, {"pairs": []any{}},
		{"meta": map[string]any{"repo": "bad"}}, {"meta": map[string]any{"space": "bad"}},
		{"meta": map[string]any{"rev": "zzzzzzzzzzzzz"}}, {"meta": map[string]any{"ver": 0}},
		{"meta": map[string]any{"extension": "supported by SDK"}},
		{"data": []byte{}}, {"data": []byte{1}},
		{"pairs": []any{map[string]any{"key": []byte("email.atmos.message/valid"), "value": []byte{0xf6}}}},
	} {
		input, body := starCandidate(t, o, req)
		checkSTARParity(t, o, input, body, len(req) == 1 || (req["pairs"] != nil && len(req["pairs"].([]any)) == 0))
	}
	// Valid authenticated records exercise strings, bytes, integers and nested values.
	for _, value := range []any{
		map[string]any{"$type": "email.atmos.message", "list": []any{nil, true, false, int64(-1), int64(9007199254740991)}, "bytes": []byte{0, 255}, "text": "snowman ☃"},
		map[string]any{"$type": "email.atmos.message", "asCID": "ambiguous"},
		map[string]any{"$type": "email.atmos.message", "__proto__": map[string]any{"poison": true}},
		map[string]any{"$type": "email.atmos.other"},
	} {
		encoded, err := encodeReadCBOR(value)
		if err != nil {
			t.Fatal(err)
		}
		input, body := starCandidate(t, o, map[string]any{"pairs": []any{map[string]any{"key": []byte("email.atmos.message/valid"), "value": encoded}}})
		checkSTARParity(t, o, input, body, false)
	}
}

func TestGoSTARFraming(t *testing.T) {
	o := startOracle(t)
	c := o.verifyCall(t, "a", "repo", "")
	// Every truncated prefix, every control byte, and non-shortest varints.
	for i := 0; i < len(c.Body); i++ {
		checkSTARParity(t, o, c.Input, c.Body[:i], false)
	}
	for _, body := range [][]byte{
		append(bytes.Clone(c.Body), 0), append(bytes.Clone(c.Body), 1),
		append([]byte{0, 0, 0, 0}, c.Body[4:]...),
		append(append(bytes.Clone(c.Body[:4]), 0x80, 0), c.Body[5:]...),
		append(bytes.Clone(c.Body[:4]), bytes.Repeat([]byte{0x80}, 10)...),
	} {
		checkSTARParity(t, o, c.Input, body, false)
	}
	meta, n := binary.Uvarint(c.Body[4:])
	end := 4 + n + int(meta)
	for _, b := range []byte{2, 127, 255} {
		body := bytes.Clone(c.Body)
		body[end] = b
		checkSTARParity(t, o, c.Input, body, false)
	}
}

func TestGoSTARStreamAndReplay(t *testing.T) {
	o := startOracle(t)
	c := o.verifyCall(t, "a", "repo", "")
	var got json.RawMessage
	if err := readGoRepoWithSDK(t.Context(), c.Input, &oneByteReader{bytes.NewReader(c.Body)}, &got); err != nil {
		t.Fatal(err)
	}
	// Noncanonical headers are accepted by the SDK. Replay must retain exact bytes.
	headers := c.Input["headers"].([]any)
	for _, item := range headers {
		pair := item.([]any)
		if pair[0] == "signature-input" {
			pair[1] = " " + pair[1].(string) + " "
		}
	}
	checkSTARParity(t, o, c.Input, c.Body, false)
}

type oneByteReader struct{ io.Reader }

func (r *oneByteReader) Read(p []byte) (int, error) { return r.Reader.Read(p[:min(1, len(p))]) }

func FuzzGoSTARParity(f *testing.F) {
	o := startOracle(f)
	c := o.verifyCall(f, "a", "repo", "")
	f.Add(uint8(0), c.Body)
	value, _ := encodeReadCBOR(map[string]any{"$type": "email.atmos.message", "text": "synthetic"})
	f.Add(uint8(1), value)
	f.Add(uint8(1), []byte{0xf6})
	for _, value := range []map[string]any{{"$type": "email.atmos.message", "text": "\ufeffsynthetic"}, {"$type": "email.atmos.message", "field": "one", "\ufefffield": "two"}} {
		encoded, err := encodeReadCBOR(value)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(1), encoded)
	}
	f.Fuzz(func(t *testing.T, mode uint8, body []byte) {
		if len(body) > 1<<20 {
			t.Skip()
		}
		input := c.Input
		if mode%2 == 1 {
			input, body = starCandidate(t, o, map[string]any{"pairs": []any{map[string]any{"key": []byte("email.atmos.message/valid"), "value": body}}})
		}
		checkSTARParity(t, o, input, body, false)
	})
}

func TestGoSTARCBORAndSchema(t *testing.T) {
	o := startOracle(t)
	good, _ := encodeReadCBOR(map[string]any{"$type": "email.atmos.message", "a": int64(1)})
	for _, key := range []string{"", "bad", "email.atmos.message/", "email.atmos.message/.", "email.atmos.message/..", "bad.collection/valid", "email.atmos.message/a/b", "email.atmos.message/☃", "email.atmos.message/" + string([]byte{255}), "email.atmos.message/" + string(bytes.Repeat([]byte{'a'}, 513))} {
		input, body := starCandidate(t, o, map[string]any{"pairs": []any{map[string]any{"key": []byte(key), "value": good}}})
		checkSTARParity(t, o, input, body, false)
	}
	for _, value := range [][]byte{
		{}, {0xa1}, {0x9f, 0xff}, {0xa1, 1, 1}, {0xd8, 43, 0},
		{0xa2, 0x61, 'a', 1, 0x61, 'a', 2},
		// A noncanonical map and an undefined value can be accepted and normalized by the SDK.
		append([]byte{0xa2}, append(good[4:], good[1:4]...)...),
		append(append(bytes.Clone(good[:3]), 0xf7), good[4:]...),
		append(append(bytes.Clone(good[:3]), 0xfb, 0, 0, 0, 0, 0, 0, 0, 0), good[4:]...),
		append(append(bytes.Clone(good[:3]), 0x1b, 0, 0x20, 0, 0, 0, 0, 0, 0), good[4:]...),
		append(bytes.Clone(good), 0),
	} {
		input, body := starCandidate(t, o, map[string]any{"pairs": []any{map[string]any{"key": []byte("email.atmos.message/valid"), "value": value}}})
		checkSTARParity(t, o, input, body, false)
	}
	// Metadata omissions and wrong typed fields must never bypass the SDK schema.
	for _, name := range []string{"$type", "ver", "repo", "space", "rev", "data"} {
		input, body := starCandidate(t, o, map[string]any{})
		meta, n := binary.Uvarint(body[4:])
		start, end := 4+n, 4+n+int(meta)
		var obj map[string]any
		if err := readStarTestCBOR(body[start:end], &obj); err != nil {
			t.Fatal(err)
		}
		delete(obj, name)
		enc, err := encodeReadCBOR(obj)
		if err != nil {
			t.Fatal(err)
		}
		mutated := append([]byte{0x2a, 0x6c, 1, 0}, binary.AppendUvarint(nil, uint64(len(enc)))...)
		mutated = append(mutated, enc...)
		mutated = append(mutated, body[end:]...)
		checkSTARParity(t, o, input, mutated, false)
	}
}

func TestGoSTARReplayErrors(t *testing.T) {
	o := startOracle(t)
	c := o.verifyCall(t, "a", "repo", "")
	errInput := errors.New("synthetic stream error")
	var got json.RawMessage
	source := io.MultiReader(bytes.NewReader(c.Body), &starReadError{errInput})
	if err := readGoRepoWithSDK(t.Context(), c.Input, source, &got); err == nil {
		t.Fatal("archive with read error was accepted")
	}
	// All target, share and secret changes are compared with the SDK.
	for _, field := range []string{"repo", "space", "keyShare", "secret"} {
		in := maps.Clone(c.Input)
		in[field] = "changed"
		checkSTARParity(t, o, in, c.Body, false)
	}
}

func TestGoSTARReplayBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("large replay boundary")
	}
	o := startOracle(t)
	// Sixteen bounded records fill the replay prefix exactly. Bytes after the
	// limit must not be mistaken for EOF, even after an otherwise valid end byte.
	pairs := make([]any, 16)
	for i := range pairs {
		value, err := encodeReadCBOR(map[string]any{"$type": "email.atmos.message", "padding": bytes.Repeat([]byte{'x'}, (1<<20)-128)})
		if err != nil {
			t.Fatal(err)
		}
		pairs[i] = map[string]any{"key": []byte(fmt.Sprintf("email.atmos.message/%03d", i)), "value": value}
	}
	in, body := starCandidate(t, o, map[string]any{"pairs": pairs})
	gap := starReplayBytes - len(body)
	// Changing one byte string's size changes its frame by the same amount here.
	// Spread the padding among records so every frame stays below 1 MiB.
	for i := 0; gap > 0; i++ {
		index := i % len(pairs)
		pair := pairs[index].(map[string]any)
		var v map[string]any
		if err := readStarTestCBOR(pair["value"].([]byte), &v); err != nil {
			t.Fatal(err)
		}
		old := pair["value"].([]byte)
		add := min(gap, (1<<20)-len(old))
		if add <= 0 {
			t.Fatal("no padding room")
		}
		v["padding"] = append(v["padding"].([]byte), bytes.Repeat([]byte{'x'}, add)...)
		encoded, err := encodeReadCBOR(v)
		if err != nil {
			t.Fatal(err)
		}
		pair["value"] = encoded
		gap -= len(encoded) - len(old)
	}
	in, body = starCandidate(t, o, map[string]any{"pairs": pairs})
	if len(body) != starReplayBytes {
		t.Fatalf("archive bytes=%d", len(body))
	}
	checkSTARParity(t, o, in, body, false)
	checkSTARParity(t, o, in, append(body, 1), false)
}

func readStarTestCBOR(b []byte, out any) error { return cbor.Unmarshal(b, out) }

func TestGoSTARMetadataEncoding(t *testing.T) {
	o := startOracle(t)
	c := o.verifyCall(t, "a", "repo", "")
	length, n := binary.Uvarint(c.Body[4:])
	start, end := 4+n, 4+n+int(length)
	// CBOR raw values let the test reverse the canonical metadata key order.
	var fields map[string]cbor.RawMessage
	if err := cbor.Unmarshal(c.Body[start:end], &fields); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] > keys[j]
	})
	reversed := []byte{0xa6}
	for _, key := range keys {
		encoded, err := encodeReadCBOR(key)
		if err != nil {
			t.Fatal(err)
		}
		reversed = append(reversed, encoded...)
		reversed = append(reversed, fields[key]...)
	}
	for _, encoded := range [][]byte{{0xf6}, {0xa0}, {0xa1, 0x65, '$', 't', 'y', 'p', 'e', 0x61, 'x'}, reversed, append(bytes.Clone(c.Body[start:end]), 0)} {
		body := append([]byte{0x2a, 0x6c, 1, 0}, binary.AppendUvarint(nil, uint64(len(encoded)))...)
		body = append(body, encoded...)
		body = append(body, c.Body[end:]...)
		checkSTARParity(t, o, c.Input, body, false)
	}
}

func TestGoSTARAdmission(t *testing.T) {
	o := startOracle(t)
	c := o.verifyCall(t, "a", "repo", "")
	useRealPool(t, 1)
	pool := defaultPool()
	if err := pool.reserve(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	var got json.RawMessage
	err := readGoRepoWithSDK(ctx, c.Input, bytes.NewReader(c.Body), &got)
	cancel()
	pool.unreserve(Interactive)
	if !errors.Is(err, ErrVerification) || len(got) != 0 {
		t.Fatal("Go STAR bypassed the full verification queue")
	}
	for _, req := range []map[string]any{{}, {"meta": map[string]any{"extension": "SDK fallback"}}} {
		input, body := starCandidate(t, o, req)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		err := readGoRepoWithSDK(ctx, input, bytes.NewReader(body), &got)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if len(pool.busy) != 0 {
			t.Fatal("Go STAR retained an admission slot")
		}
	}
}

func TestGoSTARFallbackKeepsAdmission(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	input, body := starCandidate(t, o, map[string]any{"meta": map[string]any{"extension": "SDK fallback"}})
	common := o.verifyCall(t, "a", "repo", "")
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	started := make(chan struct{})
	var once sync.Once
	source := &readStartedBody{ReadCloser: reader, started: func() { once.Do(func() { close(started) }) }}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	first := make(chan error, 1)
	go func() { first <- readGoRepoWithSDK(ctx, input, source, new(json.RawMessage)) }()
	<-started
	secondCtx, secondCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer secondCancel()
	second := make(chan error, 1)
	go func() {
		second <- readGoRepoWithSDK(secondCtx, common.Input, bytes.NewReader(common.Body), new(json.RawMessage))
	}()
	// Wait for the second archive to queue behind the first, before causing SDK fallback.
	deadline := time.Now().Add(time.Second)
	for {
		pool := defaultPool()
		pool.mu.Lock()
		queued := len(pool.waiters) > 0
		pool.mu.Unlock()
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second archive did not queue")
		}
		time.Sleep(time.Millisecond)
	}
	meta, n := binary.Uvarint(body[4:])
	cut := 4 + n + int(meta)
	if _, err := writer.Write(body[:cut]); err != nil {
		t.Fatal(err)
	}
	err := <-second
	// Finish the first stream before reporting a failed ownership assertion.
	if _, writeErr := writer.Write(body[cut:]); writeErr != nil {
		t.Fatal(writeErr)
	}
	writer.Close()
	if firstErr := <-first; firstErr != nil {
		t.Fatal(firstErr)
	}
	if !errors.Is(err, ErrVerification) {
		t.Fatal("SDK fallback released its archive slot to a queued Go parse")
	}
}

func TestGoSTARFailedFallbackReleasesAdmission(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	pool := defaultPool()
	pool.node = t.TempDir() + "/missing-node"
	input, body := starCandidate(t, o, map[string]any{"meta": map[string]any{"extension": "SDK fallback"}})
	err := readGoRepoWithSDK(t.Context(), input, bytes.NewReader(body), new(json.RawMessage))
	if !errors.Is(err, ErrVerification) || len(pool.busy) != 0 {
		t.Fatal("failed SDK startup retained or double-released a STAR slot")
	}
}

func TestGoSTARTextDecoderBOMParity(t *testing.T) {
	o := startOracle(t)
	for _, value := range []map[string]any{
		{"$type": "email.atmos.message", "text": "\ufeffsynthetic"},
		{"$type": "email.atmos.message", "\ufefffield": "synthetic"},
		{"$type": "email.atmos.message", "field": "first", "\ufefffield": "second"},
		{"$type": "email.atmos.message", "\ufeff__proto__": map[string]any{"poison": true}},
	} {
		encoded, err := encodeReadCBOR(value)
		if err != nil {
			t.Fatal(err)
		}
		input, body := starCandidate(t, o, map[string]any{"pairs": []any{map[string]any{"key": []byte("email.atmos.message/valid"), "value": encoded}}})
		checkSTARParity(t, o, input, body, false)
	}
}
