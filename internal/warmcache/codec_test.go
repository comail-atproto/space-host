package warmcache

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestStoreIntegrityAndVersion(t *testing.T) {
	data, err := Encode([]byte(`{"subject":"synthetic"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(data); err != nil || string(got) != `{"subject":"synthetic"}` {
		t.Fatalf("decode: %s %v", got, err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(data, []byte("synthetic"), []byte("tampered!"), 1),
		bytes.Replace(data, []byte(`"version":2`), []byte(`"version":1`), 1),
		append(data, 'x'),
		bytes.Repeat([]byte{'x'}, MaxBytes+1),
	} {
		if _, err := Decode(bad); err == nil {
			t.Fatal("accepted invalid warm store")
		}
	}
}

func TestCompressedHandover(t *testing.T) {
	plain := []byte(`{"subject":"` + strings.Repeat("synthetic ", 1000) + `"}`)
	data, err := EncodeCompressed(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) >= len(plain)/4 {
		t.Fatalf("handover not compressed: %d of %d bytes", len(data), len(plain))
	}
	if got, err := Decode(data); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decode: %v", err)
	}
	var stored envelope
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	stored.Deflated[len(stored.Deflated)/2] ^= 1
	tampered, _ := json.Marshal(stored)
	mixed := bytes.Replace(data, []byte(`"version":3`), []byte(`"version":2`), 1)
	for _, bad := range [][]byte{tampered, mixed} {
		if _, err := Decode(bad); err == nil {
			t.Fatal("accepted a changed handover")
		}
	}
	// A broker from before compression hands over the plain format.
	old, err := Encode(plain)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(old); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("plain handover from an older broker: %v", err)
	}
}

func TestHandoverBudgets(t *testing.T) {
	if SnapshotBytes() != DefaultSnapshotBytes || SummaryBytes() != DefaultSummaryBytes {
		t.Fatal("default budgets changed")
	}
	for value, want := range map[string]int{"0": 0, "1048576": 1 << 20, "-1": DefaultSummaryBytes, "many": DefaultSummaryBytes, "9999999999": MaxPlainBytes / 2,
		// About what a broker holds for 1,000 open tabs.
		"805306368": 768 << 20} {
		t.Setenv("COMAIL_WARM_CACHE_SUMMARY_BYTES", value)
		if got := SummaryBytes(); got != want {
			t.Fatalf("%q: budget %d, want %d", value, got, want)
		}
	}
}

func TestStreamedSectionAndHandover(t *testing.T) {
	var out bytes.Buffer
	section := NewSection(&out)
	for _, hint := range []string{`{"n":1}`, `{"n":2}`} {
		if err := section.Add([]byte(hint)); err != nil {
			t.Fatal(err)
		}
	}
	if err := section.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(out.Bytes()); err != nil || string(got) != `[{"n":1},{"n":2}]` {
		t.Fatalf("section: %s %v", got, err)
	}
	tampered := bytes.Replace(out.Bytes(), []byte(`"n":2`), []byte(`"n":3`), 1)
	if _, err := Decode(tampered); err == nil {
		t.Fatal("accepted a changed section")
	}
	handover := NewCompressed()
	handover.Write([]byte(`{"Snapshots":`))
	handover.Write(out.Bytes())
	handover.Write([]byte(`}`))
	data, err := handover.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(data); err != nil || !bytes.Equal(got, append(append([]byte(`{"Snapshots":`), out.Bytes()...), '}')) {
		t.Fatalf("handover: %v", err)
	}
}
