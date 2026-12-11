package warmcache

import (
	"bytes"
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
		bytes.Replace(data, []byte(`"version":1`), []byte(`"version":0`), 1),
		append(data, 'x'),
		bytes.Repeat([]byte{'x'}, MaxBytes+1),
	} {
		if _, err := Decode(bad); err == nil {
			t.Fatal("accepted invalid warm store")
		}
	}
}
