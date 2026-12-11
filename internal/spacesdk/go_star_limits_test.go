package spacesdk

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/repoverify"
	"github.com/ipfs/go-cid"
)

// Large parity cases are opt-in because the unmodified --jitless SDK must hash
// 100,001 records and stream a 65 MiB candidate.
func TestGoSTARAdapterLimits(t *testing.T) {
	if os.Getenv("COMAIL_SPACES_LARGE_PARITY") != "1" {
		t.Skip("set COMAIL_SPACES_LARGE_PARITY=1 for adapter limit parity")
	}
	o := startOracle(t)
	small, err := encodeReadCBOR(map[string]any{"$type": "email.atmos.message"})
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{100_000, 100_001} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			input, body := largeSTAR(t, o, count, small)
			_, accepted := referenceRead(t, o, input, body)
			if accepted != (count == 100_000) {
				t.Fatalf("SDK count limit: accepted=%v", accepted)
			}
			checkSTARParity(t, o, input, body, count == 100_000)
		})
	}
	large, err := encodeReadCBOR(map[string]any{"$type": "email.atmos.message", "padding": []byte{}})
	if err != nil {
		t.Fatal(err)
	}
	large, err = encodeReadCBOR(map[string]any{"$type": "email.atmos.message", "padding": make([]byte, (1<<20)-len(large)-4)})
	if err != nil || len(large) != 1<<20 {
		t.Fatalf("record limit fixture bytes=%d err=%v", len(large), err)
	}
	t.Run("bytes", func(t *testing.T) {
		input, body := largeSTAR(t, o, 65, large)
		_, accepted := referenceRead(t, o, input, body)
		if accepted {
			t.Fatal("SDK accepted more than 64 MiB of record values")
		}
		checkSTARParity(t, o, input, body, false)
	})
}

func largeSTAR(t testing.TB, o *workerOracle, count int, value []byte) (map[string]any, []byte) {
	t.Helper()
	c := o.verifyCall(t, "a", "repo", "")
	metaLen, n := binary.Uvarint(c.Body[4:])
	var meta map[string]any
	if err := readStarTestCBOR(c.Body[4+n:4+n+int(metaLen)], &meta); err != nil {
		t.Fatal(err)
	}
	recordCID, err := (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: 0x12, MhLength: 32}).Sum(value)
	if err != nil {
		t.Fatal(err)
	}
	var pairs bytes.Buffer
	hash := new(repoverify.LtHash)
	for i := 0; i < count; i++ {
		path := fmt.Sprintf("email.atmos.message/%06d", i)
		hash.Add(path + "/" + recordCID.String())
		pairs.WriteByte(1)
		pairs.Write(binary.AppendUvarint(nil, uint64(len(path))))
		pairs.WriteString(path)
		pairs.Write(binary.AppendUvarint(nil, uint64(len(value))))
		pairs.Write(value)
	}
	digest := hash.Digest()
	meta["data"] = digest[:]
	encoded, err := encodeReadCBOR(meta)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	body.Write([]byte{0x2a, 0x6c, 1, 0})
	body.Write(binary.AppendUvarint(nil, uint64(len(encoded))))
	body.Write(encoded)
	body.Write(pairs.Bytes())
	body.WriteByte(0)
	var headers [][2]string
	raw, err := json.Marshal(c.Input["headers"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &headers); err != nil {
		t.Fatal(err)
	}
	for i := range headers {
		if headers[i][0] == "atproto-space-commit" {
			prefix, _, ok := strings.Cut(headers[i][1], "data=:")
			if !ok {
				t.Fatal("missing MAC data")
			}
			headers[i][1] = prefix + "data=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
		}
	}
	c.Input["headers"] = headers
	o.must(t, map[string]any{"op": "remac", "input": c.Input}, &headers)
	c.Input["headers"] = headers
	return c.Input, body.Bytes()
}
