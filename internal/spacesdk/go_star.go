package spacesdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/repoverify"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-ipld-prime/datamodel"
)

// The fast path retains at most this many original bytes for SDK replay. Larger
// archives go to the streaming SDK before any bytes beyond this prefix are read.
const starReplayBytes = 16 << 20

var (
	starDID  = regexp.MustCompile(`^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$`)
	starNSID = regexp.MustCompile(`^[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+(?:\.[a-zA-Z](?:[a-zA-Z0-9]{0,62})?)$`)
	starRKey = regexp.MustCompile(`^[a-zA-Z0-9_~.:-]{1,512}$`)
	starTID  = regexp.MustCompile(`^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$`)
)

func readGoRepoWithSDK(ctx context.Context, input map[string]any, body io.Reader, output any) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrVerification
	}
	// Reuse the SDK admission slots to keep concurrent archive memory bounded.
	// Fallback transfers the same slot to the SDK without queueing twice.
	pool := defaultPool()
	stopWait := messageread.StartWorkerWait(ctx)
	err := pool.reserve(ctx)
	stopWait()
	if err != nil {
		return err
	}
	reservation := &starReservation{pool: pool}
	defer func() {
		if !reservation.taken.Load() {
			pool.unreserve(workClass(ctx))
		}
	}()
	// Tee only the bounded prefix. Never spill response data to disk.
	var prefix bytes.Buffer
	source := &starSource{Reader: body}
	limited := io.LimitReader(io.TeeReader(source, &prefix), starReplayBytes)
	result, ok := verifyGoSTAR(input, bufio.NewReaderSize(limited, 4096))
	if ok && source.err == io.EOF && ctx.Err() == nil {
		if json.Unmarshal(result, output) == nil {
			return nil
		}
		return ErrVerification
	}
	if ctx.Err() != nil {
		return ErrVerification
	}
	// A read error already observed by Go must also be observed by the SDK.
	var tail io.Reader = source
	if source.err != nil {
		tail = &starReadError{source.err}
	}
	return callReadSDK(context.WithValue(ctx, starReservationKey{}, reservation), input, io.MultiReader(bytes.NewReader(prefix.Bytes()), tail), output)
}

// A single-use, private handoff keeps the replay prefix inside the same
// admission bound while SDK verification runs. It never crosses the IPC boundary.
type starReservationKey struct{}
type starReservation struct {
	pool  *workerPool
	taken atomic.Bool
}

type starSource struct {
	io.Reader
	err error
}

func (s *starSource) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

type starReadError struct{ err error }

func (s *starReadError) Read([]byte) (int, error) { return 0, s.err }

// verifyGoSTAR accepts only canonical common metadata and record CBOR. The SDK
// owns extensions, alternate record encodings, and every failed fast check.
// No partially verified records escape this function.
func verifyGoSTAR(input map[string]any, r *bufio.Reader) (json.RawMessage, bool) {
	if input["action"] != "repo" {
		return nil, false
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(r, magic); err != nil || !bytes.Equal(magic, []byte{0x2a, 0x6c, 1, 0}) {
		return nil, false
	}
	metaBytes, ok := starFrame(r, 64<<10)
	if !ok {
		return nil, false
	}
	meta, err := repoverify.CanonicalDAGCBOR(metaBytes)
	if err != nil || meta.Kind() != datamodel.Kind_Map || meta.Length() != 6 || !starLex(meta, 0) {
		return nil, false
	}
	text := func(name string) string {
		n, e := meta.LookupByString(name)
		if e != nil {
			return ""
		}
		v, _ := n.AsString()
		return v
	}
	version, e := meta.LookupByString("ver")
	if e != nil {
		return nil, false
	}
	ver, e := version.AsInt()
	if e != nil {
		return nil, false
	}
	repo, space, rev := text("repo"), text("space"), text("rev")
	dataNode, e := meta.LookupByString("data")
	if e != nil {
		return nil, false
	}
	data, e := dataNode.AsBytes()
	if e != nil || ver != 1 || text("$type") != "atproto-space-repo" || repo != input["repo"] || space != input["space"] ||
		!validStarDID(repo) || !validStarSpace(space) || !starTID.MatchString(rev) || len(data) != 32 {
		return nil, false
	}
	// Reuse the paired commit verifier's canonical MAC profile and target checks.
	commit := map[string]any{"ver": ver, "repo": repo, "space": space, "rev": rev, "data": map[string]any{"$bytes": base64.StdEncoding.EncodeToString(data)}}
	wire, _ := json.Marshal(map[string]any{"commit": commit})
	params := make(map[string]any, len(input))
	for k, v := range input {
		params[k] = v
	}
	params["action"] = "commit"
	if _, ok := verifyGoRead(params, wire); !ok {
		return nil, false
	}
	hash := new(repoverify.LtHash)
	records := make([]Record, 0)
	previous := ""
	total := 0
	for {
		control, err := r.ReadByte()
		if err != nil {
			return nil, false
		}
		if control == 0 {
			break
		}
		if control != 1 || len(records) >= 100_000 {
			return nil, false
		}
		key, ok := starFrame(r, 4<<10)
		if !ok || !utf8.Valid(key) {
			return nil, false
		}
		path := string(key)
		collection, rkey, found := strings.Cut(path, "/")
		if !found || !validStarNSID(collection) || !validStarRKey(rkey) || (len(records) > 0 && path <= previous) {
			return nil, false
		}
		previous = path
		value, ok := starFrame(r, 1<<20)
		if !ok {
			return nil, false
		}
		total += len(value)
		if total > 64<<20 {
			return nil, false
		}
		node, err := repoverify.CanonicalDAGCBOR(value)
		if err != nil || node.Kind() != datamodel.Kind_Map || !starLex(node, 0) {
			return nil, false
		}
		typ, err := node.LookupByString("$type")
		if err != nil {
			return nil, false
		}
		recordType, err := typ.AsString()
		if err != nil || recordType != collection {
			return nil, false
		}
		recordCID, err := (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: 0x12, MhLength: 32}).Sum(value)
		if err != nil {
			return nil, false
		}
		hash.Add(path + "/" + recordCID.String())
		records = append(records, Record{Collection: collection, RKey: rkey, CID: recordCID.String(), Value: value})
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return nil, false
	}
	digest := hash.Digest()
	if !bytes.Equal(digest[:], data) {
		return nil, false
	}
	commitCID, err := (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: 0x12, MhLength: 32}).Sum(metaBytes)
	if err != nil {
		return nil, false
	}
	commit["data"] = data
	commit["$type"] = "atproto-space-repo"
	result, err := json.Marshal(map[string]any{"commit": commit, "commitCID": commitCID.String(), "indexCID": commitCID.String(), "records": records})
	return result, err == nil && len(result) <= maxOutput
}

func starFrame(r *bufio.Reader, limit uint64) ([]byte, bool) {
	var value uint64
	for i := 0; i < 9; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return nil, false
		}
		value |= uint64(b&127) << uint(7*i)
		if value > limit {
			return nil, false
		}
		if b < 128 {
			if b == 0 && i > 0 {
				return nil, false
			}
			out := make([]byte, int(value))
			_, err := io.ReadFull(r, out)
			return out, err == nil
		}
	}
	return nil, false
}

func validStarDID(s string) bool  { return len(s) <= 2048 && starDID.MatchString(s) }
func validStarNSID(s string) bool { return len(s) <= 317 && starNSID.MatchString(s) }
func validStarRKey(s string) bool { return s != "." && s != ".." && starRKey.MatchString(s) }
func validStarSpace(s string) bool {
	parts := strings.Split(s, "/")
	return len(parts) == 4 && parts[0] == "at:space" && validStarDID(parts[1]) && validStarNSID(parts[2]) && validStarRKey(parts[3])
}

// Restrict the shared DAG-CBOR decoder to values whose JS decoding and
// re-encoding are identical. In particular, CID-like objects and unsafe integer
// values need the SDK even when the DAG-CBOR decoder accepts them. Leading
// BOMs also use the SDK: its TextDecoder removes them from CBOR strings/keys.
func starLex(n datamodel.Node, depth int) bool {
	if depth > 64 {
		return false
	}
	switch n.Kind() {
	case datamodel.Kind_Map:
		it := n.MapIterator()
		for !it.Done() {
			k, v, err := it.Next()
			if err != nil {
				return false
			}
			name, err := k.AsString()
			if err != nil || !utf8.ValidString(name) || strings.HasPrefix(name, "\ufeff") || name == "__proto__" || name == "/" || name == "asCID" || !starLex(v, depth+1) {
				return false
			}
		}
	case datamodel.Kind_List:
		it := n.ListIterator()
		for !it.Done() {
			_, v, err := it.Next()
			if err != nil || !starLex(v, depth+1) {
				return false
			}
		}
	case datamodel.Kind_Int:
		v, err := n.AsInt()
		return err == nil && v >= -9007199254740991 && v <= 9007199254740991
	case datamodel.Kind_String:
		v, err := n.AsString()
		return err == nil && utf8.ValidString(v) && !strings.HasPrefix(v, "\ufeff")
	case datamodel.Kind_Link:
		link, err := n.AsLink()
		if err != nil {
			return false
		}
		c, err := cid.Decode(link.String())
		if err != nil {
			return false
		}
		raw := c.Bytes()
		return len(raw) == 36 && raw[0] == 1 && (raw[1] == 0x55 || raw[1] == 0x71) && raw[2] == 0x12 && raw[3] == 32
	case datamodel.Kind_Null, datamodel.Kind_Bool, datamodel.Kind_Bytes:
	default:
		return false
	}
	return true
}
