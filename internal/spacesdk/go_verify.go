package spacesdk

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/ipfs/go-cid"
)

var readCBOR, readCBORErr = cbor.CanonicalEncOptions().EncMode()

// This is an acceptance-only fast path. An unsupported shape or failed check
// always goes to the unmodified SDK. In particular, do not broaden header
// acceptance without reproducing Headers and structured-headers normalization.
func verifyGoRead(input map[string]any, body []byte) (json.RawMessage, bool) {
	action, _ := input["action"].(string)
	if action != "commit" && action != "record" && action != "repoOps" {
		return nil, false
	}
	limit := 2 << 20
	if action == "commit" {
		limit = 64 << 10
	}
	if len(body) > limit || !utf8.Valid(body) || bytes.Contains(body, []byte(`\u`)) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var wire any
	if dec.Decode(&wire) != nil {
		return nil, false
	}
	// A second JSON value or trailing garbage is never part of lexParse's input.
	if dec.Decode(new(any)) == nil {
		return nil, false
	}
	// json.Valid also distinguishes EOF from a trailing syntax error.
	if !json.Valid(body) {
		return nil, false
	}
	lex, ok := readLex(wire, 0)
	if !ok {
		return nil, false
	}
	obj, ok := lex.(map[string]any)
	if !ok {
		return nil, false
	}
	var covered string
	var result any
	profile := "atproto-space-commit"
	if action == "record" {
		profile = "atproto-space-record"
		uri, ok := obj["uri"].(string)
		if !ok || uri != input["uri"] {
			return nil, false
		}
		cidText, ok := obj["cid"].(string)
		if !ok {
			return nil, false
		}
		parsed, err := cid.Decode(cidText)
		if err != nil || parsed.String() != cidText {
			return nil, false
		}
		prefix := parsed.Prefix()
		if prefix.Version != 1 || prefix.Codec != cid.DagCBOR || prefix.MhType != 0x12 || prefix.MhLength != 32 {
			return nil, false
		}
		value, exists := obj["value"]
		if !exists {
			return nil, false
		}
		encoded, err := encodeReadCBOR(value)
		if err != nil {
			return nil, false
		}
		digest, err := prefix.Sum(encoded)
		if err != nil || !digest.Equals(parsed) {
			return nil, false
		}
		uriSF, ok := readSFString(uri)
		if !ok {
			return nil, false
		}
		cidSF, ok := readSFString(cidText)
		if !ok {
			return nil, false
		}
		covered = "uri=" + uriSF + ", cid=" + cidSF
		result = VerifiedRecord{URI: uri, CID: cidText, Value: encoded}
	} else {
		commit, ok := obj["commit"].(map[string]any)
		if !ok || len(commit) != 5 || commit["ver"] != int64(1) || commit["repo"] != input["repo"] || commit["space"] != input["space"] {
			return nil, false
		}
		repo, repoOK := commit["repo"].(string)
		space, spaceOK := commit["space"].(string)
		rev, revOK := commit["rev"].(string)
		data, dataOK := commit["data"].([]byte)
		if !repoOK || !spaceOK || !revOK || !dataOK {
			return nil, false
		}
		repoSF, ok := readSFString(repo)
		if !ok {
			return nil, false
		}
		spaceSF, ok := readSFString(space)
		if !ok {
			return nil, false
		}
		revSF, ok := readSFString(rev)
		if !ok {
			return nil, false
		}
		covered = "ver=1, repo=" + repoSF + ", space=" + spaceSF + ", rev=" + revSF + ", data=:" + base64.StdEncoding.EncodeToString(data) + ":"
		outCommit := Commit{Version: 1, Repo: repo, Space: space, Revision: rev, Data: data}
		result = outCommit
		if action == "repoOps" {
			// The adapter's operation page is not a membership proof. Consumers
			// still apply the page and compare the resulting set hash to this commit.
			encoded, err := encodeReadCBOR(map[string]any{"$type": "atproto-space-repo", "ver": int64(1), "repo": repo, "space": space, "rev": rev, "data": data})
			if err != nil {
				return nil, false
			}
			commitCID, err := (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: 0x12, MhLength: 32}).Sum(encoded)
			if err != nil {
				return nil, false
			}
			page := map[string]any{"commit": outCommit, "commitCID": commitCID.String(), "ops": nil}
			if cursor, exists := obj["cursor"]; exists {
				if _, ok := cursor.(string); !ok {
					cursor = ""
				}
				page["cursor"] = cursor
			}
			ops, ok := obj["ops"].([]any)
			if ok && len(ops) <= 1000 {
				out := make([]any, 0, len(ops))
				for _, value := range ops {
					op, ok := value.(map[string]any)
					if !ok {
						return nil, false
					}
					if _, ok := op["prev"]; !ok {
						return nil, false
					}
					if _, ok := op["cid"]; !ok {
						return nil, false
					}
					item := map[string]any{}
					for _, name := range []string{"rev", "collection", "rkey", "cid", "prev"} {
						if value, exists := op[name]; exists {
							// Non-string extensions can contain Lex bytes/links whose JSON
							// wire forms differ. Let the SDK serialize those unusual cases.
							if value != nil {
								if _, ok := value.(string); !ok {
									return nil, false
								}
							}
							item[name] = value
						}
					}
					if value, exists := op["value"]; exists {
						encoded, err := encodeReadCBOR(value)
						if err != nil {
							return nil, false
						}
						item["value"] = base64.StdEncoding.EncodeToString(encoded)
					}
					out = append(out, item)
				}
				page["ops"] = out
			}
			result = page
		}
	}
	if !verifyCanonicalReadMAC(input, profile, covered) {
		return nil, false
	}
	encoded, err := json.Marshal(result)
	return encoded, err == nil
}

func verifyCanonicalReadMAC(input map[string]any, profile, covered string) bool {
	raw, err := json.Marshal(input["headers"])
	if err != nil {
		return false
	}
	var pairs [][]string
	if json.Unmarshal(raw, &pairs) != nil || len(pairs) != 3 {
		return false
	}
	headers := make(map[string]string, 3)
	for _, pair := range pairs {
		if len(pair) != 2 {
			return false
		}
		for _, b := range []byte(pair[0]) {
			if b > 0x7f {
				return false
			}
		}
		name := strings.ToLower(pair[0])
		if name != "signature-input" && name != "signature" && name != profile {
			return false
		}
		if _, exists := headers[name]; exists {
			return false
		}
		headers[name] = pair[1]
	}
	share, ok := input["keyShare"].(string)
	if !ok {
		return false
	}
	shareSF, ok := readSFString(share)
	if !ok {
		return false
	}
	params := `("` + profile + `";sf);keyid=` + shareSF + `;tag="` + profile + `"`
	if headers[profile] != covered || headers["signature-input"] != "mac="+params {
		return false
	}
	signature := headers["signature"]
	if len(signature) < 6 || !strings.HasPrefix(signature, "mac=:") || !strings.HasSuffix(signature, ":") {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(signature[5 : len(signature)-1])
	if err != nil || len(sig) != 32 || "mac=:"+base64.StdEncoding.EncodeToString(sig)+":" != signature {
		return false
	}
	secretText, ok := input["secret"].(string)
	if !ok {
		return false
	}
	secret, err := base64.StdEncoding.DecodeString(secretText)
	if err != nil || len(secret) != 32 {
		return false
	}
	defer clear(secret)
	base := `"` + profile + `";sf: ` + covered + "\n" + `"@signature-params": ` + params
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(base))
	return hmac.Equal(mac.Sum(nil), sig)
}

func readSFString(value string) (string, bool) {
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e {
			return "", false
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`, true
}

func encodeReadCBOR(value any) ([]byte, error) {
	if readCBORErr != nil {
		return nil, readCBORErr
	}
	return readCBOR.Marshal(value)
}

// Handle the common Lex data model with the existing canonical CBOR encoder.
// Ambiguous special objects, large numbers, deep values and unusual CID forms
// use the SDK, which owns the complete Lex parsing rules.
func readLex(value any, depth int) (any, bool) {
	if depth > 64 {
		return nil, false
	}
	switch v := value.(type) {
	case nil, bool, string:
		return v, true
	case json.Number:
		number, err := strconv.ParseFloat(string(v), 64)
		if err != nil || math.Abs(number) > 9007199254740991 || math.Trunc(number) != number {
			return nil, false
		}
		return int64(number), true
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			val, ok := readLex(item, depth+1)
			if !ok {
				return nil, false
			}
			out[i] = val
		}
		return out, true
	case map[string]any:
		// multiformats recognizes some ordinary objects as CID lookalikes
		// through these properties. Preserve its behavior in the SDK.
		if _, exists := v["/"]; exists {
			return nil, false
		}
		if _, exists := v["asCID"]; exists {
			return nil, false
		}
		if _, exists := v["__proto__"]; exists {
			return nil, false
		}
		if b, exists := v["$bytes"]; exists {
			text, ok := b.(string)
			if !ok || len(v) != 1 {
				return nil, false
			}
			data, ok := readBase64(text)
			if !ok {
				return nil, false
			}
			return data, true
		}
		if link, exists := v["$link"]; exists {
			text, ok := link.(string)
			if !ok || len(v) != 1 || len(text) > 128 {
				return nil, false
			}
			parsed, err := cid.Decode(text)
			if err != nil || parsed.String() != text || parsed.Version() != 1 {
				return nil, false
			}
			return cbor.Tag{Number: 42, Content: append([]byte{0}, parsed.Bytes()...)}, true
		}
		out := make(map[string]any, len(v))
		for k, item := range v {
			val, ok := readLex(item, depth+1)
			if !ok {
				return nil, false
			}
			out[k] = val
		}
		return out, true
	default:
		return nil, false
	}
}

// Lex JSON normally omits padding; HTTP structured byte sequences retain it.
func readBase64(text string) ([]byte, bool) {
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(text)
	}
	return data, err == nil && (base64.StdEncoding.EncodeToString(data) == text || base64.RawStdEncoding.EncodeToString(data) == text)
}
