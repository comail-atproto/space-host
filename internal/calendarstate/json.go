package calendarstate

import (
	"bytes"
	"slices"
	"strings"

	"github.com/comail-atproto/space-host/internal/canonicaljson"
)

func decodeObject(encoded []byte) (map[string]any, error) {
	object, err := canonicaljson.DecodeObject(encoded, 65536)
	if err != nil {
		return nil, ErrInvalid
	}
	return object, nil
}

func encode(value any) []byte {
	return canonicaljson.Encode(value)
}
func same(a, b any) bool { return bytes.Equal(encode(a), encode(b)) }
func object(value any, required, allowed []string) (map[string]any, error) {
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, ErrInvalid
	}
	for key := range obj {
		if !slices.Contains(allowed, key) {
			return nil, ErrInvalid
		}
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return nil, ErrInvalid
		}
	}
	return obj, nil
}
func stringValue(value any) string { s, _ := value.(string); return s }
func identifier(value any) bool {
	s, ok := value.(string)
	if !ok || len(s) == 0 || len(s) > 128 {
		return false
	}
	for i, c := range s {
		if c > 127 || !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && strings.ContainsRune("._~-", c)) {
			return false
		}
	}
	return true
}
