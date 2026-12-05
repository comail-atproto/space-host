package canonicaljson

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

var ErrInvalid = errors.New("canonicaljson: invalid value")

func DecodeObject(value []byte, maxBytes int) (map[string]any, error) {
	if len(value) == 0 || len(value) > maxBytes || !utf8.Valid(value) || !validEscapes(value) {
		return nil, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	parsed, err := decodeValue(decoder, 0)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	object, ok := parsed.(map[string]any)
	if !ok {
		return nil, ErrInvalid
	}
	return object, nil
}

func Encode(value any) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil
	}
	encoded := bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'})
	result := make([]byte, 0, len(encoded))
	for index := 0; index < len(encoded); index++ {
		if encoded[index] == '\\' && index+1 < len(encoded) {
			if index+5 < len(encoded) && (string(encoded[index:index+6]) == `\u2028` || string(encoded[index:index+6]) == `\u2029`) {
				if encoded[index+5] == '8' {
					result = append(result, []byte("\u2028")...)
				} else {
					result = append(result, []byte("\u2029")...)
				}
				index += 5
				continue
			}
			result = append(result, encoded[index], encoded[index+1])
			index++
			continue
		}
		result = append(result, encoded[index])
	}
	return result
}

func Digest(value any) string {
	sum := sha256.Sum256(Encode(value))
	return hex.EncodeToString(sum[:])
}

func decodeValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, ErrInvalid
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	switch token {
	case json.Delim('{'):
		object := map[string]any{}
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, ErrInvalid
			}
			if _, exists := object[name]; exists {
				return nil, ErrInvalid
			}
			item, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			object[name] = item
		}
		if close, err := decoder.Token(); err != nil || close != json.Delim('}') {
			return nil, ErrInvalid
		}
		return object, nil
	case json.Delim('['):
		array := []any{}
		for decoder.More() {
			item, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, item)
		}
		if close, err := decoder.Token(); err != nil || close != json.Delim(']') {
			return nil, ErrInvalid
		}
		return array, nil
	default:
		switch token.(type) {
		case nil, string, bool, json.Number:
			return token, nil
		}
		return nil, ErrInvalid
	}
}

func validEscapes(value []byte) bool {
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' {
			continue
		}
		index++
		if index >= len(value) {
			return false
		}
		if value[index] != 'u' {
			continue
		}
		if index+4 >= len(value) {
			return false
		}
		codePoint, err := strconv.ParseUint(string(value[index+1:index+5]), 16, 16)
		if err != nil {
			return false
		}
		index += 4
		if codePoint >= 0xdc00 && codePoint <= 0xdfff {
			return false
		}
		if codePoint >= 0xd800 && codePoint <= 0xdbff {
			if index+6 >= len(value) || value[index+1] != '\\' || value[index+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(value[index+3:index+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			index += 6
		}
	}
	return true
}
