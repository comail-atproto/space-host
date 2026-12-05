package communitycalendar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

func exactRecordCID(record map[string]any) (string, error) {
	jsonBytes, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	var normalized map[string]any
	decoder := json.NewDecoder(bytes.NewReader(jsonBytes))
	decoder.UseNumber()
	if err := decoder.Decode(&normalized); err != nil {
		return "", err
	}
	if err := normalizeJSONNumbers(normalized); err != nil {
		return "", err
	}
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		return "", err
	}
	cborBytes, err := mode.Marshal(normalized)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(cborBytes)
	// CIDv1 + dag-cbor(0x71) + sha2-256 multihash(0x12, 32 bytes).
	cidBytes := make([]byte, 0, 36)
	cidBytes = append(cidBytes, 0x01, 0x71, 0x12, 0x20)
	cidBytes = append(cidBytes, digest[:]...)
	return "b" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(cidBytes)), nil
}

func normalizeJSONNumbers(value any) error {
	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			if number, ok := child.(json.Number); ok {
				integer, err := number.Int64()
				if err != nil {
					return errors.New("alpha schemas may contain only integer JSON numbers")
				}
				current[key] = integer
				continue
			}
			if err := normalizeJSONNumbers(child); err != nil {
				return err
			}
		}
	case []any:
		for index, child := range current {
			if number, ok := child.(json.Number); ok {
				integer, err := number.Int64()
				if err != nil {
					return errors.New("alpha schemas may contain only integer JSON numbers")
				}
				current[index] = integer
				continue
			}
			if err := normalizeJSONNumbers(child); err != nil {
				return err
			}
		}
	}
	return nil
}
