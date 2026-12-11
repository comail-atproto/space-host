// Package repoverify shares bounded repository data checks between archive formats.
package repoverify

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/ipld/go-ipld-prime/codec"
	"github.com/ipld/go-ipld-prime/codec/dagcbor"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/node/basicnode"
)

const MaxCBORNestingDepth = 128
const MaxCBORDataItems = 350_000

var ErrCBOR = errors.New("repoverify: invalid canonical CBOR")

// CanonicalDAGCBOR uses the CAR verifier's bounded decoder and exact re-encoding.
func CanonicalDAGCBOR(encoded []byte) (datamodel.Node, error) {
	// Bound structural nesting before the recursive DAG-CBOR decoder sees
	// source-controlled bytes. Per-section byte limits alone do not bound the
	// decoder stack: a small payload can contain a very deep container chain.
	if err := preflightCBORStructure(encoded, MaxCBORNestingDepth, MaxCBORDataItems); err != nil {
		return nil, err
	}
	builder := basicnode.Prototype.Any.NewBuilder()
	// go-ipld-prime v0.21's experimental ordering check incorrectly also
	// requires lexical order across differently sized keys. Decode normally,
	// then enforce canonicality by exact RFC7049 re-encoding below.
	if err := (dagcbor.DecodeOptions{AllowLinks: true}).Decode(builder, bytes.NewReader(encoded)); err != nil {
		return nil, err
	}
	node := builder.Build()
	if !validLexNode(node) {
		return nil, ErrCBOR
	}
	var canonical bytes.Buffer
	if err := (dagcbor.EncodeOptions{AllowLinks: true, MapSortMode: codec.MapSortMode_RFC7049}).Encode(node, &canonical); err != nil || !bytes.Equal(encoded, canonical.Bytes()) {
		return nil, ErrCBOR
	}
	return node, nil
}

// preflightCBORStructure checks definite-length CBOR for excess nesting
// and item counts before the recursive decoder runs. The canonical
// DAG-CBOR decoder checks encoding and data-model rules.
func preflightCBORStructure(encoded []byte, maxDepth, maxItems int) error {
	if len(encoded) == 0 || maxDepth < 1 || maxItems < 1 {
		return ErrCBOR
	}
	remaining := []uint64{1}
	offset := 0
	items := 0
	for len(remaining) > 0 {
		last := len(remaining) - 1
		if remaining[last] == 0 {
			remaining = remaining[:last]
			continue
		}
		remaining[last]--
		items++
		if items > maxItems {
			return ErrCBOR
		}
		if offset >= len(encoded) {
			return ErrCBOR
		}
		initial := encoded[offset]
		offset++
		major := initial >> 5
		argument, consumed, err := readCBORArgument(initial&0x1f, encoded[offset:])
		if err != nil {
			return err
		}
		offset += consumed

		switch major {
		case 0, 1, 7:
			// Integers and simple values have no children. DAG-CBOR's decoder
			// and the lexical-node check reject unsupported simple values.
		case 2, 3:
			if argument > uint64(len(encoded)-offset) {
				return ErrCBOR
			}
			offset += int(argument)
		case 4:
			if argument > 0 {
				if len(remaining) > maxDepth {
					return ErrCBOR
				}
				remaining = append(remaining, argument)
			}
		case 5:
			if argument > ^uint64(0)/2 {
				return ErrCBOR
			}
			children := argument * 2
			if children > 0 {
				if len(remaining) > maxDepth {
					return ErrCBOR
				}
				remaining = append(remaining, children)
			}
		case 6:
			if len(remaining) > maxDepth {
				return ErrCBOR
			}
			remaining = append(remaining, 1)
		default:
			return ErrCBOR
		}
	}
	if offset != len(encoded) {
		return ErrCBOR
	}
	return nil
}

func readCBORArgument(additional byte, input []byte) (uint64, int, error) {
	switch {
	case additional < 24:
		return uint64(additional), 0, nil
	case additional == 24:
		if len(input) < 1 {
			return 0, 0, ErrCBOR
		}
		return uint64(input[0]), 1, nil
	case additional == 25:
		if len(input) < 2 {
			return 0, 0, ErrCBOR
		}
		return uint64(binary.BigEndian.Uint16(input[:2])), 2, nil
	case additional == 26:
		if len(input) < 4 {
			return 0, 0, ErrCBOR
		}
		return uint64(binary.BigEndian.Uint32(input[:4])), 4, nil
	case additional == 27:
		if len(input) < 8 {
			return 0, 0, ErrCBOR
		}
		return binary.BigEndian.Uint64(input[:8]), 8, nil
	default:
		// Indefinite-length and reserved encodings are not DAG-CBOR.
		return 0, 0, ErrCBOR
	}
}

func validLexNode(node datamodel.Node) bool {
	switch node.Kind() {
	case datamodel.Kind_Map:
		iterator := node.MapIterator()
		for !iterator.Done() {
			key, value, err := iterator.Next()
			if err != nil || key.Kind() != datamodel.Kind_String || !validLexNode(value) {
				return false
			}
		}
		return true
	case datamodel.Kind_List:
		iterator := node.ListIterator()
		for !iterator.Done() {
			_, value, err := iterator.Next()
			if err != nil || !validLexNode(value) {
				return false
			}
		}
		return true
	case datamodel.Kind_Null, datamodel.Kind_Bool, datamodel.Kind_Int, datamodel.Kind_String, datamodel.Kind_Bytes, datamodel.Kind_Link:
		return true
	default:
		return false
	}
}
