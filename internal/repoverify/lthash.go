package repoverify

import (
	"crypto/sha256"
	"encoding/binary"
	"io"

	"lukechampine.com/blake3"
)

const StateBytes = 2048

// LtHash is the repository's incremental set hash. Its zero value is empty.
type LtHash struct {
	state [StateBytes]byte
}

func (hash *LtHash) Add(element string) {
	hash.apply(element, 1)
}

func (hash *LtHash) Remove(element string) {
	hash.apply(element, -1)
}

func (hash *LtHash) apply(element string, direction int) {
	digest := blake3.New(0, nil)
	_, _ = io.WriteString(digest, element)
	xof := digest.XOF()
	var expanded [StateBytes]byte
	_, _ = io.ReadFull(xof, expanded[:])
	for offset := 0; offset < StateBytes; offset += 2 {
		current := binary.LittleEndian.Uint16(hash.state[offset : offset+2])
		addition := binary.LittleEndian.Uint16(expanded[offset : offset+2])
		binary.LittleEndian.PutUint16(hash.state[offset:offset+2], current+addition*uint16(direction))
	}
}

func (hash *LtHash) Digest() [sha256.Size]byte { return sha256.Sum256(hash.state[:]) }
