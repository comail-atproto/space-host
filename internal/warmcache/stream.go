package warmcache

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"io"
)

// Section streams one cache's hints in the plain format, so an export never
// holds more than one hint in memory besides its compressed output. Decode
// reads it like an Encode result.
type Section struct {
	w     io.Writer
	hash  hash.Hash
	count int
	err   error
}

func NewSection(w io.Writer) *Section {
	s := &Section{w: w, hash: sha256.New()}
	s.write(false, `{"version":2,"data":`)
	s.write(true, "[")
	return s
}

// Add appends one hint, which must be one JSON value.
func (s *Section) Add(hint []byte) error {
	if s.count > 0 {
		s.write(true, ",")
	}
	s.count++
	if s.err == nil {
		s.hash.Write(hint)
		_, s.err = s.w.Write(hint)
	}
	return s.err
}

func (s *Section) Close() error {
	s.write(true, "]")
	s.write(false, `,"checksum":"`+hex.EncodeToString(s.hash.Sum(nil))+`"}`)
	return s.err
}

func (s *Section) write(data bool, text string) {
	if s.err != nil {
		return
	}
	if data {
		s.hash.Write([]byte(text))
	}
	_, s.err = io.WriteString(s.w, text)
}

// Compressed streams a whole handover into the compressed format. Write the
// plain JSON to it, then call Bytes.
type Compressed struct {
	out    bytes.Buffer
	text   io.WriteCloser
	flate  *flate.Writer
	hash   hash.Hash
	plain  int
	failed bool
}

func NewCompressed() *Compressed {
	c := &Compressed{hash: sha256.New()}
	c.out.WriteString(`{"version":3,"deflated":"`)
	c.text = base64.NewEncoder(base64.StdEncoding, &c.out)
	c.flate, _ = flate.NewWriter(c.text, flate.BestSpeed)
	return c
}

func (c *Compressed) Write(data []byte) (int, error) {
	c.plain += len(data)
	if c.failed || c.plain > MaxPlainBytes || c.out.Len() > MaxBytes {
		c.failed = true
		return 0, ErrInvalid
	}
	c.hash.Write(data)
	return c.flate.Write(data)
}

// Bytes finishes the handover. It fails with ErrInvalid past MaxBytes.
func (c *Compressed) Bytes() ([]byte, error) {
	if c.failed {
		return nil, ErrInvalid
	}
	if err := c.flate.Close(); err != nil {
		return nil, err
	}
	if err := c.text.Close(); err != nil {
		return nil, err
	}
	c.out.WriteString(`","checksum":"` + hex.EncodeToString(c.hash.Sum(nil)) + `"}`)
	if c.out.Len() > MaxBytes {
		return nil, ErrInvalid
	}
	return c.out.Bytes(), nil
}
