package calendar

import (
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

// PublicSource identifies the public event version copied into a private
// calendar. It is a reference, not proof that the organizer signed the copy.
type PublicSource struct {
	URI string `json:"uri"`
	CID string `json:"cid"`
}

func (s PublicSource) Valid() bool {
	uri, err := syntax.ParseATURI(s.URI)
	if err != nil || uri.String() != uri.Normalize().String() || uri.Collection().String() != "community.lexicon.calendar.event" {
		return false
	}
	if _, err := syntax.ParseRecordKey(uri.RecordKey().String()); err != nil {
		return false
	}
	if _, err := syntax.ParseDID(uri.Authority().String()); err != nil {
		return false
	}
	version, err := cid.Decode(s.CID)
	if err != nil {
		return false
	}
	prefix := version.Prefix()
	return version.String() == s.CID && prefix.Version == 1 && prefix.Codec == cid.DagCBOR && prefix.MhType == multihash.SHA2_256 && prefix.MhLength == 32
}
