// Package atdrive lists the documents that a member keeps with AT Drive, so that
// they can put a link to one in a mail. It only reads, and it never reads what a
// document says further than its title. It follows AT Drive's published schemas.
package atdrive

import (
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

const (
	SpaceType = "cc.coffeencode.docs.space"
	SpaceKey  = "self"

	DocumentCollection = "cc.coffeencode.docs.document"
	SheetCollection    = "cc.coffeencode.docs.sheet"
	DeckCollection     = "cc.coffeencode.drive.deck"
	FolderCollection   = "cc.coffeencode.docs.folder"
	// RefCollection names the files that are shared with people one by one. Each
	// of those has a Space of its own, which Comail does not open.
	RefCollection = "cc.coffeencode.drive.groupRef"

	maxTitleBytes = 500
)

// Collections are the record types of the private Space that Comail reads.
var Collections = []string{DocumentCollection, SheetCollection, DeckCollection, FolderCollection, RefCollection}

const (
	KindDocument     = "document"
	KindSheet        = "sheet"
	KindPresentation = "presentation"
	KindFolder       = "folder"
)

// Who can open a document.
const (
	AccessPrivate = "private" // only the member
	AccessLink    = "link"    // anyone with the link
	AccessPeople  = "people"  // the people that the member picked in AT Drive
)

// kinds says where AT Drive keeps each kind, and its public copy while anyone
// with the link can read it. Both have the same key.
var kinds = []struct{ kind, private, public string }{
	{KindDocument, DocumentCollection, "cc.coffeencode.docs.share"},
	{KindSheet, SheetCollection, "cc.coffeencode.docs.sheetShare"},
	{KindPresentation, DeckCollection, "cc.coffeencode.drive.deckShare"},
}

// refKinds are AT Drive's own names in a RefCollection record. It leaves the name
// out for a document. Comail does not list forms.
var refKinds = map[string]string{"": KindDocument, "sheet": KindSheet, "deck": KindPresentation}

// SpaceURI returns the stored form of the member's private AT Drive Space.
func SpaceURI(did string) string { return "at://" + did + "/space/" + SpaceType + "/" + SpaceKey }

// Entry is one document or folder.
type Entry struct {
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	Title string `json:"title"`
	// Folder is the key of the folder that holds it, "" for the top level.
	Folder    string `json:"folder,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	Access    string `json:"access,omitempty"`
	// Owner and Space are the address of a document shared with people. It can
	// belong to somebody else.
	Owner string `json:"owner,omitempty"`
	Space string `json:"space,omitempty"`
}

type Inventory struct {
	ActorDID  string  `json:"actorDID"`
	Connected bool    `json:"connected"`
	Truncated bool    `json:"truncated,omitempty"`
	Entries   []Entry `json:"entries"`
}

// fields are the only parts of a record that Comail keeps.
type fields struct {
	Title     text `json:"title"`
	Name      text `json:"name"`
	UpdatedAt text `json:"updatedAt"`
	CreatedAt text `json:"createdAt"`
	AddedAt   text `json:"addedAt"`
	Folder    text `json:"folder"`
	Parent    text `json:"parent"`
	Owner     text `json:"owner"`
	Key       text `json:"key"`
	Document  text `json:"document"`
	Kind      text `json:"kind"`
}

// text is a string. Another form reads as "", so that one strange field does not
// hide the record. In a document record, document holds the whole document.
type text string

func (t *text) UnmarshalJSON(data []byte) error {
	*t = ""
	if data[0] == '"' {
		return json.Unmarshal(data, (*string)(t))
	}
	return nil
}

type record struct {
	collection, key string
	value           fields
}

// arrange turns the records into entries. public holds the collection and key of
// each public copy.
func arrange(records []record, public map[string]bool) []Entry {
	entries, seen := []Entry{}, map[string]bool{}
	// A document that is shared with people moves to another Space. Its old record
	// can still be there for a moment, so the newer place counts.
	for _, item := range records {
		if item.collection != RefCollection {
			continue
		}
		kind, known := refKinds[string(item.value.Kind)]
		owner, err := syntax.ParseDID(string(item.value.Owner))
		space := recordKey(item.value.Key)
		// Without a document, the record is a group of people with files.
		if !known || err != nil || space == "" || recordKey(item.value.Document) == "" {
			continue
		}
		seen[item.key] = true
		entries = append(entries, Entry{Kind: kind, Key: item.key, Title: title(item.value.Name), Folder: recordKey(item.value.Folder),
			UpdatedAt: date(item.value.AddedAt), Access: AccessPeople, Owner: owner.String(), Space: space})
	}
	for _, item := range records {
		if item.collection == FolderCollection {
			entries = append(entries, Entry{Kind: KindFolder, Key: item.key, Title: title(item.value.Name), Folder: recordKey(item.value.Parent), UpdatedAt: date(item.value.CreatedAt)})
			continue
		}
		for _, kind := range kinds {
			if item.collection != kind.private || seen[item.key] {
				continue
			}
			entry := Entry{Kind: kind.kind, Key: item.key, Title: title(item.value.Title), Folder: recordKey(item.value.Folder), UpdatedAt: date(item.value.UpdatedAt), Access: AccessPrivate}
			if public[kind.public+"/"+item.key] {
				entry.Access = AccessLink
			}
			entries = append(entries, entry)
		}
	}
	return entries
}

func recordKey(value text) string {
	key, err := syntax.ParseRecordKey(string(value))
	if err != nil {
		return ""
	}
	return key.String()
}

func date(value text) string {
	parsed, err := time.Parse(time.RFC3339, string(value))
	if err != nil {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339)
}

// title returns one line of plain text, or "" for a document without a title.
func title(value text) string {
	clean := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		// These can make a title read as another one.
		if unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(string(value), ""))), " ")
	if len(clean) <= maxTitleBytes {
		return clean
	}
	end := maxTitleBytes
	for !utf8.RuneStart(clean[end]) {
		end--
	}
	return clean[:end]
}
