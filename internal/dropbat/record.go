// Package dropbat reads the files that a member keeps with dropb.at. It never
// writes. It follows dropb.at's published schemas, which are young, so records
// that do not match them are left out instead of failing the whole list.
package dropbat

import (
	"crypto/sha256"
	"encoding/json"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

const (
	SpaceType            = "at.dropb.privateFiles"
	SpaceKey             = "self"
	FileCollection       = "at.dropb.file"
	FolderCollection     = "at.dropb.folder"
	FolderItemCollection = "at.dropb.folderItem"

	// MaxFileBytes matches the largest file that Comail Files can hold.
	MaxFileBytes = 35 << 20

	defaultMIMEType = "application/octet-stream"
	maxNameBytes    = 255
	maxFolderDepth  = 64
)

// Collections are the record types of the private Space that Comail reads.
var Collections = []string{FileCollection, FolderCollection, FolderItemCollection}

// SpaceURI returns the stored form of the member's private dropb.at Space.
func SpaceURI(did string) string { return "at://" + did + "/space/" + SpaceType + "/" + SpaceKey }

type record struct {
	Collection string
	Key        string
	Value      json.RawMessage
}

// Entry is one file or folder as Comail shows it.
type Entry struct {
	ID       string `json:"id"`
	Folder   bool   `json:"folder"`
	Name     string `json:"name"`
	ParentID string `json:"parentId,omitempty"`
	MIMEType string `json:"mimeType,omitempty"`
	// CID names the exact bytes, so a reader can keep them safely.
	CID       string `json:"cid,omitempty"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"createdAt,omitempty"`
	Public    bool   `json:"public,omitempty"`
}

// Inventory is the member's whole drive. Connected is false until the
// member connects dropb.at, and the list is then empty.
type Inventory struct {
	ActorDID  string  `json:"actorDID"`
	Connected bool    `json:"connected"`
	Entries   []Entry `json:"entries"`
	// Skipped counts records that Comail could not read.
	Skipped int `json:"skipped"`
	// Truncated reports that the drive holds more records than Comail lists.
	Truncated bool `json:"truncated"`
}

type fileValue struct {
	Type      string `json:"$type"`
	Name      any    `json:"name"`
	CreatedAt any    `json:"createdAt"`
	Blob      struct {
		Type string `json:"$type"`
		Ref  struct {
			Link string `json:"$link"`
		} `json:"ref"`
		MIMEType string `json:"mimeType"`
		Size     *int64 `json:"size"`
	} `json:"blob"`
}

type file struct {
	name, mimeType, createdAt string
	cid                       cid.Cid
	size                      int64
}

func parseFile(value json.RawMessage) (file, bool) {
	var decoded fileValue
	if json.Unmarshal(value, &decoded) != nil || decoded.Type != FileCollection || decoded.Blob.Type != "blob" ||
		decoded.Blob.Size == nil || *decoded.Blob.Size < 0 {
		return file{}, false
	}
	id, ok := parseBlobCID(decoded.Blob.Ref.Link)
	if !ok {
		return file{}, false
	}
	return file{name: cleanName(decoded.Name), mimeType: cleanMIMEType(decoded.Blob.MIMEType), createdAt: cleanTime(decoded.CreatedAt), cid: id, size: *decoded.Blob.Size}, true
}

type folderValue struct {
	Type      string `json:"$type"`
	Name      any    `json:"name"`
	Folder    any    `json:"folder"`
	CreatedAt any    `json:"createdAt"`
}

func parseBlobCID(raw string) (cid.Cid, bool) {
	parsed, err := cid.Decode(raw)
	if err != nil || parsed.String() != raw {
		return cid.Undef, false
	}
	prefix := parsed.Prefix()
	return parsed, prefix.Version == 1 && prefix.Codec == cid.Raw && prefix.MhType == multihash.SHA2_256 && prefix.MhLength == sha256.Size
}

// matchesCID proves that the bytes are the ones the record names.
func matchesCID(id cid.Cid, data []byte) bool {
	sum, err := id.Prefix().Sum(data)
	return err == nil && sum.Equals(id)
}

// cleanName makes another app's file name safe to show and to save.
func cleanName(value any) string {
	raw, _ := value.(string)
	cleaned := strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '/' || r == '\\':
			return '-'
		case r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029':
			return -1
		}
		return r
	}, raw))
	cleaned = cutName(cleaned, maxNameBytes)
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "Untitled"
	}
	return cleaned
}

// cutName shortens a name on a character border and keeps a short extension.
func cutName(name string, limit int) string {
	if len(name) <= limit {
		return name
	}
	extension := shortExtension(name)
	base := name[:limit-len(extension)]
	for !utf8.ValidString(base) {
		base = base[:len(base)-1]
	}
	return base + extension
}

// shortExtension returns "" when the last dot is not that of a file type.
func shortExtension(name string) string {
	extension := path.Ext(name)
	if len(extension) > 16 {
		return ""
	}
	return extension
}

func cleanMIMEType(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.SplitN(value, ";", 2)[0]))
	major, minor, ok := strings.Cut(value, "/")
	if !ok || len(value) > 255 || !mimeToken(major) || !mimeToken(minor) || value == "inode/directory" {
		return defaultMIMEType
	}
	return value
}

func mimeToken(value string) bool {
	return value != "" && strings.Trim(value, "abcdefghijklmnopqrstuvwxyz0123456789!#$&^_.+-") == ""
}

func cleanTime(value any) string {
	raw, _ := value.(string)
	parsed, err := syntax.ParseDatetimeLenient(raw)
	if err != nil {
		return ""
	}
	return parsed.Time().UTC().Format(time.RFC3339)
}

func recordKey(value any) string {
	raw, _ := value.(string)
	if _, err := syntax.ParseRecordKey(raw); err != nil {
		return ""
	}
	return raw
}

const (
	folderID  = "folder:"
	privateID = "private:"
	publicID  = "public:"
)

// arrange turns the records into one drive. A file or folder whose place is
// unknown or impossible goes to the top level, so that nothing disappears.
func arrange(private, public []record) (entries []Entry, skipped int) {
	entries = []Entry{}
	folders := map[string]folderValue{}
	places := map[string]string{}
	var folderKeys []string
	for _, item := range private {
		if item.Collection != FolderCollection && item.Collection != FolderItemCollection {
			continue
		}
		var value folderValue
		if json.Unmarshal(item.Value, &value) != nil || value.Type != item.Collection {
			skipped++
			continue
		}
		if item.Collection == FolderItemCollection {
			places[item.Key] = recordKey(value.Folder)
		} else if _, seen := folders[item.Key]; !seen {
			folders[item.Key] = value
			folderKeys = append(folderKeys, item.Key)
		}
	}
	parents := map[string]string{}
	for _, key := range folderKeys {
		parent := recordKey(folders[key].Folder)
		if _, known := folders[parent]; known && !loops(folders, key) {
			parents[key] = folderID + parent
		}
	}
	names := map[string]int{}
	add := func(entry Entry) {
		entry.Name = freeName(names, entry.ParentID, entry.Name)
		entries = append(entries, entry)
	}
	for _, key := range folderKeys {
		value := folders[key]
		add(Entry{ID: folderID + key, Folder: true, Name: cleanName(value.Name), ParentID: parents[key], CreatedAt: cleanTime(value.CreatedAt)})
	}
	seen := map[string]bool{}
	for _, source := range []struct {
		records []record
		prefix  string
	}{{private, privateID}, {public, publicID}} {
		for _, item := range source.records {
			if item.Collection != FileCollection || seen[item.Key] {
				continue
			}
			value, ok := parseFile(item.Value)
			if !ok {
				skipped++
				continue
			}
			// A file keeps its key when it moves between private and public.
			seen[item.Key] = true
			parent := ""
			if _, known := folders[places[item.Key]]; known {
				parent = folderID + places[item.Key]
			}
			add(Entry{ID: source.prefix + item.Key, Name: value.name, ParentID: parent, MIMEType: value.mimeType, CID: value.cid.String(), Size: value.size, CreatedAt: value.createdAt, Public: source.prefix == publicID})
		}
	}
	return entries, skipped
}

// loops reports whether a folder's parents lead back to one already passed.
func loops(folders map[string]folderValue, key string) bool {
	passed := map[string]bool{}
	for depth := 0; depth <= maxFolderDepth; depth++ {
		if passed[key] {
			return true
		}
		passed[key] = true
		key = recordKey(folders[key].Folder)
		if _, known := folders[key]; !known {
			return false
		}
	}
	return true
}

// freeName numbers repeated names, because Files shows one entry per name. used
// holds the last number that each name got, so a long run of the same name does
// not start again at 2 each time.
func freeName(used map[string]int, parent, name string) string {
	slot := func(name string) string { return parent + "\x00" + strings.ToLower(name) }
	free, extension := name, shortExtension(name)
	if extension == name {
		extension = ""
	}
	if number := used[slot(name)]; number > 0 {
		for used[slot(free)] > 0 {
			number++
			suffix := " (" + strconv.Itoa(number) + ")" + extension
			free = cutName(strings.TrimSuffix(name, extension), maxNameBytes-len(suffix)) + suffix
		}
		used[slot(name)] = number
	}
	used[slot(free)] = 1
	return free
}

// IsPublicID reports whether an entry can be read without a permission.
func IsPublicID(id string) bool { return strings.HasPrefix(id, publicID) }
