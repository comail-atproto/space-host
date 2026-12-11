package officialspaces

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

func discoveryObject(encoded []byte, allowed ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	token, e := decoder.Token()
	if e != nil || token != json.Delim('{') {
		return nil, ErrCalendarDiscovery
	}
	obj := map[string]json.RawMessage{}
	for decoder.More() {
		token, e := decoder.Token()
		name, ok := token.(string)
		if e != nil || !ok || !slices.Contains(allowed, name) {
			return nil, ErrCalendarDiscovery
		}
		if _, exists := obj[name]; exists {
			return nil, ErrCalendarDiscovery
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, ErrCalendarDiscovery
		}
		obj[name] = value
	}
	if token, e := decoder.Token(); e != nil || token != json.Delim('}') {
		return nil, ErrCalendarDiscovery
	}
	if _, e := decoder.Token(); !errors.Is(e, io.EOF) {
		return nil, ErrCalendarDiscovery
	}
	return obj, nil
}
func discoveryString(encoded []byte) (string, error) {
	var value any
	if json.Unmarshal(encoded, &value) != nil {
		return "", ErrCalendarDiscovery
	}
	s, ok := value.(string)
	if !ok {
		return "", ErrCalendarDiscovery
	}
	return s, nil
}

type calendarRepositoryUpdate struct {
	CalendarRepository
	removed bool
}

func decodeCalendarRepositories(encoded []byte) ([]calendarRepositoryUpdate, string, error) {
	obj, e := discoveryObject(encoded, "repos", "cursor")
	if e != nil {
		return nil, "", e
	}
	var raw []json.RawMessage
	if json.Unmarshal(obj["repos"], &raw) != nil || raw == nil {
		return nil, "", ErrCalendarDiscovery
	}
	if len(raw) > calendarWriterLimit {
		return nil, "", errors.Join(ErrCalendarDiscovery, errWriterLimit)
	}
	cursor := ""
	if value, exists := obj["cursor"]; exists {
		cursor, e = discoveryString(value)
		if e != nil {
			return nil, "", e
		}
		if _, e = syntax.ParseTID(cursor); e != nil {
			return nil, "", ErrCalendarDiscovery
		}
	}
	if len(raw) == 0 && cursor != "" || len(raw) > 0 && cursor == "" {
		return nil, "", ErrCalendarDiscovery
	}
	repos := make([]calendarRepositoryUpdate, 0, len(raw))
	for _, encoded := range raw {
		obj, e := discoveryObject(encoded, "$type", "repo", "repoRev", "spaceRev", "prevSpaceRev", "data")
		if e != nil {
			return nil, "", e
		}
		kind, e := discoveryString(obj["$type"])
		if e != nil || (kind != "com.atproto.space.defs#repoWrite" && kind != "com.atproto.space.defs#repoRemoved") {
			return nil, "", ErrCalendarDiscovery
		}
		did, e := discoveryString(obj["repo"])
		if e != nil {
			return nil, "", e
		}
		if _, e = syntax.ParseDID(did); e != nil {
			return nil, "", ErrCalendarDiscovery
		}
		spaceRev, e := discoveryString(obj["spaceRev"])
		if e != nil {
			return nil, "", e
		}
		if _, e = syntax.ParseTID(spaceRev); e != nil {
			return nil, "", ErrCalendarDiscovery
		}
		if value, exists := obj["prevSpaceRev"]; exists {
			previous, err := discoveryString(value)
			if err != nil {
				return nil, "", ErrCalendarDiscovery
			}
			if _, err = syntax.ParseTID(previous); err != nil {
				return nil, "", ErrCalendarDiscovery
			}
		}
		if kind == "com.atproto.space.defs#repoRemoved" {
			if obj["repoRev"] != nil || obj["data"] != nil {
				return nil, "", ErrCalendarDiscovery
			}
			repos = append(repos, calendarRepositoryUpdate{CalendarRepository: CalendarRepository{Target: Target{RepoDID: did}, SpaceRevision: spaceRev}, removed: true})
			continue
		}
		repoRev, e := discoveryString(obj["repoRev"])
		if e != nil {
			return nil, "", e
		}
		if _, e = syntax.ParseTID(repoRev); e != nil {
			return nil, "", ErrCalendarDiscovery
		}
		hashObj, e := discoveryObject(obj["data"], "$bytes")
		if e != nil {
			return nil, "", ErrCalendarDiscovery
		}
		hashText, e := discoveryString(hashObj["$bytes"])
		if e != nil {
			return nil, "", e
		}
		hash, e := base64.RawStdEncoding.DecodeString(hashText)
		if e != nil || len(hash) != sha256.Size || base64.RawStdEncoding.EncodeToString(hash) != hashText {
			return nil, "", ErrCalendarDiscovery
		}
		r := CalendarRepository{Target: Target{RepoDID: did}, RepoRevision: repoRev, SpaceRevision: spaceRev}
		copy(r.Hash[:], hash)
		repos = append(repos, calendarRepositoryUpdate{CalendarRepository: r})
	}
	return repos, cursor, nil
}
