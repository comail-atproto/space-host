package oauthclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

const (
	communityCalendarEventCollection = "community.lexicon.calendar.event"
	communityCalendarRSVPCollection  = "community.lexicon.calendar.rsvp"
	maxCommunityCalendarRequestBytes = 64 * 1024
)

func validCommunityCalendarRequest(req *http.Request, endpoint, actor string) bool {
	if req == nil || req.URL == nil || req.URL.User != nil || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" || req.URL.ForceQuery {
		return false
	}
	switch endpoint {
	case "com.atproto.repo.getRecord":
		query, err := url.ParseQuery(req.URL.RawQuery)
		return err == nil && req.Method == http.MethodGet && (req.Body == nil || req.Body == http.NoBody) && len(query) == 3 &&
			oneQuery(query, "repo", actor) && onePublicCollection(query) && validQueryRecordKey(query)
	case "com.atproto.repo.createRecord", "com.atproto.repo.putRecord":
		return validCommunityCalendarWrite(req, endpoint, actor)
	default:
		return false
	}
}

func validCommunityCalendarWrite(req *http.Request, endpoint, actor string) bool {
	if req.Method != http.MethodPost || req.URL.RawQuery != "" || req.Body == nil || req.Header.Get("Content-Type") != "application/json" {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maxCommunityCalendarRequestBytes+1))
	_ = req.Body.Close()
	if err != nil || len(data) > maxCommunityCalendarRequestBytes {
		return false
	}
	restoreRequestBody(req, data)
	fields, ok := personalRequestFields(data)
	wantFields := 5
	if endpoint == "com.atproto.repo.putRecord" {
		wantFields = 6
	}
	if !ok || len(fields) != wantFields || !personalStringField(fields, "repo", actor) || !bytes.Equal(fields["validate"], []byte("true")) {
		return false
	}
	var collection, rkey string
	if json.Unmarshal(fields["collection"], &collection) != nil || json.Unmarshal(fields["rkey"], &rkey) != nil {
		return false
	}
	if _, err := syntax.ParseTID(rkey); err != nil || collection != communityCalendarEventCollection && collection != communityCalendarRSVPCollection {
		return false
	}
	if endpoint == "com.atproto.repo.putRecord" {
		var swap string
		if collection != communityCalendarRSVPCollection || json.Unmarshal(fields["swapRecord"], &swap) != nil {
			return false
		}
		if _, err := syntax.ParseCID(swap); err != nil {
			return false
		}
	} else if fields["swapRecord"] != nil {
		return false
	}
	record, ok := personalRequestFields(fields["record"])
	if !ok || !personalStringField(record, "$type", collection) {
		return false
	}
	if collection == communityCalendarEventCollection {
		return endpoint == "com.atproto.repo.createRecord" && validPublicEventRecord(record)
	}
	return validPublicRSVPRecord(record)
}

func validPublicEventRecord(fields map[string]json.RawMessage) bool {
	if len(fields) < 4 || len(fields) > 6 || !nonemptyBoundedString(fields, "name", 2000) || !validInstant(fields["startsAt"]) || !validInstant(fields["createdAt"]) {
		return false
	}
	for name := range fields {
		switch name {
		case "$type", "name", "startsAt", "createdAt":
		case "description":
			if !boundedString(fields[name], 20_000) {
				return false
			}
		case "endsAt":
			if !validInstant(fields[name]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validPublicRSVPRecord(fields map[string]json.RawMessage) bool {
	if len(fields) != 3 {
		return false
	}
	var status string
	if json.Unmarshal(fields["status"], &status) != nil || status != communityCalendarRSVPCollection+"#going" && status != communityCalendarRSVPCollection+"#interested" && status != communityCalendarRSVPCollection+"#notgoing" {
		return false
	}
	subject, ok := personalRequestFields(fields["subject"])
	if !ok || len(subject) != 2 {
		return false
	}
	var uri, cid string
	if json.Unmarshal(subject["uri"], &uri) != nil || json.Unmarshal(subject["cid"], &cid) != nil {
		return false
	}
	parsed, err := syntax.ParseATURI(uri)
	if err != nil || parsed.Collection().String() != communityCalendarEventCollection {
		return false
	}
	_, err = syntax.ParseCID(cid)
	return err == nil
}

func oneQuery(query url.Values, key, value string) bool {
	return len(query[key]) == 1 && query.Get(key) == value
}

func onePublicCollection(query url.Values) bool {
	return len(query["collection"]) == 1 && (query.Get("collection") == communityCalendarEventCollection || query.Get("collection") == communityCalendarRSVPCollection)
}

func validQueryRecordKey(query url.Values) bool {
	if len(query["rkey"]) != 1 {
		return false
	}
	_, err := syntax.ParseTID(query.Get("rkey"))
	return err == nil
}

func restoreRequestBody(req *http.Request, data []byte) {
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	req.Body, _ = req.GetBody()
	req.ContentLength = int64(len(data))
	req.TransferEncoding = nil
}

func nonemptyBoundedString(fields map[string]json.RawMessage, name string, maximum int) bool {
	var value string
	return json.Unmarshal(fields[name], &value) == nil && strings.TrimSpace(value) != "" && len(value) <= maximum
}

func boundedString(raw json.RawMessage, maximum int) bool {
	var value string
	return json.Unmarshal(raw, &value) == nil && len(value) <= maximum
}

func validInstant(raw json.RawMessage) bool {
	var value string
	if json.Unmarshal(raw, &value) != nil || !strings.Contains(value, "T") {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}
