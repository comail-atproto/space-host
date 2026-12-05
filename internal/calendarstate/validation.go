package calendarstate

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf16"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
)

var eventFields = []string{"id", "uid", "title", "description", "start", "timeZone", "duration", "showWithoutTime", "recurrenceRules", "recurrenceOverrides", "status", "participants", "publicSource", "location"}
var scheduleFields = []string{"start", "timeZone", "duration", "showWithoutTime", "recurrenceRules", "recurrenceOverrides"}
var durationPattern = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)
var datePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`)

func validDID(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	_, err := syntax.ParseDID(s)
	return err == nil
}
func text(value any, maximum int) bool {
	s, ok := value.(string)
	return ok && len(utf16.Encode([]rune(s))) <= maximum
}
func date(value any) bool {
	s, ok := value.(string)
	if !ok || !datePattern.MatchString(s) {
		return false
	}
	_, e := time.Parse("2006-01-02T15:04:05", s)
	return e == nil
}
func boundedInt(value any, maximum int64) bool {
	n, ok := value.(json.Number)
	if !ok {
		return false
	}
	v, e := n.Int64()
	return e == nil && v >= 1 && v <= maximum && strconv.FormatInt(v, 10) == string(n)
}
func validateField(key string, value any) error {
	valid := false
	switch key {
	case "id":
		valid = identifier(value)
	case "uid":
		valid = text(value, 255) && stringValue(value) != "" && !strings.ContainsAny(stringValue(value), "\r\n")
	case "title":
		valid = text(value, 1024) && stringValue(value) != ""
	case "description":
		valid = text(value, 4096)
	case "start":
		valid = date(value)
	case "timeZone":
		s, ok := value.(string)
		if ok && s != "" && s != "Local" {
			_, e := time.LoadLocation(s)
			valid = e == nil
		}
	case "duration":
		s, ok := value.(string)
		if ok {
			parts := durationPattern.FindStringSubmatch(s)
			if parts != nil && s != "P" && !strings.HasSuffix(s, "T") {
				seconds := int64(0)
				valid = true
				for i, multiplier := range []int64{86400, 3600, 60, 1} {
					if parts[i+1] == "" {
						continue
					}
					n, e := strconv.ParseInt(parts[i+1], 10, 64)
					if e != nil || n > 366*86400/multiplier {
						valid = false
						break
					}
					seconds += n * multiplier
				}
				valid = valid && seconds <= 366*86400
			}
		}
	case "showWithoutTime":
		_, valid = value.(bool)
	case "status":
		valid = value == "confirmed" || value == "cancelled"
	case "publicSource":
		_, err := publicSource(value)
		valid = err == nil
	case "location":
		_, err := calendar.ParseLocation(value)
		valid = err == nil
	case "recurrenceRules":
		rules, ok := value.([]any)
		if ok && len(rules) == 1 {
			rule, e := object(rules[0], []string{"frequency", "count"}, []string{"frequency", "count", "interval"})
			if e == nil {
				valid = (rule["frequency"] == "daily" || rule["frequency"] == "weekly") && boundedInt(rule["count"], 1000)
				if interval, exists := rule["interval"]; exists {
					valid = valid && boundedInt(interval, 52)
				}
			}
		}
	case "recurrenceOverrides":
		overrides, ok := value.(map[string]any)
		valid = ok && len(overrides) <= 100
		if valid {
			for key, v := range overrides {
				o, e := object(v, nil, []string{"excluded", "title", "description", "start", "timeZone", "duration", "showWithoutTime", "participants"})
				if !date(key) || e != nil {
					valid = false
					break
				}
				for field, value := range o {
					if field == "excluded" {
						if _, ok := value.(bool); !ok {
							valid = false
						}
					} else if validateField(field, value) != nil || field == "participants" && len(value.([]any)) == 0 {
						valid = false
					}
				}
			}
		}
	case "participants":
		participants, ok := value.([]any)
		valid = ok && len(participants) <= 100
		seen := map[string]bool{}
		if valid {
			for _, v := range participants {
				p, e := object(v, []string{"did", "status"}, []string{"did", "status"})
				if e != nil || !validDID(p["did"]) || seen[stringValue(p["did"])] || !slices.Contains([]string{"accepted", "declined", "tentative"}, stringValue(p["status"])) {
					valid = false
					break
				}
				seen[stringValue(p["did"])] = true
			}
		}
	}
	if !valid {
		return ErrInvalid
	}
	return nil
}
func validateEvent(value any) error {
	event, e := object(value, []string{"id", "uid", "title", "description", "start", "timeZone", "duration", "showWithoutTime", "status"}, eventFields)
	if e != nil {
		return e
	}
	for key, v := range event {
		if e := validateField(key, v); e != nil {
			return e
		}
	}
	if value, exists := event["publicSource"]; exists {
		source, err := publicSource(value)
		if err != nil || event["uid"] != source.URI || event["showWithoutTime"] != false {
			return ErrInvalid
		}
		for _, unsupported := range []string{"recurrenceRules", "recurrenceOverrides", "participants", "location"} {
			if _, exists := event[unsupported]; exists {
				return ErrInvalid
			}
		}
	}
	return nil
}
func validatePolicy(value any, owner string) error {
	policy, e := object(value, []string{"id", "members"}, []string{"id", "parent", "members"})
	if e != nil || !identifier(policy["id"]) {
		return ErrInvalid
	}
	if p, ok := policy["parent"]; ok && p != nil && !identifier(p) {
		return ErrInvalid
	}
	members, ok := policy["members"].([]any)
	if !ok || len(members) < 1 || len(members) > 100 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	found := false
	for _, v := range members {
		m, e := object(v, []string{"did", "role"}, []string{"did", "role"})
		if e != nil || !validDID(m["did"]) || seen[stringValue(m["did"])] || !slices.Contains([]string{"owner", "editor", "viewer"}, stringValue(m["role"])) {
			return ErrInvalid
		}
		seen[stringValue(m["did"])] = true
		if m["role"] == "owner" {
			if m["did"] != owner {
				return ErrInvalid
			}
			found = true
		}
	}
	if !found {
		return ErrInvalid
	}
	return nil
}
func validateProposal(value any) error {
	p, e := object(value, []string{"id", "eventId", "base", "policy", "patch", "author"}, []string{"id", "eventId", "base", "policy", "patch", "author", "recurrenceId", "publicRefresh"})
	if e != nil || !validDID(p["author"]) {
		return ErrInvalid
	}
	for _, key := range []string{"id", "eventId", "base", "policy"} {
		if !identifier(p[key]) {
			return ErrInvalid
		}
	}
	patch, ok := p["patch"].(map[string]any)
	if !ok || len(patch) == 0 || len(encode(p)) > 16384 {
		return ErrInvalid
	}
	if recurrenceID, exists := p["recurrenceId"]; exists && (!date(recurrenceID) || len(patch) != 1 || patch["participants"] == nil) {
		return ErrInvalid
	}
	if refresh, exists := p["publicRefresh"]; exists {
		if refresh != true || p["recurrenceId"] != nil || patch["publicSource"] == nil {
			return ErrInvalid
		}
	}
	for key, v := range patch {
		// A null location removes it. No other field can be removed.
		if key == "location" && v == nil {
			continue
		}
		if key == "id" || key == "uid" || validateField(key, v) != nil {
			return ErrInvalid
		}
	}
	return nil
}
func validateRevision(value any) error {
	r, e := object(value, []string{"id", "event", "accepted", "policy"}, []string{"id", "parent", "event", "accepted", "policy", "committedAt"})
	if e != nil || !identifier(r["id"]) || !identifier(r["policy"]) || validateEvent(r["event"]) != nil {
		return ErrInvalid
	}
	if p, ok := r["parent"]; ok && p != nil && !identifier(p) {
		return ErrInvalid
	}
	value, timestamped := r["committedAt"]
	if timestamped != strings.HasPrefix(stringValue(r["id"]), "revision-v2-") {
		return ErrInvalid
	}
	if timestamped {
		stamp, ok := value.(string)
		if !ok || !validCommitTimestamp(stamp) {
			return ErrInvalid
		}
	}
	accepted, ok := r["accepted"].([]any)
	if !ok || len(accepted) > 1 {
		return ErrInvalid
	}
	for _, p := range accepted {
		if validateProposal(p) != nil {
			return ErrInvalid
		}
	}
	return nil
}

// ValidateCreate checks exact record shape and local semantics. Cross-record
// history and current roles are checked again during recovery and acceptance.
func ValidateCreate(repo, collection, rkey string, value json.RawMessage) error {
	if !validDID(repo) || (!calendar.AllowedCollection(collection) && collection != calendar.CanonicalSpaceType+".policy" && collection != calendar.CanonicalSpaceType+".revision" && collection != calendar.CanonicalSpaceType+".proposal") {
		return ErrInvalid
	}
	obj, e := decodeObject(value)
	if e != nil {
		return e
	}
	envelope, e := object(obj, []string{"$type", "payload"}, []string{"$type", "payload"})
	if e != nil || envelope["$type"] != collection {
		return ErrInvalid
	}
	p, ok := envelope["payload"].(map[string]any)
	if !ok || !identifier(p["id"]) || p["id"] != rkey {
		return ErrInvalid
	}
	switch collection {
	case calendar.PolicyCollection, calendar.CanonicalSpaceType + ".policy":
		return validatePolicy(p, repo)
	case calendar.RevisionCollection, calendar.CanonicalSpaceType + ".revision":
		return validateRevision(p)
	case calendar.ProposalCollection, calendar.CanonicalSpaceType + ".proposal":
		if p["author"] != repo {
			return ErrAccess
		}
		return validateProposal(p)
	}
	return ErrInvalid
}
