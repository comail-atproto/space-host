package calendarstate

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
)

// ValidatePersonalCreate is the personal transport's application validator.
// Cross-record causality, request claims and current membership require recovery.
func ValidatePersonalCreate(repo, collection, rkey string, value json.RawMessage) error {
	if collection != calendar.PersonalPropertiesCollection && collection != calendar.CanonicalPersonalSpaceType+".properties" {
		return ErrInvalid
	}
	obj, err := decodeObject(value)
	if err != nil {
		return err
	}
	envelope, err := object(obj, []string{"$type", "payload"}, []string{"$type", "payload"})
	if err != nil || envelope["$type"] != collection {
		return ErrInvalid
	}
	p, ok := envelope["payload"].(map[string]any)
	if !ok {
		return ErrInvalid
	}
	fields := append(append([]string{}, personalBindingFields...), "kind", "id")
	switch p["kind"] {
	case "revision":
		fields = append(fields, "parents", "height", "committedAt", "recurrenceId", "patch", "inherit")
	case "operation":
		fields = append(fields, "revision", "requestDigest")
	default:
		return ErrInvalid
	}
	if _, err := object(p, fields, fields); err != nil {
		return err
	}
	if p["id"] != rkey || !validPersonalRequestID(stringValue(p["requestId"])) || !identifier(p["eventId"]) || !identifier(p["eventRoot"]) || validateField("uid", p["uid"]) != nil {
		return ErrInvalid
	}
	if _, err := calendar.PersonalRecordURI(stringValue(p["personalSpace"]), repo, collection, rkey); err != nil {
		return ErrAccess
	}
	if _, err := calendar.ParseSpaceURI(stringValue(p["calendarSpace"])); err != nil {
		return ErrInvalid
	}
	if p["kind"] == "operation" {
		if rkey != personalClaimID(p) || !personalDigestKey(stringValue(p["revision"]), "personal-revision-") || !personalDigestKey(stringValue(p["requestDigest"]), "") {
			return ErrInvalid
		}
		return nil
	}
	parents, ok := p["parents"].([]any)
	if !ok || len(parents) > 64 || !boundedInt(p["height"], 4096) || !validCommitTimestamp(stringValue(p["committedAt"])) {
		return ErrInvalid
	}
	last := ""
	for _, parent := range parents {
		key, ok := parent.(string)
		if !ok || !personalDigestKey(key, "personal-revision-") || key <= last || key == rkey {
			return ErrInvalid
		}
		last = key
	}
	patch, ok := p["patch"].(map[string]any)
	inherit, inherited := p["inherit"].([]any)
	recurrence, recurrenceString := p["recurrenceId"].(string)
	if !ok || !inherited || !recurrenceString {
		return ErrInvalid
	}
	keys := []string{}
	for _, key := range inherit {
		name, ok := key.(string)
		if !ok {
			return ErrInvalid
		}
		keys = append(keys, name)
	}
	if validatePersonalPatch(patch, keys, recurrence) != nil || !slices.IsSorted(keys) {
		return ErrInvalid
	}
	commitment := map[string]any{}
	for key, value := range p {
		if key != "id" {
			commitment[key] = value
		}
	}
	if rkey != "personal-revision-"+digest(commitment) {
		return ErrInvalid
	}
	return nil
}

func personalDigestKey(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+64 {
		return false
	}
	for _, c := range value[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validatePersonalPatch(patch map[string]any, inherit []string, recurrence string) error {
	if len(patch)+len(inherit) == 0 || len(encode(patch)) > 16384 || len(inherit) > len(personalFields) || recurrence != "" && !date(recurrence) || recurrence == "" && len(inherit) != 0 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, key := range inherit {
		_, assigned := patch[key]
		if !slices.Contains(personalFields, key) || seen[key] || assigned {
			return ErrInvalid
		}
		seen[key] = true
	}
	for key, value := range patch {
		if !slices.Contains(personalFields, key) {
			return ErrInvalid
		}
		if value == nil {
			continue
		}
		switch key {
		case "color":
			if !validPersonalColor(stringValue(value)) {
				return ErrInvalid
			}
		case "freeBusyStatus":
			if value != "busy" && value != "free" {
				return ErrInvalid
			}
		case "useDefaultAlerts":
			if _, ok := value.(bool); !ok {
				return ErrInvalid
			}
		case "keywords":
			keywords, ok := value.(map[string]any)
			if !ok || len(keywords) > 128 {
				return ErrInvalid
			}
			for name, present := range keywords {
				if !text(name, 255) || name == "" || strings.ContainsAny(name, "\r\n\x00") || present != true {
					return ErrInvalid
				}
			}
		case "alerts":
			if validatePersonalAlerts(value) != nil {
				return ErrInvalid
			}
		}
	}
	return nil
}

func validPersonalColor(value string) bool {
	if len(value) == 7 && value[0] == '#' {
		_, err := strconv.ParseUint(value[1:], 16, 24)
		return err == nil
	}
	// CSS Color 3 named colors; no CSS expressions, URLs or presentation code.
	names := "aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen"
	return slices.Contains(strings.Fields(names), strings.ToLower(value))
}

// This prototype validates display/email alerts with known offset/absolute
// triggers. Storing them does not schedule or send a notification.
func validatePersonalAlerts(value any) error {
	alerts, ok := value.(map[string]any)
	if !ok || len(alerts) > 64 {
		return ErrInvalid
	}
	for id, value := range alerts {
		if !identifier(id) {
			return ErrInvalid
		}
		alert, err := object(value, []string{"trigger"}, []string{"@type", "trigger", "action", "acknowledged", "relatedTo"})
		if err != nil {
			return err
		}
		if kind, exists := alert["@type"]; exists && kind != "Alert" {
			return ErrInvalid
		}
		if action, exists := alert["action"]; exists && action != "display" && action != "email" {
			return ErrInvalid
		}
		if acknowledged, exists := alert["acknowledged"]; exists && !validPersonalAlertTimestamp(stringValue(acknowledged)) {
			return ErrInvalid
		}
		if raw, exists := alert["relatedTo"]; exists {
			relations, ok := raw.(map[string]any)
			if !ok || len(relations) > 64 {
				return ErrInvalid
			}
			for id, value := range relations {
				if !identifier(id) {
					return ErrInvalid
				}
				relation, err := object(value, nil, []string{"@type", "relation"})
				if err != nil {
					return err
				}
				if kind, exists := relation["@type"]; exists && kind != "Relation" {
					return ErrInvalid
				}
				if raw, exists := relation["relation"]; exists {
					kinds, ok := raw.(map[string]any)
					if !ok || len(kinds) > 32 {
						return ErrInvalid
					}
					for kind, enabled := range kinds {
						if !text(kind, 64) || kind == "" || enabled != true {
							return ErrInvalid
						}
					}
				}
			}
		}
		trigger, ok := alert["trigger"].(map[string]any)
		if !ok {
			return ErrInvalid
		}
		if kind, exists := trigger["@type"]; exists && kind == nil {
			return ErrInvalid
		}
		switch trigger["@type"] {
		case nil, "OffsetTrigger":
			if _, err := object(trigger, []string{"offset"}, []string{"@type", "offset", "relativeTo"}); err != nil {
				return err
			}
			offset, ok := trigger["offset"].(string)
			if !ok || validateField("duration", strings.TrimPrefix(offset, "-")) != nil {
				return ErrInvalid
			}
			if relative, exists := trigger["relativeTo"]; exists && relative != "start" && relative != "end" {
				return ErrInvalid
			}
		case "AbsoluteTrigger":
			if _, err := object(trigger, []string{"@type", "when"}, []string{"@type", "when"}); err != nil || !validPersonalAlertTimestamp(stringValue(trigger["when"])) {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}

var personalAlertTimestampPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)

func validPersonalAlertTimestamp(value string) bool {
	if !personalAlertTimestampPattern.MatchString(value) {
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && parsed.Year() >= 1
}
