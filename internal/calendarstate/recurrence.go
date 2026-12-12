package calendarstate

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/teambition/rrule-go"
)

// Recurrence IDs use the original wall clock, even across offset changes.
// Apply the event zone only when projecting an occurrence to an instant.
func calendarRule(raw any, start time.Time) (*rrule.RRule, bool) {
	rule, ok := raw.(map[string]any)
	if !ok || start.IsZero() {
		return nil, false
	}
	opt := rrule.ROption{Dtstart: start, Until: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)}
	weekdays := map[string]rrule.Weekday{"mo": rrule.MO, "tu": rrule.TU, "we": rrule.WE, "th": rrule.TH, "fr": rrule.FR, "sa": rrule.SA, "su": rrule.SU}
	frequencies := map[string]rrule.Frequency{"daily": rrule.DAILY, "weekly": rrule.WEEKLY, "monthly": rrule.MONTHLY, "yearly": rrule.YEARLY,
		"hourly": rrule.HOURLY, "minutely": rrule.MINUTELY, "secondly": rrule.SECONDLY,
	}
	name, _ := rule["frequency"].(string)
	opt.Freq, ok = frequencies[name]
	if !ok {
		return nil, false
	}
	lists := map[string]*[]int{
		"byMonth": &opt.Bymonth, "byMonthDay": &opt.Bymonthday,
		"byYearDay": &opt.Byyearday, "byWeekNo": &opt.Byweekno, "bySetPosition": &opt.Bysetpos,
		"byHour": &opt.Byhour, "byMinute": &opt.Byminute, "bySecond": &opt.Bysecond,
	}
	// Sub-daily schedules need a finite count. Filtering them could make
	// the iterator search indefinitely for an unreachable clock time.
	if opt.Freq >= rrule.HOURLY && rule["count"] == nil {
		return nil, false
	}
	for key, v := range rule {
		if opt.Freq >= rrule.HOURLY && key != "frequency" && key != "count" && key != "interval" && key != "firstDayOfWeek" {
			return nil, false
		}
		switch key {
		case "frequency":
		case "interval":
			opt.Interval, ok = ruleInteger(v)
			if !ok || opt.Interval < 1 || opt.Interval > 52 {
				return nil, false
			}
		case "count":
			opt.Count, ok = ruleInteger(v)
			if !ok || opt.Count < 1 || opt.Count > 1000 || rule["until"] != nil {
				return nil, false
			}
		case "until":
			stamp, _ := v.(string)
			until, err := time.Parse("2006-01-02T15:04:05", stamp)
			if err != nil || len(stamp) != 19 || until.IsZero() {
				return nil, false
			}
			opt.Until = until
		case "firstDayOfWeek":
			day, _ := v.(string)
			opt.Wkst, ok = weekdays[day]
			if !ok {
				return nil, false
			}
		case "byDay":
			days, ok := v.([]any)
			if !ok || len(days) == 0 || len(days) > 53 {
				return nil, false
			}
			for _, rawDay := range days {
				item, _ := rawDay.(map[string]any)
				name, _ := item["day"].(string)
				day, ok := weekdays[name]
				if !ok {
					return nil, false
				}
				if ordinal, exists := item["nthOfPeriod"]; exists {
					n, ok := ruleInteger(ordinal)
					if !ok || n == 0 || len(item) != 2 || opt.Freq > rrule.MONTHLY {
						return nil, false
					}
					day = day.Nth(n)
				} else if len(item) != 1 {
					return nil, false
				}
				opt.Byweekday = append(opt.Byweekday, day)
			}
		default:
			target := lists[key]
			values, ok := v.([]any)
			if target == nil || !ok || len(values) == 0 || len(values) > 366 {
				return nil, false
			}
			for _, value := range values {
				n, ok := ruleInteger(value)
				if key == "byMonth" {
					month, _ := value.(string)
					var err error
					n, err = strconv.Atoi(month)
					ok = err == nil && strconv.Itoa(n) == month
				}
				if !ok {
					return nil, false
				}
				*target = append(*target, n)
			}
		}
	}
	// Bound the time set allocated for each day before constructing the iterator.
	if max(1, len(opt.Byhour))*max(1, len(opt.Byminute))*max(1, len(opt.Bysecond)) > 24 {
		return nil, false
	}
	result, err := rrule.NewRRule(opt)
	return result, err == nil
}

func ruleInteger(value any) (int, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return int(i), err == nil && strconv.FormatInt(i, 10) == string(n)
}
