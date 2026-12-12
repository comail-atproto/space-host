package calendarstate

import (
	"encoding/json"
	"iter"
	"slices"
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
	if opt.Freq == rrule.YEARLY && len(opt.Byyearday) == 0 {
		if len(opt.Bymonth) == 0 && len(opt.Byweekno) == 0 && len(opt.Bymonthday) > 0 {
			opt.Bymonth = []int{int(start.Month())}
		}
		if len(opt.Byweekno) > 0 && len(opt.Byweekday) == 0 && len(opt.Bymonthday) == 0 {
			days := [...]rrule.Weekday{rrule.SU, rrule.MO, rrule.TU, rrule.WE, rrule.TH, rrule.FR, rrule.SA}
			opt.Byweekday = []rrule.Weekday{days[start.Weekday()]}
		}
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

// rrule-go tests its end date only after a match. Drive it with unfiltered
// period starts so an empty period cannot skip past the caller's limit.
// JSCalendar also counts DTSTART even if it misses the first filter.
func calendarDates(rule *rrule.RRule, through time.Time) iter.Seq[time.Time] {
	return func(yield func(time.Time) bool) {
		o := rule.Options
		if o.Freq >= rrule.HOURLY {
			next := rule.Iterator()
			for t, ok := next(); ok && !t.After(through); t, ok = next() {
				if !yield(t) {
					return
				}
			}
			return
		}
		start := o.Dtstart
		if through.Before(start) || !yield(start) || o.Count == 1 {
			return
		}
		if o.Until.Before(through) {
			through = o.Until
		}
		first := start.Truncate(24 * time.Hour)
		switch o.Freq {
		case rrule.YEARLY:
			first = first.AddDate(0, 0, 1-first.YearDay())
		case rrule.MONTHLY:
			first = first.AddDate(0, 0, 1-first.Day())
		case rrule.WEEKLY:
			first = first.AddDate(0, 0, -((int(first.Weekday()) + 6 - o.Wkst.Day() + 7) % 7))
		}
		periods, err := rrule.NewRRule(rrule.ROption{Freq: o.Freq, Interval: o.Interval, Dtstart: first, Until: through})
		if err != nil {
			return
		}
		next := periods.Iterator()
		times := calendarTimes(o)
		count := 1
		var dates []time.Time
		for period, ok := next(); ok; period, ok = next() {
			dates = dates[:0]
			days := 1
			switch o.Freq {
			case rrule.WEEKLY:
				days = 7
			case rrule.MONTHLY:
				days = period.AddDate(0, 1, -1).Day()
			case rrule.YEARLY:
				days = period.AddDate(1, 0, -1).YearDay()
			}
			for i := 0; i < days; i++ {
				day := period.AddDate(0, 0, i)
				if !calendarDayMatches(o, day) {
					continue
				}
				for _, clock := range times {
					dates = append(dates, day.Add(clock))
				}
			}
			for i, t := range dates {
				if !t.After(start) || !calendarPosition(o.Bysetpos, i+1, len(dates)) {
					continue
				}
				if t.After(through) || !yield(t) {
					return
				}
				count++
				if count == o.Count {
					return
				}
			}
		}
	}
}

func calendarTimes(o rrule.ROption) []time.Duration {
	values := func(v []int, fallback int) []int {
		if len(v) == 0 {
			return []int{fallback}
		}
		return v
	}
	var times []time.Duration
	for _, h := range values(o.Byhour, o.Dtstart.Hour()) {
		for _, m := range values(o.Byminute, o.Dtstart.Minute()) {
			for _, s := range values(o.Bysecond, o.Dtstart.Second()) {
				times = append(times, time.Duration(h*3600+m*60+s)*time.Second)
			}
		}
	}
	slices.Sort(times)
	return slices.Compact(times)
}

func calendarPosition(values []int, position, size int) bool {
	return len(values) == 0 || slices.Contains(values, position) || slices.Contains(values, position-size-1)
}

func calendarDayMatches(o rrule.ROption, day time.Time) bool {
	if len(o.Bymonth) > 0 && !slices.Contains(o.Bymonth, int(day.Month())) {
		return false
	}
	if len(o.Bymonthday) > 0 && !calendarPosition(o.Bymonthday, day.Day(), time.Date(day.Year(), day.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()) {
		return false
	}
	if len(o.Byyearday) > 0 && !calendarPosition(o.Byyearday, day.YearDay(), time.Date(day.Year(), 12, 31, 0, 0, 0, 0, time.UTC).YearDay()) {
		return false
	}
	if len(o.Byweekno) > 0 {
		year, week := day.ISOWeek()
		_, weeks := time.Date(year, 12, 28, 0, 0, 0, 0, time.UTC).ISOWeek()
		if !calendarPosition(o.Byweekno, week, weeks) {
			return false
		}
	}
	// A plain weekday and an ordinal weekday are alternatives. Count from
	// either edge of the period without indexing a weekday mask.
	for _, weekday := range o.Byweekday {
		if weekday.Day() != (int(day.Weekday())+6)%7 {
			continue
		}
		n := weekday.N()
		if n == 0 {
			return true
		}
		pos, size := day.Day(), time.Date(day.Year(), day.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
		if o.Freq == rrule.YEARLY && len(o.Bymonth) == 0 {
			pos, size = day.YearDay(), time.Date(day.Year(), 12, 31, 0, 0, 0, 0, time.UTC).YearDay()
		}
		if n == (pos-1)/7+1 || n == -(size-pos)/7-1 {
			return true
		}
	}
	return len(o.Byweekday) == 0
}
