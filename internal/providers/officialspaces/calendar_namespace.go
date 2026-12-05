package officialspaces

import "github.com/comail-atproto/space-host/internal/calendar"

const (
	CalendarCanonicalEpoch                = "spaces-alpha-20261015-calendar-v1"
	CalendarPersonalCanonicalEpoch        = "spaces-alpha-20261015-calendar-personal-v1"
	CalendarPersonalSourcesCanonicalEpoch = "spaces-alpha-20261015-calendar-personal-sources-v1"
)

func CalendarEpochForSpace(space string) string {
	switch calendar.Namespace(space) {
	case calendar.SpaceType:
		return CalendarPinnedEpoch
	case calendar.CanonicalSpaceType:
		return CalendarCanonicalEpoch
	default:
		return ""
	}
}

func ValidCalendarTarget(target Target) bool {
	epoch := CalendarEpochForSpace(target.SpaceURI)
	return epoch != "" && target.Epoch == epoch
}

func CalendarSpaceTypeForEpoch(epoch string) string {
	switch epoch {
	case CalendarPinnedEpoch:
		return calendar.SpaceType
	case CalendarCanonicalEpoch:
		return calendar.CanonicalSpaceType
	case CalendarPersonalPinnedEpoch, CalendarPersonalSourcesPinnedEpoch:
		return calendar.PersonalSpaceType
	case CalendarPersonalCanonicalEpoch, CalendarPersonalSourcesCanonicalEpoch:
		return calendar.CanonicalPersonalSpaceType
	default:
		return ""
	}
}

func personalEpoch(epoch string) bool {
	return epoch == CalendarPersonalPinnedEpoch || epoch == CalendarPersonalSourcesPinnedEpoch || epoch == CalendarPersonalCanonicalEpoch || epoch == CalendarPersonalSourcesCanonicalEpoch
}

func ValidPersonalTarget(target Target) bool {
	return personalEpoch(target.Epoch) && calendar.Namespace(target.SpaceURI) == CalendarSpaceTypeForEpoch(target.Epoch)
}

func PersonalEpochForSpace(space string, sources bool) string {
	switch calendar.Namespace(space) {
	case calendar.PersonalSpaceType:
		if sources {
			return CalendarPersonalSourcesPinnedEpoch
		}
		return CalendarPersonalPinnedEpoch
	case calendar.CanonicalPersonalSpaceType:
		if sources {
			return CalendarPersonalSourcesCanonicalEpoch
		}
		return CalendarPersonalCanonicalEpoch
	default:
		return ""
	}
}
