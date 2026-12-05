package calendar

import "testing"

func TestPermanentProfilesKeepExactNamespaceBoundary(t *testing.T) {
	const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	for _, ns := range []string{"email.atmos.calendarPrototype", "email.atmos.calendar"} {
		space := "at://" + owner + "/space/" + ns + "/shared"
		if got, err := ParseSpaceURI(space); err != nil || got != owner {
			t.Fatalf("parse %s = %q, %v", ns, got, err)
		}
		for _, suffix := range []string{"policy", "revision", "proposal"} {
			collection := ns + "." + suffix
			if _, err := RecordURI(space, owner, collection, "record-one"); err != nil {
				t.Fatalf("matching collection %s: %v", collection, err)
			}
			other := "email.atmos.calendarPrototype"
			if ns == other {
				other = "email.atmos.calendar"
			}
			if _, err := RecordURI(space, owner, other+"."+suffix, "record-one"); err == nil {
				t.Fatal("foreign namespace accepted")
			}
		}
	}
	for _, ns := range []string{"email.atmos.calendarPersonalPrototype", "email.atmos.calendarPersonal"} {
		space := "at://" + owner + "/space/" + ns + "/private"
		if got, err := ParsePersonalSpaceURI(space); err != nil || got != owner {
			t.Fatalf("parse %s = %q, %v", ns, got, err)
		}
		if _, err := PersonalRecordURI(space, owner, ns+".properties", "record-one"); err != nil {
			t.Fatal(err)
		}
		if _, err := PersonalSourceRecordURI(space, owner, ns+".sources", "record-one"); err != nil {
			t.Fatal(err)
		}
		other := "email.atmos.calendarPersonalPrototype"
		if ns == other {
			other = "email.atmos.calendarPersonal"
		}
		if _, err := PersonalRecordURI(space, owner, other+".properties", "record-one"); err == nil {
			t.Fatal("foreign personal namespace accepted")
		}
	}
}
