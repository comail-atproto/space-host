package calendar

import "testing"

func TestPersonalCalendarSpaceCannotUseSharedAudienceOrForeignWriter(t *testing.T) {
	const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	space := "at://" + actor + "/space/" + PersonalSpaceType + "/private"
	if owner, err := ParsePersonalSpaceURI(space); err != nil || owner != actor {
		t.Fatal("personal Space target rejected", err)
	}
	if _, err := ParseSpaceURI(space); err == nil {
		t.Fatal("shared profile accepted personal audience")
	}
	if _, err := PersonalRecordURI(space, actor, PersonalPropertiesCollection, "one"); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{space + "?actor=other", space + "/extra", "at://" + actor + "/space/" + SpaceType + "/private", "at://" + actor + "/space/" + PersonalSpaceType + "/*"} {
		if _, err := ParsePersonalSpaceURI(target); err == nil {
			t.Fatal("accepted another audience", target)
		}
	}
	if _, err := PersonalRecordURI(space, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", PersonalPropertiesCollection, "one"); err == nil {
		t.Fatal("personal Space accepted another actor repository")
	}
	if _, err := PersonalRecordURI(space, actor, ProposalCollection, "one"); err == nil {
		t.Fatal("personal Space accepted shared records")
	}
}
