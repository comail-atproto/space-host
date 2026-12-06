package officialspaces

import (
	"encoding/json"
	"testing"
)

func TestGroupMailboxSnapshotRequiresPolicyAndHonorsTakedowns(t *testing.T) {
	const uri = "at:space/did:web:group.test/email.atmos.mailbox/support/did:web:group.test/email.atmos.message/one"
	policy := SourceAuthenticatedRecord{Collection: "com.atproto.space.policy", RKey: "self", Value: json.RawMessage(`{"$type":"com.atproto.space.policy","policy":{"$type":"org.atgrp.policy","grants":[{"role":"member","read":true}]}}`)}
	label := SourceAuthenticatedRecord{Collection: "com.atproto.label.record", RKey: "3mqjgo74bms22", Value: json.RawMessage(`{"$type":"com.atproto.label.record","uri":"` + uri + `","val":"!takedown","cts":"2026-11-01T00:00:00Z"}`)}
	target := Target{RepoDID: "did:web:group.test", SpaceURI: "at://did:web:group.test/space/email.atmos.mailbox/support", Epoch: GroupMailboxEpoch}
	if _, err := groupMailRecords(target, nil, nil); err == nil {
		t.Fatal("missing signed policy")
	}
	message := SourceRecord{Collection: "email.atmos.message", RKey: "one", CID: "example"}
	records := []SourceRecord{{Collection: policy.Collection, RKey: policy.RKey}, message}
	values := []SourceAuthenticatedRecord{policy, {Collection: message.Collection, RKey: "one"}}
	if visible, err := groupMailRecords(target, records, values); err != nil || len(visible) != 1 || visible[0].RKey != "one" {
		t.Fatal("private mailbox read", visible, err)
	}
	records = append(records, SourceRecord{Collection: label.Collection, RKey: label.RKey})
	values = append(values, label)
	if visible, err := groupMailRecords(target, records, values); err == nil && len(visible) > 0 {
		t.Fatal("exposed removed message")
	}
}
