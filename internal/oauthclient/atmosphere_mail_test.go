package oauthclient

import (
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func TestAtmosphereMailGrantIsWhatThePublishedSetAllows(t *testing.T) {
	const set = "email.atmos.incoming?"
	want := atmosphereMail.scopes(testMemberDID)
	// Written by the reference PDS 0.7.3 for this permission set.
	reference := []string{"space:" + set + "authority=" + testMemberDID + "&collection=email.atmos.delivery&action=read&manage=create&manage=update",
		"space:" + set + "authority=*&collection=email.atmos.delivery&action=read_self&action=create&action=delete", "repo:email.atmos.declaration", "atproto"}
	split := []string{"atproto", "space:" + set + "collection=email.atmos.delivery&action=read", "space:" + set + "action=read&manage=create&manage=update", reference[1],
		"repo:email.atmos.declaration?action=create&action=update&action=delete"}
	rsky := append([]string{"atproto"}, compiledPermissionSet(t, "permissionAtmosphereMail")...)
	for index, scope := range rsky {
		// The helper only knows Spaces.
		if strings.HasPrefix(scope, "space:?") {
			rsky[index] = "repo:" + incoming.DeclarationCollection
		}
	}
	for name, granted := range map[string][]string{"own form": want, "reference PDS": reference, "split, with defaults left out": split, "Blacksky": rsky,
		"only the name": {"atproto", AtmosphereMailScope}, "name and grants": append([]string{AtmosphereMailScope}, reference...)} {
		if atmosphereMail.validate(granted, testMemberDID) != nil || !sameStringSet(atmosphereMail.normalize(granted, testMemberDID), want) {
			t.Errorf("%s was refused: %v", name, atmosphereMail.normalize(granted, testMemberDID))
		}
	}
	change := func(old, new string) []string {
		changed := slices.Clone(reference)
		for index := range changed {
			changed[index] = strings.Replace(changed[index], old, new, 1)
		}
		if slices.Equal(changed, reference) {
			t.Fatal("nothing changed:", old)
		}
		return changed
	}
	for name, granted := range map[string][]string{
		"nothing": nil, "identity only": {"atproto"}, "without identity": reference[:3], "without the record": append(slices.Clone(reference[:2]), "atproto"),
		"only own mail": {"atproto", reference[0], reference[2]}, "more": append(slices.Clone(reference), "transition:generic"), "twice": append(slices.Clone(reference), reference[1]),
		"reads all mail everywhere": change("action=read_self", "action=read"), "another member": change(testMemberDID, calendarAuthorityDID),
		"deletes the mailbox": change("manage=update", "manage=update&manage=delete"), "other records": change("repo:email.atmos.declaration", "repo:*"),
		"another Space": change("email.atmos.incoming", "email.atmos.mailbox"), "any collection": change("collection=email.atmos.delivery", "collection=*"),
		"changes mail": change("action=create", "action=create&action=update"), "one record action": change("repo:email.atmos.declaration", "repo:email.atmos.declaration?action=create"),
		"name and something else": {"atproto", AtmosphereMailScope, "identity:*"},
	} {
		if atmosphereMail.validate(granted, testMemberDID) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A sign-in never takes this permission along.
	mail, _ := InboxLoginScopes(testMemberDID, "primary")
	if validateInboxSessionGrant(append(mail, reference[:3]...), testMemberDID, "primary") == nil {
		t.Error("a sign-in kept the Atmosphere Mail permission")
	}
}

func TestAtmosphereMailSessionReachesOnlyMail(t *testing.T) {
	own, theirs := spaceuri.Wire(incoming.SpaceURI(testMemberDID)), spaceuri.Wire(incoming.SpaceURI(calendarAuthorityDID))
	const cs, us, cr, put, del, get = "com.atproto.space.createSpace", "com.atproto.space.updateSpace", "com.atproto.space.createRecord", "com.atproto.repo.putRecord", "com.atproto.repo.deleteRecord", "com.atproto.space.getRecord"
	policy := func(read, write string) string {
		return `{"$type":"com.atproto.memberspace.policy","publicRead":` + read + `,"publicWrite":` + write + `}`
	}
	open := func(kind, key, policy string) string {
		return `{"spaceType":"` + kind + `","skey":"` + key + `","policy":` + policy + `}`
	}
	change := func(space, policy string) string { return `{"space":"` + space + `","policy":` + policy + `}` }
	record := func(repo, collection, key string) string {
		return `{"repo":"` + repo + `","collection":"` + collection + `","rkey":"` + key + `"`
	}
	leave := func(space, repo, collection string) string {
		return record(repo, collection, "trip") + `,"space":"` + space + `","validate":false,"record":{}}`
	}
	read := func(space, repo, collection string) string {
		return "?" + url.Values{"space": {space}, "repo": {repo}, "collection": {collection}, "rkey": {"trip"}}.Encode()
	}
	for _, test := range []struct {
		method, endpoint, query, body string
		want                          bool
	}{
		{"GET", delegationEndpoint, "?space=" + url.QueryEscape(own), "", true},
		{"GET", delegationEndpoint, "?space=" + url.QueryEscape(theirs), "", false},
		{"GET", "com.atproto.space.getSpace", "?space=" + url.QueryEscape(own), "", true},
		{"GET", "com.atproto.space.getSpace", "?space=" + url.QueryEscape(theirs), "", false},
		{"POST", cs, "", open(incoming.SpaceType, "primary", policy("false", "true")), true},
		{"POST", cs, "", open(incoming.SpaceType, "primary", policy("true", "true")), false},
		{"POST", cs, "", open(incoming.SpaceType, "second", policy("false", "true")), false},
		{"POST", cs, "", open("email.atmos.mailbox", "primary", policy("false", "true")), false},
		{"POST", us, "", change(own, policy("false", "false")), true},
		{"POST", us, "", change(own, policy("false", "true")), true},
		{"POST", us, "", change(own, policy("true", "true")), false},
		{"POST", us, "", change(theirs, policy("false", "false")), false},
		{"POST", put, "", record(testMemberDID, incoming.DeclarationCollection, "self") + `,"record":{}}`, true},
		{"POST", put, "", record(testMemberDID, incoming.DeclarationCollection, "other") + `,"record":{}}`, false},
		{"POST", put, "", record(testMemberDID, "app.bsky.feed.post", "self") + `,"record":{}}`, false},
		{"POST", put, "", record(calendarAuthorityDID, incoming.DeclarationCollection, "self") + `,"record":{}}`, false},
		{"POST", put, "?x=y", record(testMemberDID, incoming.DeclarationCollection, "self") + `,"record":{}}`, false},
		{"POST", del, "", record(testMemberDID, incoming.DeclarationCollection, "self") + `}`, true},
		{"POST", del, "", record(testMemberDID, "app.bsky.actor.profile", "self") + `}`, false},
		{"POST", cr, "", leave(theirs, testMemberDID, incoming.DeliveryCollection), true},
		{"POST", cr, "", leave(theirs, calendarAuthorityDID, incoming.DeliveryCollection), false},
		{"POST", cr, "", leave(theirs, testMemberDID, "email.atmos.message"), false},
		{"POST", cr, "", leave(strings.Replace(theirs, "incoming", "mailbox", 1), testMemberDID, incoming.DeliveryCollection), false},
		{"POST", cr, "", strings.Replace(leave(theirs, testMemberDID, incoming.DeliveryCollection), "false", "true", 1), false},
		{"GET", get, read(theirs, testMemberDID, incoming.DeliveryCollection), "", true},
		{"GET", get, read(own, calendarAuthorityDID, incoming.DeliveryCollection), "", false},
		{"GET", get, read(theirs, testMemberDID, "email.atmos.message"), "", false},
		{"POST", "com.atproto.space.deleteSpace", "", `{"space":"` + own + `"}`, false},
		{"POST", "com.atproto.repo.uploadBlob", "", "Subject: x\r\n\r\n", false},
		{"GET", "com.atproto.space.listRecords", read(own, testMemberDID, incoming.DeliveryCollection), "", false},
	} {
		request := httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, nil)
		if test.body != "" {
			request = httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
		}
		if got := atmosphereMail.validRequest(request, test.endpoint, testMemberDID); got != test.want {
			t.Errorf("%s %s%s %s = %v", test.method, test.endpoint, test.query, test.body, got)
		}
	}
}

func TestAtmailBridgeGrantIsWhatTheConsentPageAsksFor(t *testing.T) {
	const box = "space:network.atmail.mailbox?"
	for _, member := range []string{testMemberDID, "did:web:member.example"} {
		want := atmailBridge.scopes(member)
		// Written by the reference PDS 0.7.3 for these scopes, which are asked for with self.
		reference := []string{"atproto", box + "authority=" + member + "&skey=*&collection=network.atmail.delivery&action=read&manage=create&manage=update",
			box + "authority=*&skey=*&collection=network.atmail.delivery&action=read_self&action=create&action=delete", "repo:network.atmail.declaration", "blob:*/*"}
		asked := atmailBridge.requestScopes()
		split := []string{"atproto", "blob:*/*", box + "skey=*&collection=network.atmail.delivery&action=read", box + "skey=*&action=read&manage=create&manage=update", reference[2],
			"repo:network.atmail.declaration?action=create&action=update&action=delete"}
		for name, granted := range map[string][]string{"own form": want, "reference PDS": reference, "as asked": asked, "split, with defaults left out": split} {
			if atmailBridge.validate(granted, member) != nil {
				t.Errorf("%s was refused: %v", name, atmailBridge.normalize(granted, member))
			}
		}
		change := func(old, new string) []string {
			changed := slices.Clone(reference)
			for index := range changed {
				changed[index] = strings.Replace(changed[index], old, new, 1)
			}
			if slices.Equal(changed, reference) {
				t.Fatal("nothing changed:", old)
			}
			return changed
		}
		for name, granted := range map[string][]string{
			"nothing": nil, "identity only": {"atproto"}, "without files": reference[:4], "only images": change("blob:*/*", "blob:image/*"), "more": append(slices.Clone(reference), "transition:generic"),
			"reads all mail everywhere": change("action=read_self", "action=read"), "another member": change("authority="+member, "authority="+calendarAuthorityDID),
			"the private store": change("atmail.mailbox", "atmail.store"), "other records": change("repo:network.atmail.declaration", "repo:*"), "the name of our own set": {"atproto", AtmosphereMailScope},
		} {
			if atmailBridge.validate(granted, member) == nil {
				t.Errorf("%s was accepted", name)
			}
		}
		if atmosphereMail.validate(reference, member) == nil || atmailBridge.validate(atmosphereMail.scopes(member), member) == nil {
			t.Error("one kind of mail took the permission of the other")
		}
	}
}

func TestAtmailBridgeSessionReachesOnlyItsMail(t *testing.T) {
	const own, theirs = "at:space/" + testMemberDID + "/network.atmail.mailbox/", "at:space/" + calendarAuthorityDID + "/network.atmail.mailbox/"
	const policy = `{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":true}`
	leave := func(space, repo, collection string) string {
		return `{"repo":"` + repo + `","collection":"` + collection + `","rkey":"m","space":"` + space + `","validate":false,"record":{}}`
	}
	for _, test := range []struct {
		method, endpoint, query, kind, body string
		want                                bool
	}{
		{"GET", delegationEndpoint, "?space=" + url.QueryEscape(own+"self"), "", "", true},
		{"GET", delegationEndpoint, "?space=" + url.QueryEscape(own+"other-key"), "", "", true},
		{"GET", delegationEndpoint, "?space=" + url.QueryEscape(theirs+"self"), "", "", false},
		{"GET", delegationEndpoint, "?space=" + url.QueryEscape(strings.Replace(own, "mailbox", "store", 1)+"self"), "", "", false},
		{"POST", "com.atproto.space.createSpace", "", "application/json", `{"spaceType":"network.atmail.mailbox","skey":"abc","policy":` + policy + `}`, true},
		{"POST", "com.atproto.space.createSpace", "", "application/json", `{"spaceType":"network.atmail.mailbox","skey":"a/b","policy":` + policy + `}`, false},
		{"POST", "com.atproto.space.createSpace", "", "application/json", `{"spaceType":"network.atmail.store","skey":"abc","policy":` + policy + `}`, false},
		{"POST", "com.atproto.space.createRecord", "", "application/json", leave(theirs+"self", testMemberDID, "network.atmail.delivery"), true},
		{"POST", "com.atproto.space.createRecord", "", "application/json", leave(theirs+"self", calendarAuthorityDID, "network.atmail.delivery"), false},
		{"POST", "com.atproto.space.createRecord", "", "application/json", leave(strings.Replace(theirs, "network.atmail.mailbox", "email.atmos.incoming", 1)+"primary", testMemberDID, "network.atmail.delivery"), false},
		{"POST", "com.atproto.repo.putRecord", "", "application/json", `{"repo":"` + testMemberDID + `","collection":"network.atmail.declaration","rkey":"self","record":{}}`, true},
		{"POST", "com.atproto.repo.putRecord", "", "application/json", `{"repo":"` + testMemberDID + `","collection":"email.atmos.declaration","rkey":"self","record":{}}`, false},
		{"POST", "com.atproto.repo.uploadBlob", "", "image/png", "PNG", true},
		{"POST", "com.atproto.repo.uploadBlob", "?x=y", "image/png", "PNG", false},
		{"GET", "com.atproto.repo.uploadBlob", "", "", "", false},
		{"POST", "com.atproto.space.deleteSpace", "", "application/json", `{"space":"` + own + `self"}`, false},
	} {
		request := httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, nil)
		if test.body != "" {
			request = httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.kind)
		}
		if got := atmailBridge.validRequest(request, test.endpoint, testMemberDID); got != test.want {
			t.Errorf("%s %s%s %s = %v", test.method, test.endpoint, test.query, test.body, got)
		}
	}
}
