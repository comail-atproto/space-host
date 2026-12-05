package oauthclient

import (
	"errors"
	"net/url"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
)

// ParseMetadataTarget accepts only a canonical, exact DID and space key. It
// cannot select scopes, callbacks, credentials or provider origins.
func ParseMetadataTarget(rawQuery string) (string, string, error) {
	if len(rawQuery) > maxSpaceScopeBytes {
		return "", "", errors.New("oauthclient: metadata target is too large")
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(values) != 2 || len(values["authority"]) != 1 || len(values["skey"]) != 1 {
		return "", "", errors.New("oauthclient: invalid metadata target")
	}
	did, key := values.Get("authority"), values.Get("skey")
	parsedDID, parsedKey, err := parseSteadyTarget(did, key)
	if err != nil || (url.Values{"authority": {parsedDID.String()}, "skey": {parsedKey.String()}}).Encode() != rawQuery {
		return "", "", errors.New("oauthclient: invalid metadata target")
	}
	return did, key, nil
}

// WithInboxBranding publishes the same product identity for mailbox and calendar consent.
func WithInboxBranding(metadata oauth.ClientMetadata) oauth.ClientMetadata {
	clientURL, err := url.Parse(metadata.ClientID)
	if err != nil || clientURL.Scheme != "https" || clientURL.Host == "" {
		return metadata
	}
	name, homepage := "Comail Inbox", clientURL.Scheme+"://"+clientURL.Host
	logo, terms, privacy := "https://comail.at/cammie-favicon.png", "https://comail.at/terms", "https://comail.at/privacy"
	metadata.ClientName, metadata.ClientURI, metadata.LogoURI = &name, &homepage, &logo
	metadata.TosURI, metadata.PolicyURI = &terms, &privacy
	return metadata
}
