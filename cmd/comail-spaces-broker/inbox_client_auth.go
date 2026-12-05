package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/authvault"
)

func inboxClientID(legacy string) (string, error) {
	u, err := url.Parse(legacy)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || u.Fragment != "" || !validOpaqueMetadataPath(u.Path, "/steady.json") {
		return "", errors.New("Inbox client metadata identity is invalid")
	}
	digest := sha256.Sum256([]byte("inbox-login-authenticated-v1\x00" + legacy))
	u.Path = "/oauth/client/" + base64.RawURLEncoding.EncodeToString(digest[:]) + "/steady.json"
	return u.String(), nil
}

type inboxClientKey struct {
	Version    int    `json:"version"`
	ClientID   string `json:"clientId"`
	PrivateKey string `json:"privateKey"`
}

func inboxClientKeyRecordName(clientID string) string {
	digest := sha256.Sum256([]byte(clientID))
	return "inbox-client-key-v1:" + hex.EncodeToString(digest[:])
}

func loadInboxClientKey(ctx context.Context, vault *authvault.Store, clientID string) (atcrypto.PrivateKey, string, error) {
	name := inboxClientKeyRecordName(clientID)
	encoded, err := vault.GetRecord(ctx, name)
	if errors.Is(err, authvault.ErrNotFound) {
		key, generationErr := atcrypto.GeneratePrivateKeyP256()
		if generationErr != nil {
			return nil, "", errors.New("Inbox client key generation failed")
		}
		created, _ := json.Marshal(inboxClientKey{Version: 1, ClientID: clientID, PrivateKey: key.Multibase()})
		err = vault.CreateRecord(ctx, name, created, time.Time{})
		clear(created)
		if err != nil && !errors.Is(err, authvault.ErrAlreadyExists) {
			return nil, "", errors.New("Inbox client key storage failed")
		}
		encoded, err = vault.GetRecord(ctx, name)
	}
	if err != nil {
		return nil, "", errors.New("Inbox client key is unavailable")
	}
	return parseInboxClientKey(encoded, clientID)
}

func parseInboxClientKey(encoded []byte, clientID string) (atcrypto.PrivateKey, string, error) {
	defer clear(encoded)
	if len(encoded) > 4096 {
		return nil, "", errors.New("Inbox client key is invalid")
	}
	var record inboxClientKey
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF || record.Version != 1 || record.ClientID != clientID {
		return nil, "", errors.New("Inbox client key is invalid")
	}
	key, err := atcrypto.ParsePrivateMultibase(record.PrivateKey)
	if err != nil {
		return nil, "", errors.New("Inbox client key is invalid")
	}
	if _, ok := key.(*atcrypto.PrivateKeyP256); !ok {
		return nil, "", errors.New("Inbox client key must use P-256")
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, "", errors.New("Inbox client public key is invalid")
	}
	kid := sha256.Sum256([]byte(public.Multibase()))
	return key, base64.RawURLEncoding.EncodeToString(kid[:]), nil
}
