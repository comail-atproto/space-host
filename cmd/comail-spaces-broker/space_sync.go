package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/comail-atproto/space-host/internal/spacesync"
	"github.com/prometheus/client_golang/prometheus"
)

// The sync service is optional and set through the environment. The JSON config
// rejects unknown fields, so a new field there would stop an older release.
const (
	spaceSyncURL        = "COMAIL_SPACES_SYNC_URL"
	spaceSyncSecretFile = "COMAIL_SPACES_SYNC_SECRET_FILE"
	spaceSyncDIDs       = "COMAIL_SPACES_SYNC_DIDS"
)

// startSpaceSync adds the Inbox change poll to root when a sync service is set.
// The poll waits up to 25 seconds, so it stays out of the request duration metrics.
func startSpaceSync(ctx context.Context, root, authority http.Handler, authorityToken string, metrics prometheus.Registerer) (http.Handler, error) {
	address, secretFile := os.Getenv(spaceSyncURL), os.Getenv(spaceSyncSecretFile)
	if address == "" && secretFile == "" {
		return root, nil
	}
	mailboxes, ok := authority.(spacesync.Mailboxes)
	if !ok {
		return nil, errors.New("Spaces sync requires the mailbox authority")
	}
	secret, err := readOwnerSecret(secretFile)
	if err != nil {
		return nil, fmt.Errorf("read Spaces sync secret: %w", err)
	}
	if secret == authorityToken {
		return nil, errors.New("Spaces sync secret must be distinct from the authority bearer")
	}
	members, err := spacesync.ParseMembers(os.Getenv(spaceSyncDIDs))
	if err != nil {
		return nil, err
	}
	feed := spacesync.NewFeed()
	stream, err := spacesync.New(address, secret, members, mailboxes, feed, metrics)
	if err != nil {
		return nil, err
	}
	go stream.Run(ctx)
	mux := http.NewServeMux()
	mux.Handle(spacesync.ChangesPath, spacesync.NewHandler(ctx, authorityToken, feed))
	mux.Handle("/", root)
	return mux, nil
}
