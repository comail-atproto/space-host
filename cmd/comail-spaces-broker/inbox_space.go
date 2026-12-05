package main

import (
	"context"
	"errors"

	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func verifyInboxSpace(ctx context.Context, client *spaceprovision.Client, verify func(context.Context) error) error {
	err := verify(ctx)
	if !errors.Is(err, spaceprovision.ErrSpaceNotFound) {
		return err
	}
	if _, err := client.Ensure(ctx); err != nil {
		return err
	}
	return verify(ctx)
}
