package main

import (
	"context"

	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func verifyInboxSpace(ctx context.Context, client *spaceprovision.Client, verify func(context.Context) error) error {
	err := verify(ctx)
	if !spaceprovision.MayBeMissing(err) {
		return err
	}
	if _, err := client.Ensure(ctx); err != nil {
		return err
	}
	return verify(ctx)
}
