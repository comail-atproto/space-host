// Package messageread carries optional timing observations for message reads.
package messageread

import (
	"context"
	"time"
)

type Step string

const (
	Origin      Step = "origin_check"
	Credential  Step = "credential_acquisition"
	CommitFirst Step = "commit_first"
	State       Step = "mailbox_state"
	Blob        Step = "blob_fetch"
	CommitLast  Step = "commit_last"
	Validation  Step = "byte_validation"
	WorkerWait  Step = "sdk_worker_wait"
)

type observerKey struct{}
type workerKey struct{}

func WithObserver(ctx context.Context, observe func(Step, time.Duration)) context.Context {
	return context.WithValue(ctx, observerKey{}, observe)
}

func Start(ctx context.Context, step Step) func() {
	observe, ok := ctx.Value(observerKey{}).(func(Step, time.Duration))
	if !ok || observe == nil {
		return func() {}
	}
	start := time.Now()
	return func() { observe(step, time.Since(start)) }
}

func WithWorkerWait(ctx context.Context) context.Context {
	return context.WithValue(ctx, workerKey{}, true)
}
func StartWorkerWait(ctx context.Context) func() {
	if ctx.Value(workerKey{}) != true {
		return func() {}
	}
	return Start(ctx, WorkerWait)
}
