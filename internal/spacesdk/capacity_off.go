//go:build !capacity

package spacesdk

import (
	"context"
	"os"
)

type capacityObservation struct{}

func capacityAcquire(context.Context) capacityObservation { return capacityObservation{} }
func (capacityObservation) acquired()                     {}
func (capacityObservation) finish(*sdkWorker)             {}
func capacityRelease(*sdkWorker)                          {}
func capacityWorkerReaped(*sdkWorker, *os.ProcessState)   {}

func capacityReusedCall(context.Context)      {}
func capacitySDKCall(context.Context, []byte) {}
