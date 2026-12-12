//go:build !capacity

package mailboxstate

import "context"

func capacityReduction(context.Context) {}
func capacityReductionSeal()            {}
