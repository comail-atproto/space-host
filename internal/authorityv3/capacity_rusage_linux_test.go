//go:build capacity && linux

package authorityv3

func capacityRSSBytes(value int64) int64 { return value * 1024 }
