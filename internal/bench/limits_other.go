//go:build !linux

package bench

func limitedMemory(available uint64) uint64 { return available }
