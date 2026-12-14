//go:build !linux

package bench

func limitedMemory(available uint64) uint64 { return available }

func cpuQuota() float64  { return 0 }
func cacheBytes() uint64 { return 0 }
