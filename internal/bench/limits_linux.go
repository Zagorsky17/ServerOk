//go:build linux

package bench

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func limitedMemory(available uint64) uint64 {
	data, _ := os.ReadFile("/proc/self/cgroup")
	return memoryLimit("/sys/fs/cgroup", available, string(data))
}

func memoryLimit(root string, available uint64, data string) uint64 {
	for _, line := range strings.Split(data, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		base, limit, used := root, "memory.max", "memory.current"
		if parts[1] != "" {
			if !strings.Contains(","+parts[1]+",", ",memory,") {
				continue
			}
			base, limit, used = filepath.Join(root, "memory"), "memory.limit_in_bytes", "memory.usage_in_bytes"
		}
		for dir := filepath.Join(base, filepath.Clean("/"+parts[2])); ; dir = filepath.Dir(dir) {
			raw, err := os.ReadFile(filepath.Join(dir, limit))
			if err != nil && !os.IsNotExist(err) {
				return 0
			}
			if err == nil && strings.TrimSpace(string(raw)) != "max" {
				cap, e := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
				val, _ := os.ReadFile(filepath.Join(dir, used))
				current, u := strconv.ParseUint(strings.TrimSpace(string(val)), 10, 64)
				if e != nil || u != nil || cap <= current {
					return 0
				}
				available = min(available, cap-current)
			}
			if dir == base {
				break
			}
		}
	}
	return available
}
