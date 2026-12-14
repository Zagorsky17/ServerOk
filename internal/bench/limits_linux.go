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

func cpuQuota() float64 {
	b, _ := os.ReadFile("/proc/self/cgroup")
	return readQuota("/sys/fs/cgroup", string(b))
}

func readQuota(root, data string) float64 {
	var quota float64
	for _, line := range strings.Split(data, "\n") {
		p := strings.SplitN(line, ":", 3)
		if len(p) != 3 {
			continue
		}
		base := root
		if p[1] != "" {
			if !strings.Contains(","+p[1]+",", ",cpu,") {
				continue
			}
			base = filepath.Join(root, "cpu")
			if _, err := os.Stat(base); err != nil {
				base = filepath.Join(root, "cpu,cpuacct")
			}
		}
		for dir := filepath.Join(base, filepath.Clean("/"+p[2])); ; dir = filepath.Dir(dir) {
			read := func(name string) string {
				b, _ := os.ReadFile(filepath.Join(dir, name))
				return strings.TrimSpace(string(b))
			}
			val := read("cpu.max")
			if p[1] != "" {
				val = read("cpu.cfs_quota_us") + " " + read("cpu.cfs_period_us")
			}
			if fields := strings.Fields(val); len(fields) == 2 {
				q, _ := strconv.ParseInt(fields[0], 10, 64)
				period, _ := strconv.ParseInt(fields[1], 10, 64)
				if q > 0 && period > 0 {
					v := float64(q) / float64(period)
					if quota == 0 || v < quota {
						quota = v
					}
				}
			}
			if dir == base {
				break
			}
		}
	}
	return quota
}

func cacheBytes() uint64 {
	files, _ := filepath.Glob("/sys/devices/system/cpu/cpu0/cache/index*/size")
	var size uint64
	for _, f := range files {
		b, _ := os.ReadFile(f)
		n, _ := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(string(b)), "K"), 10, 64)
		size = max(size, n<<10)
	}
	return size
}
