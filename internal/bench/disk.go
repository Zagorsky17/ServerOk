// Пакет bench — локальные бенчмарки: процессор (cpu.go), память (mem.go) и
// диск (disk.go). Общее правило пакета: измерять устройство, а не обвязку —
// всё, что можно подготовить заранее (буферы, случайные смещения), готовится
// до старта секундомера.
package bench

// disk.go — замер дисковой подсистемы.
//
// Последовательная запись повторяет методику bench.sh (`dd bs=512k
// conv=fdatasync`): пишем файл блоками по 512 КиБ и один раз сбрасываем на
// устройство. Три прогона и среднее — чтобы сгладить попадание в кэш
// хостовой машины. Дополнительно меряются 4K IOPS случайной записи.

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/shirou/gopsutil/v4/disk"

	"github.com/Zagorsky17/ServerOk/internal/report"
)

const (
	defaultBlock    = 512 << 10 // размер блока записи, как у dd в bench.sh
	defaultTestSize = 1 << 30   // 1 ГиБ — объём одного прогона по умолчанию
	reducedSize     = 256 << 20 // запасной объём, когда места мало
	minFreeSpace    = 512 << 20 // меньше этого — тест не запускаем вовсе
	randomFileSize  = 64 << 20  // область, по которой бьёт случайная запись
	randomBlock     = 4096      // размер блока случайной записи
	randomWrites    = 1500      // сколько таких записей выполняем
)

// Disk оставляет резерв minFreeSpace и сохраняет результаты завершённых прогонов.
func Disk(ctx context.Context, path string, size uint64, runs int, status func(string, ...any)) (*report.DiskIO, error) {
	if path == "" {
		path = defaultDiskPath()
	}
	if runs <= 0 {
		runs = 3
	}
	if size == 0 {
		size = defaultTestSize
	}

	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	res := &report.DiskIO{Path: absolute, BlockSize: defaultBlock, TestSize: size, Sync: "fsync per run, every 32 random writes"}
	check := func(bytes uint64, reduce bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		u, err := disk.UsageWithContext(ctx, absolute)
		if err != nil {
			return fmt.Errorf("check free space: %w", err)
		}
		res.Filesystem = u.Fstype
		if res.Filesystem == "" {
			res.Filesystem = "unknown"
		}
		if !fitsDisk(u.Free, bytes) {
			if reduce && bytes > reducedSize && fitsDisk(u.Free, reducedSize) {
				res.TestSize = reducedSize
				res.ReducedSize = true
				return nil
			}
			return fmt.Errorf("insufficient free space on %s (%s available)", absolute, report.HumanBytes(u.Free))
		}
		return nil
	}
	buf := make([]byte, defaultBlock)
	for i := 0; i < runs; i++ {
		if err := check(res.TestSize, i == 0); err != nil {
			return res, err
		}
		status("disk: sequential write run %d/%d (%s)", i+1, runs, report.HumanBytes(res.TestSize))
		mbs, err := sequentialWrite(ctx, absolute, buf, res.TestSize)
		if err != nil {
			return res, err
		}
		res.Runs = append(res.Runs, mbs)
		res.Average += (mbs - res.Average) / float64(i+1)
		res.Median = median(res.Runs)
		res.Spread = slices.Max(res.Runs) - slices.Min(res.Runs)
	}
	status("disk: 4K random write")
	if err = check(randomFileSize, false); err == nil {
		res.RandWrIOPS, err = randomWrite(ctx, absolute)
	}
	if err != nil {
		return res, fmt.Errorf("random write: %w", err)
	}
	return res, nil
}

func fitsDisk(free, size uint64) bool {
	return free >= minFreeSpace && size <= free-minFreeSpace
}

func median(values []float64) float64 {
	v := slices.Clone(values)
	slices.Sort(v)
	return (v[len(v)/2] + v[(len(v)-1)/2]) / 2
}

func removeTemp(f *os.File) error {
	return errors.Join(f.Close(), os.Remove(f.Name()))
}

func sequentialWrite(ctx context.Context, dir string, block []byte, total uint64) (speed float64, err error) {
	f, err := os.CreateTemp(dir, ".serverok-io-*")
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, removeTemp(f)) }()
	return writeBlocks(ctx, f, block, total)
}

func writeBlocks(ctx context.Context, f *os.File, block []byte, total uint64) (float64, error) {
	var elapsed time.Duration
	for written := uint64(0); written < total; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		b := block[:min(total-written, uint64(len(block)))]
		crand.Read(b)
		start := time.Now()
		n, err := f.Write(b)
		elapsed += time.Since(start)
		if err != nil {
			return 0, err
		}
		written += uint64(n)
	}
	start := time.Now()
	if err := f.Sync(); err != nil {
		return 0, err
	}
	elapsed += time.Since(start)
	if elapsed <= 0 {
		return 0, fmt.Errorf("timer resolution too low")
	}
	return float64(total) / (1 << 20) / elapsed.Seconds(), nil
}

func randomWrite(ctx context.Context, dir string) (iops float64, err error) {
	f, err := os.CreateTemp(dir, ".serverok-rnd-*")
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, removeTemp(f)) }()
	if err := f.Truncate(randomFileSize); err != nil {
		return 0, err
	}
	data := make([]byte, randomBlock*randomWrites)
	crand.Read(data)
	offsets := make([]int64, randomWrites)
	for i := range offsets {
		offsets[i] = int64(rand.IntN(randomFileSize/randomBlock)) * randomBlock
	}
	start := time.Now()
	for i, off := range offsets {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if _, err := f.WriteAt(data[i*randomBlock:(i+1)*randomBlock], off); err != nil {
			return 0, err
		}
		if i%32 == 31 || i == len(offsets)-1 {
			if err := f.Sync(); err != nil {
				return 0, err
			}
		}
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		return 0, fmt.Errorf("timer resolution too low")
	}
	return float64(randomWrites) / elapsed, nil
}

// defaultDiskPath выбирает каталог для теста: текущий, если в него можно
// писать (это ожидаемое поведение — тест меряет тот раздел, где работает
// пользователь), иначе — системный временный каталог. Проверка делается
// созданием и удалением пробного файла.
func defaultDiskPath() string {
	wd, err := os.Getwd()
	if err != nil {
		return os.TempDir()
	}
	probe, err := os.CreateTemp(wd, ".serverok-probe-*")
	if err != nil {
		return os.TempDir()
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return filepath.Clean(wd)
}
