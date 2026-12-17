package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/session"
)

var reclaimMu sync.Mutex

// reclaimMemory frees what the guest keeps only as cache, so free page
// reporting can give it back to the host: write dirty pages out, drop the
// page cache, dentries and inodes (clean, re-read on demand), then compact
// memory, because only whole free 2 MiB blocks are reported to the host.
// Nothing a process holds is touched.
func reclaimMemory() (*session.Reclaim, error) {
	reclaimMu.Lock()
	defer reclaimMu.Unlock()
	t0 := time.Now()
	before, err := readMemInfo()
	if err != nil {
		return nil, err
	}
	unix.Sync()
	if err := os.WriteFile("/proc/sys/vm/drop_caches", []byte("3\n"), 0); err != nil {
		return nil, err
	}
	// Absent without CONFIG_COMPACTION: dropping the caches still helps.
	if err := os.WriteFile("/proc/sys/vm/compact_memory", []byte("1\n"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		logf("reclaim: compact_memory: %v", err)
	}
	after, err := readMemInfo()
	if err != nil {
		return nil, err
	}
	r := &session.Reclaim{Before: before, After: after, Ms: float64(time.Since(t0).Microseconds()) / 1000}
	logf("reclaim: cache %d -> %d MiB, free %d -> %d MiB (%.0f ms)", before.Cache>>20, after.Cache>>20, before.Free>>20, after.Free>>20, r.Ms)
	return r, nil
}

func readMemInfo() (session.MemInfo, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return session.MemInfo{}, err
	}
	defer f.Close()
	return parseMemInfo(f)
}

func parseMemInfo(r io.Reader) (session.MemInfo, error) {
	var m session.MemInfo
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fs := strings.Fields(v)
		if len(fs) == 0 {
			continue
		}
		n, err := strconv.ParseInt(fs[0], 10, 64)
		if err != nil {
			continue
		}
		n <<= 10 // kB
		switch k {
		case "MemTotal":
			m.Total = n
		case "MemFree":
			m.Free = n
		case "MemAvailable":
			m.Available = n
		case "Buffers", "Cached":
			m.Cache += n
		}
	}
	if m.Total == 0 {
		return m, errors.New("/proc/meminfo: no MemTotal")
	}
	return m, sc.Err()
}
