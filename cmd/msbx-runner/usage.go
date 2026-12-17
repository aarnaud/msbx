package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"msbx/internal/chapi"
	"msbx/internal/proto"
)

// usageWatch measures what one VM costs the host: every process of the
// runner's pid namespace (the container's, or host mode's own) belongs to
// this VM: cloud-hypervisor, virtiofsd, netd, the runner itself.
//
//   - CPU: utime+stime of those processes, as a rate over the last period
//     (sampled in the background, so `msbx ls` answers at once).
//   - Memory: the guest RAM the host really holds (cloud-hypervisor's resident
//     shared memory: the memfd, counted once although virtiofsd maps it too)
//     plus the private memory (RssAnon) of every process. Read on demand.
//   - Guest view: the balloon's statistics (free, available, page cache).
type usageWatch struct {
	chPID     int
	api       *chapi.Client
	memSize   int64 // configured guest RAM
	reporting bool  // balloon with free page reporting configured

	mu     sync.Mutex
	cpuPct float64
	cpuOK  bool
	prev   map[int]procTicks
	prevAt time.Time
	guest  *proto.GuestMem
}

type procTicks struct {
	start uint64 // starttime: tells a reused pid from the same process
	ticks uint64 // utime + stime
}

const (
	usageInterval = 2 * time.Second
	clkTck        = 100 // USER_HZ on every Linux the runner supports
)

func newUsageWatch(chPID int, api *chapi.Client, memSize int64, reporting bool) *usageWatch {
	return &usageWatch{chPID: chPID, api: api, memSize: memSize, reporting: reporting}
}

func (w *usageWatch) run(ctx context.Context) {
	t := time.NewTicker(usageInterval)
	defer t.Stop()
	for {
		w.sample(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *usageWatch) sample(ctx context.Context) {
	now := time.Now()
	cur := map[int]procTicks{}
	for _, pid := range procPIDs() {
		if t, ok := readTicks(pid); ok {
			cur[pid] = t
		}
	}
	var guest *proto.GuestMem
	if w.reporting {
		sctx, cancel := context.WithTimeout(ctx, time.Second)
		// Returns the cached statistics and asks the guest for fresh ones:
		// one period old at most.
		if st, err := w.api.BalloonStats(sctx); err == nil && st.LastUpdate > 0 {
			guest = &proto.GuestMem{
				Total: st.Stats.TotalMemory, Free: st.Stats.FreeMemory,
				Available: st.Stats.AvailableMemory, Cache: st.Stats.DiskCaches,
			}
		}
		cancel()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.prev != nil {
		var d uint64
		for pid, c := range cur {
			p, ok := w.prev[pid]
			switch {
			case ok && p.start == c.start && c.ticks >= p.ticks:
				d += c.ticks - p.ticks
			case !ok || p.start != c.start:
				d += c.ticks // started during the period
			}
		}
		if el := now.Sub(w.prevAt).Seconds(); el > 0 {
			w.cpuPct = float64(d) / clkTck / el * 100
			w.cpuOK = true
		}
	}
	w.prev, w.prevAt = cur, now
	w.guest = guest
}

// usage: the CPU rate of the last period, memory read now.
func (w *usageWatch) usage() *proto.Usage {
	if w == nil {
		return nil
	}
	u := &proto.Usage{MemSize: w.memSize, FreePageReporting: w.reporting}
	for _, pid := range procPIDs() {
		anon, shmem, ok := readRss(pid)
		if !ok {
			continue
		}
		u.MemBytes += anon
		if pid == w.chPID {
			u.GuestResident = shmem
			u.MemBytes += shmem
		}
	}
	w.mu.Lock()
	if w.cpuOK {
		pct := w.cpuPct
		u.CPUPct = &pct
	}
	if w.guest != nil {
		g := *w.guest
		u.Guest = &g
	}
	w.mu.Unlock()
	return u
}

func procPIDs() []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, pid)
		}
	}
	return out
}

// readTicks parses /proc/PID/stat; the command name may hold spaces and
// parentheses, so fields are counted after the last ')'.
func readTicks(pid int) (procTicks, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procTicks{}, false
	}
	return parseStat(b)
}

func parseStat(b []byte) (procTicks, bool) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return procTicks{}, false
	}
	f := strings.Fields(string(b[i+1:]))
	// f[0] is field 3 (state): utime 14, stime 15, starttime 22.
	if len(f) < 20 {
		return procTicks{}, false
	}
	ut, e1 := strconv.ParseUint(f[11], 10, 64)
	st, e2 := strconv.ParseUint(f[12], 10, 64)
	start, e3 := strconv.ParseUint(f[19], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return procTicks{}, false
	}
	return procTicks{start: start, ticks: ut + st}, true
}

// readRss returns RssAnon and RssShmem of /proc/PID/status, in bytes.
func readRss(pid int) (anon, shmem int64, ok bool) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	return parseRss(f)
}

func parseRss(f interface{ Read([]byte) (int, error) }) (anon, shmem int64, ok bool) {
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, found := strings.Cut(sc.Text(), ":")
		if !found || (k != "RssAnon" && k != "RssShmem") {
			continue
		}
		fs := strings.Fields(v) // "1234 kB"
		if len(fs) == 0 {
			continue
		}
		n, err := strconv.ParseInt(fs[0], 10, 64)
		if err != nil {
			continue
		}
		if k == "RssAnon" {
			anon, ok = n<<10, true
		} else {
			shmem = n << 10
		}
	}
	return anon, shmem, ok // kernel threads have no Rss lines
}
