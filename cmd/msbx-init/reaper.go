package main

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// reaper is the only caller of wait4 in the init. PID 1 inherits every
// orphan, so it must reap everything; processes the init started itself get
// their status through the channel returned by spawn.
type reaper struct {
	mu      sync.Mutex
	waiters map[int]chan unix.WaitStatus
}

var reap = &reaper{waiters: map[int]chan unix.WaitStatus{}}

// spawn forks/execs and registers the child under the same lock the reaper
// takes to dispatch, so a child exiting immediately is never missed.
func (r *reaper) spawn(path string, argv []string, attr *syscall.ProcAttr) (int, <-chan unix.WaitStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pid, err := syscall.ForkExec(path, argv, attr)
	if err != nil {
		return 0, nil, err
	}
	ch := make(chan unix.WaitStatus, 1)
	r.waiters[pid] = ch
	return pid, ch, nil
}

// run reaps on every SIGCHLD (and every second as a safety net). Never returns.
func (r *reaper) run() {
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, unix.SIGCHLD)
	tick := time.NewTicker(time.Second)
	for {
		for {
			var ws unix.WaitStatus
			pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil || pid <= 0 {
				break
			}
			r.mu.Lock()
			if ch, ok := r.waiters[pid]; ok {
				ch <- ws
				delete(r.waiters, pid)
			}
			r.mu.Unlock()
		}
		select {
		case <-sigs:
		case <-tick.C:
		}
	}
}

// exitCode converts a wait status to a shell-style exit code.
func exitCode(ws unix.WaitStatus) int {
	switch {
	case ws.Exited():
		return ws.ExitStatus()
	case ws.Signaled():
		return 128 + int(ws.Signal())
	}
	return -1
}
