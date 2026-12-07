package main

import (
	"log"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// Host suspend/resume, in the VM's host daemon (the host CLI side, as the
// spec asks: the runner container cannot see logind).
//
//   - logind: PrepareForSleep(true) -> pause the VM (holding a "delay"
//     inhibitor lock so the pause lands before the host sleeps), then release
//     the lock; PrepareForSleep(false) -> resume. The runner sets the guest
//     clock on every resume.
//   - fallback, no logind (or a missed signal): CLOCK_BOOTTIME keeps counting
//     during suspend, CLOCK_MONOTONIC does not. A jump in their difference
//     means the host slept: resume if we paused, and resync the clock.

type sleepState struct {
	mu          sync.Mutex
	pausedByUs  bool
	lastGap     time.Duration
	runDir      string
	inhibitFile *os.File
}

func clockGap() time.Duration {
	var b, m unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &b)
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &m)
	return time.Duration(b.Nano() - m.Nano())
}

func (h *hostd) sleepWatch() {
	s := &sleepState{runDir: h.runDir, lastGap: clockGap()}
	go s.logind(h.done)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-h.done:
			return
		case <-t.C:
		}
		g := clockGap()
		s.mu.Lock()
		jump := g - s.lastGap
		s.lastGap = g
		s.mu.Unlock()
		if jump > 2*time.Second {
			log.Printf("host was suspended for %s (boottime/monotonic gap)", jump.Round(time.Second))
			s.wake()
		}
	}
}

func (s *sleepState) beforeSleep() {
	r, err := control(s.runDir, "status", 3*time.Second)
	if err != nil || r.State != "Running" {
		return
	}
	if _, err := control(s.runDir, "pause", 5*time.Second); err != nil {
		log.Printf("pause before sleep: %v", err)
		return
	}
	s.mu.Lock()
	s.pausedByUs = true
	s.mu.Unlock()
	log.Printf("VM paused for host sleep")
}

// wake: resume what we paused (the runner then sets the guest clock), or
// just resync the clock. Idempotent: logind and the fallback may both fire.
func (s *sleepState) wake() {
	s.mu.Lock()
	ours := s.pausedByUs
	s.pausedByUs = false
	s.lastGap = clockGap()
	s.mu.Unlock()
	if ours {
		if _, err := control(s.runDir, "resume", 10*time.Second); err != nil {
			log.Printf("resume after sleep: %v", err)
		} else {
			log.Printf("VM resumed after host sleep, guest clock set")
		}
		return
	}
	if _, err := control(s.runDir, "sync-clock", 5*time.Second); err != nil {
		log.Printf("clock sync after sleep: %v", err)
	} else {
		log.Printf("guest clock set after host sleep")
	}
}

func (s *sleepState) logind(done <-chan struct{}) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		log.Printf("logind: no system bus (%v); suspend detection by clock gap only", err)
		return
	}
	defer conn.Close()
	mgr := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1")
	inhibit := func() {
		var fd dbus.UnixFD
		if err := mgr.Call("org.freedesktop.login1.Manager.Inhibit", 0, "sleep", "msbx", "pause the sandbox VM before sleep", "delay").Store(&fd); err != nil {
			log.Printf("logind: inhibitor lock: %v (the VM may be paused after the host froze)", err)
			return
		}
		s.mu.Lock()
		s.inhibitFile = os.NewFile(uintptr(fd), "logind-inhibit")
		s.mu.Unlock()
	}
	release := func() {
		s.mu.Lock()
		if s.inhibitFile != nil {
			s.inhibitFile.Close()
			s.inhibitFile = nil
		}
		s.mu.Unlock()
	}
	if err := conn.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.login1.Manager"), dbus.WithMatchMember("PrepareForSleep")); err != nil {
		log.Printf("logind: %v; suspend detection by clock gap only", err)
		return
	}
	ch := make(chan *dbus.Signal, 8)
	conn.Signal(ch)
	inhibit()
	defer release()
	log.Printf("logind: watching PrepareForSleep")
	for {
		select {
		case <-done:
			return
		case sig, ok := <-ch:
			if !ok {
				return
			}
			if sig.Name != "org.freedesktop.login1.Manager.PrepareForSleep" || len(sig.Body) != 1 {
				continue
			}
			if start, _ := sig.Body[0].(bool); start {
				s.beforeSleep()
				release() // let the host sleep now
			} else {
				s.wake()
				inhibit()
			}
		}
	}
}
