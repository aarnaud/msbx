package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Event is one structured network log entry (allowed or denied). Denials are
// also kept in memory for `msbxctl denied` (phase g).
type Event struct {
	Time     time.Time `json:"time"`
	Action   string    `json:"action"` // allow, deny
	Kind     string    `json:"kind"`   // tls, http, tcp, dns, udp, icmp, ipv6, other
	Name     string    `json:"name,omitempty"`
	Addr     string    `json:"addr,omitempty"`
	Port     int       `json:"port,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Rule     string    `json:"rule,omitempty"`
	BytesOut int64     `json:"bytes_out,omitempty"`
	BytesIn  int64     `json:"bytes_in,omitempty"`
	DurMs    int64     `json:"duration_ms,omitempty"`
}

type eventLog struct {
	mu      sync.Mutex
	f       *os.File
	denied  []Event // ring
	next    int
	full    bool
	lastErr time.Time
	errN    int
}

const deniedKeep = 2000

func newEventLog(path string) (*eventLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	return &eventLog{f: f, denied: make([]Event, deniedKeep)}, nil
}

func (l *eventLog) add(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	b, _ := json.Marshal(e)
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.f.Write(append(b, '\n'))
	if e.Action != "deny" {
		return
	}
	l.denied[l.next] = e
	l.next = (l.next + 1) % deniedKeep
	if l.next == 0 {
		l.full = true
	}
	// Denials also go to the runner's stderr (docker logs), at most 20/s.
	now := time.Now()
	if now.Sub(l.lastErr) > time.Second {
		l.lastErr, l.errN = now, 0
	}
	if l.errN++; l.errN <= 20 {
		fmt.Fprintf(os.Stderr, "msbx-netd: denied %s\n", b)
	}
}

// Denied returns denials newer than since, oldest first.
func (l *eventLog) Denied(since time.Time) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event
	n := l.next
	if l.full {
		n = deniedKeep
	}
	start := 0
	if l.full {
		start = l.next
	}
	for i := 0; i < n; i++ {
		e := l.denied[(start+i)%deniedKeep]
		if e.Time.After(since) {
			out = append(out, e)
		}
	}
	return out
}
