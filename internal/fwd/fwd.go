// Package fwd holds what the host side and the guest agent share for port
// forwarding (host -> guest TCP), plus small helpers.
//
// A forwarded connection is an independent vsock stream to the guest agent
// (proto.PortForward). The host writes one header line (JSON Header + "\n");
// the agent answers "OK\n" or "ERR <reason>\n" and then relays raw bytes in
// both directions with half-close. Nothing is parsed or rewritten after the
// header: what comes back from the guest is untrusted and passed through.
package fwd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// MaxHeader bounds the header line.
const MaxHeader = 512

type Header struct {
	Port int    `json:"port"`
	Addr string `json:"addr,omitempty"` // guest address to connect to; default 127.0.0.1
}

// Validate restricts the guest target to loopback: forwards reach services
// listening inside the VM, never other hosts through it.
func (h Header) Validate() error {
	if h.Port < 1 || h.Port > 65535 {
		return fmt.Errorf("port %d out of range", h.Port)
	}
	if h.Addr == "" {
		return nil
	}
	ip := net.ParseIP(h.Addr)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("guest address %q is not a loopback address", h.Addr)
	}
	return nil
}

func (h Header) Target() string {
	addr := h.Addr
	if addr == "" {
		addr = "127.0.0.1"
	}
	return net.JoinHostPort(addr, fmt.Sprint(h.Port))
}

// ReadHeader reads one bounded header line.
func ReadHeader(r *bufio.Reader) (Header, error) {
	var h Header
	line, err := readLine(r, MaxHeader)
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(line, &h); err != nil {
		return h, errors.New("bad header")
	}
	return h, h.Validate()
}

// ReadReply reads the agent's "OK" / "ERR ..." line.
func ReadReply(r *bufio.Reader) error {
	line, err := readLine(r, MaxHeader)
	if err != nil {
		return err
	}
	s := strings.TrimSpace(string(line))
	if s == "OK" {
		return nil
	}
	return errors.New(strings.TrimPrefix(s, "ERR "))
}

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == '\n' {
			return out, nil
		}
		if len(out) >= max {
			return nil, errors.New("header too long")
		}
		out = append(out, b)
	}
}

// HalfCloser is a connection whose write side can be closed alone.
type HalfCloser interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// Relay copies both ways and propagates EOF with CloseWrite. a may have
// buffered bytes in ar (read past the header). Returns bytes a->b, b->a.
func Relay(a HalfCloser, ar io.Reader, b HalfCloser, br io.Reader) (int64, int64) {
	var up, down int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		up, _ = io.Copy(b, ar)
		_ = b.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		down, _ = io.Copy(a, br)
		_ = a.CloseWrite()
	}()
	wg.Wait()
	return up, down
}

// Limiter is a token bucket for new connections plus a cap on concurrent
// streams. Zero values disable the respective check.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	tokens  float64
	last    time.Time
	maxConc int
	conc    int
}

func NewLimiter(ratePerSec, burst float64, maxConcurrent int) *Limiter {
	return &Limiter{rate: ratePerSec, burst: burst, tokens: burst, last: time.Now(), maxConc: maxConcurrent}
}

// Acquire admits a new stream or says why not. Call Release when it ends.
func (l *Limiter) Acquire() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxConc > 0 && l.conc >= l.maxConc {
		return fmt.Errorf("too many concurrent streams (%d)", l.maxConc)
	}
	if l.rate > 0 {
		now := time.Now()
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
		if l.tokens < 1 {
			return errors.New("connection rate limit")
		}
		l.tokens--
	}
	l.conc++
	return nil
}

func (l *Limiter) Release() {
	l.mu.Lock()
	if l.conc > 0 {
		l.conc--
	}
	l.mu.Unlock()
}

// Spec is one forward as the user asked for it.
type Spec struct {
	HostPort  int    `json:"host_port,omitempty"`
	GuestPort int    `json:"guest_port"`
	Bind      string `json:"bind,omitempty"` // host address; default 127.0.0.1
	Unix      string `json:"unix,omitempty"` // Unix socket path instead of TCP
}

// ParseSpec accepts "3000" or "8080:3000".
func ParseSpec(s string) (Spec, error) {
	var sp Spec
	hp, gp, two := strings.Cut(strings.TrimSpace(s), ":")
	if two && hp == "" {
		return sp, fmt.Errorf("forward %q: empty host port", s)
	}
	if !two {
		gp, hp = hp, ""
	}
	g, err := parsePort(gp)
	if err != nil {
		return sp, fmt.Errorf("forward %q: %w", s, err)
	}
	sp.GuestPort = g
	if hp != "" {
		h, err := parsePort(hp)
		if err != nil {
			return sp, fmt.Errorf("forward %q: %w", s, err)
		}
		sp.HostPort = h
	} else {
		sp.HostPort = g
	}
	return sp, nil
}

func parsePort(s string) (int, error) {
	var p int
	if _, err := fmt.Sscanf(s, "%d", &p); err != nil || fmt.Sprint(p) != s || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

// IsLoopbackBind reports whether a bind address only accepts local clients.
func IsLoopbackBind(addr string) bool {
	if addr == "" || addr == "localhost" {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}
