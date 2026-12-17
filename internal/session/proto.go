// Package session is the protocol between the host and the guest session
// agent (vsock port proto.PortSession), relayed unchanged by the runner.
//
// A connection carries frames: [type u8][length u32 big-endian][payload].
// The client's first frame is a Ctrl request; the agent answers with one Ctrl
// response. For "open" and "attach" the connection then streams: the client
// sends Stdin frames and Ctrl frames (resize, signal, eof, detach); the agent
// sends Stdout/Stderr frames and finally one Exit frame.
package session

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Frame types.
const (
	FrameCtrl   byte = 1 // JSON Request (client) or Response (agent)
	FrameStdin  byte = 2
	FrameStdout byte = 3
	FrameStderr byte = 4
	FrameExit   byte = 5 // JSON Exit
)

// MaxFrame bounds a frame's payload. Both sides reject larger frames.
const MaxFrame = 1 << 20

// Scrollback kept per session and replayed on attach.
const Scrollback = 64 << 10

// Ops.
const (
	OpOpen       = "open"        // start a session (argv, tty...) and stream it
	OpAttach     = "attach"      // stream an existing session (by ID or Name)
	OpList       = "list"        // list sessions
	OpDetach     = "detach"      // in-stream: this client leaves, session keeps running
	OpKick       = "kick"        // detach every client of a session (msbx detach)
	OpResize     = "resize"      // in-stream: window size
	OpSignal     = "signal"      // in-stream: signal the session's process group
	OpEOF        = "eof"         // in-stream: close the session's stdin (non-tty)
	OpPoweroff   = "poweroff"    // stop every process, sync, power off
	OpSetTime    = "settime"     // set the guest wall clock (resume, phase j)
	OpPorts      = "ports"       // list TCP sockets listening in the guest (read-only)
	OpDisks      = "disks"       // statfs of the guest's read-write disks
	OpTrim       = "trim"        // fstrim every read-write disk now
	OpCacheClean = "cache-clean" // empty cache-disk subdirectories (Subdirs; all if empty), then trim
	OpGrowFS     = "growfs"      // grow the ext4 on disk Name to its (resized) device
	OpReclaim    = "reclaim"     // drop the page cache and compact memory, so it goes back to the host
	// OpHomeSync: the host's home profile, a tar streamed as Stdin frames
	// after the agent's first OK (an empty frame ends it); the agent answers
	// again once it is installed.
	OpHomeSync = "home-sync"
	// OpClaudeExport: Claude Code session transcripts (projects/**.jsonl)
	// as a tar in Stdout frames, then an Exit frame.
	OpClaudeExport = "claude-export"
	// OpSSHInfo: whether the guest sshd runs, and its host key.
	OpSSHInfo = "ssh-info"
	// OpMount / OpUmount: an extra share hot-added to (removed from) the
	// running VM: virtiofs tag Name at Path (DESIGN.md §22).
	OpMount  = "mount"
	OpUmount = "umount"
)

// TrimResult: one filesystem trimmed.
type TrimResult struct {
	Name  string  `json:"name"`
	Bytes uint64  `json:"bytes"`
	Ms    float64 `json:"ms"`
	Error string  `json:"error,omitempty"`
}

// DiskUsage: guest view of one read-write filesystem.
type DiskUsage struct {
	Name  string `json:"name"`
	Path  string `json:"path,omitempty"`
	Size  uint64 `json:"size"`
	Used  uint64 `json:"used"`
	Avail uint64 `json:"avail"`
}

type Request struct {
	Op     string   `json:"op"`
	ID     string   `json:"id,omitempty"`
	Name   string   `json:"name,omitempty"`
	Argv   []string `json:"argv,omitempty"` // empty: the user's login shell
	Env    []string `json:"env,omitempty"`  // added to the guest's base env
	Cwd    string   `json:"cwd,omitempty"`
	TTY    bool     `json:"tty,omitempty"`
	Rows   uint16   `json:"rows,omitempty"`
	Cols   uint16   `json:"cols,omitempty"`
	Signal int      `json:"signal,omitempty"`
	// Replay: on attach, send the scrollback first (default true via
	// NoReplay=false).
	NoReplay bool `json:"no_replay,omitempty"`
	// UnixNanos for settime.
	UnixNanos int64 `json:"unix_nanos,omitempty"`
	// Subdirs for cache-clean.
	Subdirs []string `json:"subdirs,omitempty"`
	// Bytes: size of the upload that follows (home-sync).
	Bytes int64 `json:"bytes,omitempty"`
	// mount / umount: the share's path; ReadOnly (mount); Force: detach a
	// busy mount lazily (umount).
	Path     string `json:"path,omitempty"`
	ReadOnly bool   `json:"ro,omitempty"`
	Force    bool   `json:"force,omitempty"`
}

type Info struct {
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	Argv     []string `json:"argv"`
	PID      int      `json:"pid"`
	TTY      bool     `json:"tty"`
	Clients  int      `json:"clients"`
	Exited   bool     `json:"exited"`
	ExitCode int      `json:"exit_code"`
	Started  int64    `json:"started_unix"`
}

type Response struct {
	OK       bool         `json:"ok"`
	Error    string       `json:"error,omitempty"`
	ID       string       `json:"id,omitempty"`
	Sessions []Info       `json:"sessions,omitempty"`
	Ports    []Port       `json:"ports,omitempty"`
	Trim     []TrimResult `json:"trim,omitempty"`
	Disks    []DiskUsage  `json:"disks,omitempty"`
	Bytes    uint64       `json:"bytes,omitempty"` // cache-clean: freed; growfs: new size
	SSH      *SSHInfo     `json:"ssh,omitempty"`
	Reclaim  *Reclaim     `json:"reclaim,omitempty"`
}

// MemInfo: the guest's /proc/meminfo, in bytes.
type MemInfo struct {
	Total     int64 `json:"total"`
	Free      int64 `json:"free"`
	Available int64 `json:"available"`
	Cache     int64 `json:"cache"` // Buffers + Cached
}

// Reclaim: guest memory before and after a reclaim.
type Reclaim struct {
	Before MemInfo `json:"before"`
	After  MemInfo `json:"after"`
	Ms     float64 `json:"ms"`
}

// Port is a TCP socket listening in the guest.
type Port struct {
	Port    int    `json:"port"`
	Addr    string `json:"addr"` // listening address ("0.0.0.0", "127.0.0.1", "::")
	UID     int    `json:"uid"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
}

type Exit struct {
	Code int `json:"code"`
}

// Conn is a framed connection. Writes are serialised; reads are not (one
// reader goroutine per side).
type Conn struct {
	rw  io.ReadWriter
	wmu sync.Mutex
	hdr [5]byte
}

func NewConn(rw io.ReadWriter) *Conn { return &Conn{rw: rw} }

func (c *Conn) WriteFrame(t byte, p []byte) error {
	if len(p) > MaxFrame {
		return fmt.Errorf("frame too large: %d", len(p))
	}
	var hdr [5]byte
	hdr[0] = t
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(p)))
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, err := c.rw.Write(hdr[:]); err != nil {
		return err
	}
	if len(p) == 0 {
		return nil
	}
	_, err := c.rw.Write(p)
	return err
}

func (c *Conn) WriteJSON(t byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(t, b)
}

var ErrFrameTooLarge = errors.New("frame too large")

// ReadFrame returns the next frame. The payload is a fresh slice.
func (c *Conn) ReadFrame() (byte, []byte, error) {
	if _, err := io.ReadFull(c.rw, c.hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(c.hdr[1:])
	if n > MaxFrame {
		return 0, nil, ErrFrameTooLarge
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(c.rw, p); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return c.hdr[0], p, nil
}

// Ring is a bounded byte buffer keeping the most recent bytes.
type Ring struct {
	buf  []byte
	size int
}

func NewRing(size int) *Ring { return &Ring{size: size} }

func (r *Ring) Write(p []byte) {
	if len(p) >= r.size {
		r.buf = append(r.buf[:0], p[len(p)-r.size:]...)
		return
	}
	if over := len(r.buf) + len(p) - r.size; over > 0 {
		r.buf = append(r.buf[:0], r.buf[over:]...)
	}
	r.buf = append(r.buf, p...)
}

func (r *Ring) Bytes() []byte { return append([]byte(nil), r.buf...) }

// SSHInfo: the guest sshd (OpSSHInfo).
type SSHInfo struct {
	Running bool   `json:"running"`
	HostKey string `json:"host_key,omitempty"` // "ssh-ed25519 AAAA... comment"
	Error   string `json:"error,omitempty"`
}
