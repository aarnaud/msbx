package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"msbx/internal/client"
	"msbx/internal/fwd"
	"msbx/internal/gitguard"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// The host daemon (`msbx __hostd`) holds a VM's host-side listeners: port
// forwards now, suspend/resume handling in phase (j). One per VM, detached
// (setsid), controlled through hostd.sock in a host-only directory that is
// never mounted into the runner: nothing reachable from the guest, not even
// a compromised virtiofsd, can create, change or remove a host listener.

const (
	hostdSocket = "hostd.sock"
	// Per-forward protection of the vsock path and the guest agent: bounds a
	// connection flood (e.g. a browser or a scanner hammering the port)
	// without getting in the way of normal use (1000 back-to-back requests
	// and 100 concurrent ones pass; test/forward.sh). The guest agent also
	// caps all forwarded streams together (512).
	fwdRate       = 1000 // new connections per second
	fwdBurst      = 1000 // burst
	fwdConcurrent = 256  // concurrent streams
)

type hostdRequest struct {
	Op       string    `json:"op"` // add, rm, ls, auto, shutdown
	Spec     fwd.Spec  `json:"spec,omitempty"`
	AutoPort bool      `json:"auto_port,omitempty"`
	Auto     []portRng `json:"auto,omitempty"`
	Quiet    bool      `json:"quiet,omitempty"` // add: already-existing forward is not an error
	// identity-set: the VM's identity state (hostd_identity.go).
	Identity *identityState `json:"identity,omitempty"`
	// guard-*: the git guard (gitguard.go).
	Guard *guardReq `json:"guard,omitempty"`
}

type hostdResponse struct {
	OK       bool               `json:"ok"`
	Error    string             `json:"error,omitempty"`
	Forward  *forwardInfo       `json:"forward,omitempty"`
	Forwards []forwardInfo      `json:"forwards,omitempty"`
	Findings []gitguard.Finding `json:"findings,omitempty"`
}

type forwardInfo struct {
	fwd.Spec
	Listen   string `json:"listen"` // actual listen address
	Auto     bool   `json:"auto,omitempty"`
	Active   int64  `json:"active"`
	Total    int64  `json:"total"`
	Rejected int64  `json:"rejected"`
	BytesUp  int64  `json:"bytes_up"`
	BytesDn  int64  `json:"bytes_down"`
}

type portRng struct{ Lo, Hi int }

// hostDir is the host-only state directory of VM id. MSBX_HOST_DIR
// overrides the base.
func hostDir(id string) (string, error) {
	base := os.Getenv("MSBX_HOST_DIR")
	if base == "" {
		if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
			base = filepath.Join(x, "msbx-host")
		} else {
			base = filepath.Join(os.TempDir(), fmt.Sprintf("msbx-host-%d", os.Getuid()))
		}
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	// In a shared /tmp the directory could be pre-created by someone else:
	// insist on ownership and mode.
	var st syscall.Stat_t
	if err := syscall.Lstat(base, &st); err != nil {
		return "", err
	}
	if int(st.Uid) != os.Getuid() || st.Mode&0o077 != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return "", fmt.Errorf("%s must be a directory owned by you with mode 0700", base)
	}
	d := filepath.Join(base, id)
	return d, os.MkdirAll(d, 0o700)
}

// hostdCall sends one request to the VM's host daemon.
func hostdCall(dir string, req hostdRequest) (*hostdResponse, error) {
	c, err := net.DialTimeout("unix", filepath.Join(dir, hostdSocket), 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp hostdResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

// ensureHostd starts the VM's host daemon if it is not running.
func ensureHostd(id, runDir string) (string, error) {
	dir, err := hostDir(id)
	if err != nil {
		return "", err
	}
	if _, err := hostdCall(dir, hostdRequest{Op: "ls"}); err == nil {
		return dir, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	logf, err := os.OpenFile(filepath.Join(dir, "hostd.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return "", err
	}
	defer logf.Close()
	devnull, _ := os.Open(os.DevNull)
	defer devnull.Close()
	cmd := exec.Command(self, "__hostd", "--dir", dir, "--run-dir", runDir)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // survives the terminal
	if err := cmd.Start(); err != nil {
		return "", err
	}
	_ = cmd.Process.Release()
	for i := 0; i < 200; i++ {
		if _, err := hostdCall(dir, hostdRequest{Op: "ls"}); err == nil {
			return dir, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return "", fmt.Errorf("host daemon did not start (see %s)", filepath.Join(dir, "hostd.log"))
}

// stopHostd shuts the VM's host daemon down (forwards are removed on stop/rm).
func stopHostd(id string) {
	dir, err := hostDir(id)
	if err != nil {
		return
	}
	_, _ = hostdCall(dir, hostdRequest{Op: "shutdown"})
	_ = os.RemoveAll(dir)
}

// ---- the daemon ----

type hostd struct {
	dir, runDir string
	mu          sync.Mutex
	fwds        map[string]*forward
	auto        []portRng
	done        chan struct{}
	id          *idService // workload identity (hostd_identity.go)
	// The git guard (gitguard.go), under gmu: checks take seconds.
	gmu       sync.Mutex
	guard     *gitguard.State
	guardFile string
}

type forward struct {
	info  forwardInfo
	ln    net.Listener
	lim   *fwd.Limiter
	runDr string
}

func runHostd(args []string) error {
	fs := flag.NewFlagSet("__hostd", flag.ExitOnError)
	dir := fs.String("dir", "", "host-only state dir")
	runDir := fs.String("run-dir", "", "VM run dir (forward.sock)")
	_ = fs.Parse(args)
	if *dir == "" || *runDir == "" {
		return errors.New("--dir and --run-dir are required")
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	sock := filepath.Join(*dir, hostdSocket)
	_ = os.Remove(sock)
	old := syscall.Umask(0o077)
	ln, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	h := &hostd{dir: *dir, runDir: *runDir, fwds: map[string]*forward{}, done: make(chan struct{})}
	log.Printf("hostd started for %s", *runDir)
	go func() {
		<-h.done
		ln.Close()
	}()
	go h.watch()
	go h.guardLoop()
	go h.sleepWatch()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-h.done:
				h.closeAll()
				log.Printf("hostd stopped")
				return nil
			default:
				continue
			}
		}
		go h.serve(c)
	}
}

func (h *hostd) serve(c net.Conn) {
	defer c.Close()
	// Belt and braces: the socket is 0600 in a 0700 dir; also check the peer.
	if uc, ok := c.(*net.UnixConn); ok {
		if rc, err := uc.SyscallConn(); err == nil {
			var cred *syscall.Ucred
			_ = rc.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
			if cred == nil || int(cred.Uid) != os.Getuid() {
				return
			}
		}
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReaderSize(c, 4096).ReadBytes('\n')
	if err != nil {
		return
	}
	var req hostdRequest
	var resp hostdResponse
	if json.Unmarshal(line, &req) != nil {
		resp.Error = "bad request"
	} else {
		switch req.Op {
		case "add":
			fi, err := h.add(req.Spec, req.AutoPort, false)
			if err != nil && !(req.Quiet && errors.Is(err, errExists)) {
				resp.Error = err.Error()
			} else {
				resp.OK, resp.Forward = true, fi
			}
		case "rm":
			if err := h.rm(req.Spec); err != nil {
				resp.Error = err.Error()
			} else {
				resp.OK = true
			}
		case "ls":
			resp.OK, resp.Forwards = true, h.ls()
		case "auto":
			h.mu.Lock()
			h.auto = req.Auto
			h.mu.Unlock()
			resp.OK = true
		case "identity-set":
			if err := h.identitySet(req.Identity); err != nil {
				resp.Error = err.Error()
			} else {
				resp.OK = true
			}
		case "guard-init", "guard-off", "guard-add", "guard-rm", "guard-unseen", "guard-check", "guard-restore":
			if r, err := h.guardOp(req); err != nil {
				resp.Error = err.Error()
			} else {
				resp = *r
			}
		case "identity-clear":
			h.identityClear()
			resp.OK = true
		case "shutdown":
			h.gmu.Lock() // a guard check in progress ends first (it saves)
			h.gmu.Unlock()
			resp.OK = true
			b, _ := json.Marshal(resp)
			_, _ = c.Write(append(b, '\n'))
			h.stop()
			return
		default:
			resp.Error = "unknown op"
		}
	}
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

var errExists = errors.New("already forwarded")

func key(s fwd.Spec) string {
	if s.Unix != "" {
		return "unix:" + s.Unix
	}
	return fmt.Sprintf("tcp:%s:%d", s.Bind, s.HostPort)
}

func (h *hostd) add(s fwd.Spec, autoPort, auto bool) (*forwardInfo, error) {
	if s.GuestPort < 1 || s.GuestPort > 65535 {
		return nil, fmt.Errorf("invalid guest port %d", s.GuestPort)
	}
	if s.Bind == "" {
		s.Bind = "127.0.0.1"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if f, ok := h.fwds[key(s)]; ok {
		fi := f.info
		return &fi, fmt.Errorf("%s: %w to guest :%d", f.info.Listen, errExists, f.info.GuestPort)
	}
	var ln net.Listener
	var err error
	if s.Unix != "" {
		ln, err = listenUnix0600(s.Unix)
	} else {
		ln, err = net.Listen("tcp", net.JoinHostPort(s.Bind, strconv.Itoa(s.HostPort)))
		if err != nil && autoPort && errors.Is(err, syscall.EADDRINUSE) {
			ln, err = net.Listen("tcp", net.JoinHostPort(s.Bind, "0"))
		}
		if err != nil && errors.Is(err, syscall.EADDRINUSE) {
			err = fmt.Errorf("host port %d is in use%s (choose another with %d:%d, or use --auto-port)",
				s.HostPort, portHolder(s.HostPort), s.HostPort+1, s.GuestPort)
		}
	}
	if err != nil {
		return nil, err
	}
	if s.Unix == "" {
		s.HostPort = ln.Addr().(*net.TCPAddr).Port
	}
	f := &forward{ln: ln, lim: fwd.NewLimiter(fwdRate, fwdBurst, fwdConcurrent), runDr: h.runDir}
	f.info = forwardInfo{Spec: s, Listen: ln.Addr().String(), Auto: auto}
	h.fwds[key(s)] = f
	go f.serve()
	log.Printf("forward %s -> guest :%d", f.info.Listen, s.GuestPort)
	fi := f.info
	return &fi, nil
}

func listenUnix0600(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("--unix needs an absolute path")
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		_ = os.Remove(path) // stale socket from an earlier forward
	}
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	return ln, os.Chmod(path, 0o600)
}

func (h *hostd) rm(s fwd.Spec) error {
	if s.Bind == "" {
		s.Bind = "127.0.0.1"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := key(s)
	f, ok := h.fwds[k]
	if !ok && s.Unix == "" {
		// Accept "rm 3000" whatever the bind address.
		for kk, ff := range h.fwds {
			if ff.info.Unix == "" && ff.info.HostPort == s.HostPort {
				k, f, ok = kk, ff, true
				break
			}
		}
	}
	if !ok {
		return errors.New("no such forward")
	}
	f.ln.Close()
	delete(h.fwds, k)
	log.Printf("forward %s removed", f.info.Listen)
	return nil
}

func (h *hostd) ls() []forwardInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]forwardInfo, 0, len(h.fwds))
	for _, f := range h.fwds {
		fi := f.info
		fi.Active = atomic.LoadInt64(&f.info.Active)
		fi.Total = atomic.LoadInt64(&f.info.Total)
		fi.Rejected = atomic.LoadInt64(&f.info.Rejected)
		fi.BytesUp = atomic.LoadInt64(&f.info.BytesUp)
		fi.BytesDn = atomic.LoadInt64(&f.info.BytesDn)
		out = append(out, fi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Listen < out[j].Listen })
	return out
}

func (h *hostd) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, f := range h.fwds {
		f.ln.Close()
		if f.info.Unix != "" {
			_ = os.Remove(f.info.Unix)
		}
		delete(h.fwds, k)
	}
}

func (h *hostd) stop() {
	select {
	case <-h.done:
	default:
		close(h.done)
	}
}

// watch exits the daemon once the VM's run dir is gone (msbx stop/rm removed
// it), and runs auto-forwarding for configured port ranges.
func (h *hostd) watch() {
	gone := 0
	for {
		select {
		case <-h.done:
			return
		case <-time.After(2 * time.Second):
		}
		if _, err := os.Stat(h.runDir); err != nil {
			if gone++; gone >= 5 {
				log.Printf("run dir %s gone, exiting", h.runDir)
				h.guardCheck() // the VM is gone: what it wrote last
				h.stop()
				return
			}
			continue
		}
		gone = 0
		h.mu.Lock()
		auto := h.auto
		h.mu.Unlock()
		if len(auto) > 0 {
			h.autoForward(auto)
		}
	}
}

func (h *hostd) autoForward(ranges []portRng) {
	resp, err := client.New(filepath.Join(h.runDir, proto.SessionSocket)).Call(session.Request{Op: session.OpPorts})
	if err != nil {
		return
	}
	for _, p := range resp.Ports {
		for _, r := range ranges {
			if p.Port >= r.Lo && p.Port <= r.Hi {
				fi, err := h.add(fwd.Spec{HostPort: p.Port, GuestPort: p.Port}, false, true)
				if err == nil {
					log.Printf("auto-forwarded %s -> guest :%d", fi.Listen, p.Port)
				}
			}
		}
	}
}

// serve accepts host connections. Every failure towards the guest is an
// immediate TCP reset (SO_LINGER 0), never a hang.
func (f *forward) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		atomic.AddInt64(&f.info.Total, 1)
		if err := f.lim.Acquire(); err != nil {
			atomic.AddInt64(&f.info.Rejected, 1)
			reset(c)
			continue
		}
		go func() {
			defer f.lim.Release()
			atomic.AddInt64(&f.info.Active, 1)
			defer atomic.AddInt64(&f.info.Active, -1)
			f.relay(c)
		}()
	}
}

func (f *forward) relay(c net.Conn) {
	g, err := net.DialTimeout("unix", filepath.Join(f.runDr, proto.ForwardSocket), 2*time.Second)
	if err != nil {
		reset(c) // VM stopped or not running: immediate reset
		return
	}
	defer g.Close()
	_ = g.SetDeadline(time.Now().Add(10 * time.Second))
	hdr, _ := json.Marshal(fwd.Header{Port: f.info.GuestPort})
	if _, err := g.Write(append(hdr, '\n')); err != nil {
		reset(c)
		return
	}
	gr := bufio.NewReaderSize(g, 32<<10)
	if err := fwd.ReadReply(gr); err != nil {
		reset(c) // nothing listening in the guest: same as a closed port
		return
	}
	_ = g.SetDeadline(time.Time{})
	hc, ok := c.(fwd.HalfCloser)
	if !ok {
		c.Close()
		return
	}
	defer c.Close()
	up, down := fwd.Relay(hc, c, g.(*net.UnixConn), gr)
	atomic.AddInt64(&f.info.BytesUp, up)
	atomic.AddInt64(&f.info.BytesDn, down)
}

func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	c.Close()
}

// portHolder names the local process listening on a TCP port, when it is
// visible to us (our own processes).
func portHolder(port int) string {
	inodes := map[string]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			x := strings.Fields(l)
			if len(x) < 10 || x[3] != "0A" {
				continue
			}
			if _, p, ok := strings.Cut(x[1], ":"); ok {
				if v, err := strconv.ParseUint(p, 16, 16); err == nil && int(v) == port {
					inodes[x[9]] = true
				}
			}
		}
	}
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", p.Name(), "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, _ := os.Readlink(filepath.Join("/proc", p.Name(), "fd", fd.Name()))
			if strings.HasPrefix(l, "socket:[") && inodes[strings.Trim(l[7:], "[]")] {
				comm, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "comm"))
				cmdline, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "cmdline"))
				cl := strings.TrimSpace(strings.ReplaceAll(string(cmdline), "\x00", " "))
				if len(cl) > 60 {
					cl = cl[:60] + "..."
				}
				return fmt.Sprintf(" by %s (pid %s: %s)", strings.TrimSpace(string(comm)), p.Name(), cl)
			}
		}
	}
	if len(inodes) > 0 {
		return " by a process of another user"
	}
	return ""
}
