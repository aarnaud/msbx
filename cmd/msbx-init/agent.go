package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"msbx/internal/guestports"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// The session agent: runs inside the init (PID 1, root), listens on vsock
// proto.PortSession, accepts only the host (CID 2). Sessions run as the guest
// user, survive client disconnects (the pty master stays open), keep a
// bounded scrollback, and accept several clients at once.

const (
	clientQueue  = 256              // frames buffered per client before it is dropped
	exitedKeep   = 60 * time.Second // exited sessions stay attachable this long
	maxSessions  = 64
	ptyReadChunk = 32 << 10
)

type agent struct {
	cfg  *proto.GuestConfig
	mu   sync.Mutex
	sess map[string]*sess
}

type sess struct {
	id, name string
	argv     []string
	tty      bool
	pid      int
	started  time.Time

	ptm   *os.File       // tty: pty master (read output, write input)
	stdin io.WriteCloser // non-tty

	mu      sync.Mutex
	ring    *session.Ring
	clients map[*client]struct{}
	exited  bool
	code    int
}

type client struct {
	out  chan frame
	once sync.Once
	done chan struct{}
}

type frame struct {
	t byte
	p []byte
}

func (c *client) close() { c.once.Do(func() { close(c.done) }) }

// send queues a frame without ever blocking the session: a client that
// cannot keep up is dropped (it can reattach and get the scrollback).
func (c *client) send(f frame) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.out <- f:
		return true
	default:
		c.close()
		return false
	}
}

func startAgent(cfg *proto.GuestConfig) error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: proto.PortSession}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("bind vsock %d: %w", proto.PortSession, err)
	}
	if err := unix.Listen(fd, 64); err != nil {
		unix.Close(fd)
		return err
	}
	a := &agent{cfg: cfg, sess: map[string]*sess{}}
	go a.acceptLoop(fd)
	go a.gcLoop()
	return nil
}

func (a *agent) acceptLoop(lfd int) {
	for {
		nfd, sa, err := unix.Accept4(lfd, unix.SOCK_CLOEXEC)
		if err != nil {
			if err == unix.EINTR || err == unix.ECONNABORTED {
				continue
			}
			logf("agent: accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		// Only the host may drive sessions. A guest process connecting to its
		// own vsock port (no loopback transport is built in, but be explicit)
		// is refused.
		if vm, ok := sa.(*unix.SockaddrVM); !ok || vm.CID != unix.VMADDR_CID_HOST {
			unix.Close(nfd)
			continue
		}
		_ = unix.SetNonblock(nfd, true)
		f := os.NewFile(uintptr(nfd), "vsock-session")
		go a.handle(f)
	}
}

func (a *agent) handle(f *os.File) {
	defer f.Close()
	conn := session.NewConn(f)
	typ, p, err := conn.ReadFrame()
	if err != nil || typ != session.FrameCtrl {
		return
	}
	var req session.Request
	if json.Unmarshal(p, &req) != nil {
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "bad request"})
		return
	}
	switch req.Op {
	case session.OpList:
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Sessions: a.list()})
	case session.OpPorts:
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Ports: guestports.List()})
	case session.OpKick:
		s := a.find(req.ID, req.Name)
		if s == nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "no such session"})
			return
		}
		s.kick()
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, ID: s.id})
	case session.OpSetTime:
		ts := unix.NsecToTimespec(req.UnixNanos)
		if err := unix.ClockSettime(unix.CLOCK_REALTIME, &ts); err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true})
	case session.OpSSHInfo:
		run, key, e := sshInfo()
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, SSH: &session.SSHInfo{Running: run, HostKey: key, Error: e}})
	case session.OpHomeSync:
		a.handleHomeSync(conn, &req)
	case session.OpClaudeExport:
		a.handleClaudeExport(conn)
	case session.OpDisks:
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Disks: diskUsage()})
	case session.OpTrim:
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Trim: trimAll()})
	case session.OpCacheClean:
		n, err := cacheClean(req.Subdirs)
		if err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Bytes: n, Disks: diskUsage()})
	case session.OpReclaim:
		r, err := reclaimMemory()
		if err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Reclaim: r})
	case session.OpGrowFS:
		n, err := growFS(req.Name)
		if err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Bytes: n})
	case session.OpMount:
		err := mountExtraRetry(a.cfg, proto.GuestMount{Tag: req.Name, Path: req.Path, ReadOnly: req.ReadOnly})
		if err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true})
	case session.OpUmount:
		if err := umountExtra(req.Path, req.Force); err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true})
	case session.OpPoweroff:
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true})
		f.Close()
		logf("poweroff requested by the host")
		stopAll()
		poweroff()
	case session.OpOpen:
		s, err := a.open(&req)
		if err != nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: err.Error()})
			return
		}
		a.stream(conn, s, true)
	case session.OpAttach:
		s := a.find(req.ID, req.Name)
		if s == nil {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "no such session"})
			return
		}
		a.stream(conn, s, !req.NoReplay)
	default:
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "unknown op " + strconv.Quote(req.Op)})
	}
}

// stream attaches a client: response, scrollback, then live output until the
// session exits or the client leaves.
func (a *agent) stream(conn *session.Conn, s *sess, replay bool) {
	c := &client{out: make(chan frame, clientQueue), done: make(chan struct{})}
	if err := conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, ID: s.id}); err != nil {
		return
	}
	s.addClient(c, replay)
	defer s.removeClient(c)

	// Writer: queue -> connection.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case f := <-c.out:
				if conn.WriteFrame(f.t, f.p) != nil {
					c.close()
					return
				}
				if f.t == session.FrameExit {
					c.close()
					return
				}
			case <-c.done:
				// Flush what is queued (e.g. the exit frame), then stop.
				for {
					select {
					case f := <-c.out:
						if conn.WriteFrame(f.t, f.p) != nil {
							return
						}
					default:
						return
					}
				}
			}
		}
	}()

	// Reader: client frames -> session.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			typ, p, err := conn.ReadFrame()
			if err != nil {
				c.close()
				return
			}
			switch typ {
			case session.FrameStdin:
				s.input(p)
			case session.FrameCtrl:
				var r session.Request
				if json.Unmarshal(p, &r) != nil {
					continue
				}
				switch r.Op {
				case session.OpResize:
					s.resize(r.Rows, r.Cols)
				case session.OpSignal:
					s.signal(r.Signal)
				case session.OpEOF:
					s.eof()
				case session.OpDetach:
					c.close()
					return
				}
			}
		}
	}()

	<-c.done
	<-writerDone
	// Closing the connection (deferred by handle) ends the reader.
}

func (a *agent) find(id, name string) *sess {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id != "" {
		return a.sess[id]
	}
	// By name: prefer a running session.
	var exited *sess
	for _, s := range a.sess {
		if s.name == name && name != "" {
			s.mu.Lock()
			ex := s.exited
			s.mu.Unlock()
			if !ex {
				return s
			}
			exited = s
		}
	}
	return exited
}

func (a *agent) list() []session.Info {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]session.Info, 0, len(a.sess))
	for _, s := range a.sess {
		s.mu.Lock()
		out = append(out, session.Info{ID: s.id, Name: s.name, Argv: s.argv, PID: s.pid, TTY: s.tty,
			Clients: len(s.clients), Exited: s.exited, ExitCode: s.code, Started: s.started.Unix()})
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started < out[j].Started })
	return out
}

// gcLoop drops exited sessions nobody is attached to after exitedKeep.
func (a *agent) gcLoop() {
	exitedAt := map[*sess]time.Time{}
	for range time.Tick(10 * time.Second) {
		a.mu.Lock()
		for id, s := range a.sess {
			s.mu.Lock()
			ex, n := s.exited, len(s.clients)
			s.mu.Unlock()
			if !ex || n > 0 {
				continue
			}
			if t, ok := exitedAt[s]; !ok {
				exitedAt[s] = time.Now()
			} else if time.Since(t) > exitedKeep {
				delete(a.sess, id)
				delete(exitedAt, s)
			}
		}
		a.mu.Unlock()
	}
}

func (a *agent) open(req *session.Request) (*sess, error) {
	a.mu.Lock()
	if len(a.sess) >= maxSessions {
		a.mu.Unlock()
		return nil, errors.New("too many sessions")
	}
	if req.Name != "" {
		for _, s := range a.sess {
			s.mu.Lock()
			alive := !s.exited
			s.mu.Unlock()
			if s.name == req.Name && alive {
				a.mu.Unlock()
				return nil, fmt.Errorf("session %q exists", req.Name)
			}
		}
	}
	a.mu.Unlock()

	cfg := a.cfg
	env := buildEnv(cfg)
	for _, kv := range req.Env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		if k == "TERM" && !hasTerminfo(v) {
			// The host terminal (e.g. xterm-ghostty, xterm-kitty) is often
			// unknown to the guest image: curses programs would refuse to
			// start. Fall back to a universally known entry.
			logf("TERM=%s has no terminfo entry in the guest, using xterm-256color", v)
			kv = "TERM=xterm-256color"
		}
		env = append(env, kv)
	}
	argv := req.Argv
	if len(argv) == 0 {
		argv = []string{loginShell(cfg.UID)}
	}
	path, err := lookPath(argv[0], envGet(env, "PATH"))
	if err != nil {
		return nil, err
	}
	dir := req.Cwd
	if st, err := os.Stat(dir); dir == "" || err != nil || !st.IsDir() {
		dir = firstDir(cfg.WorkingDir, envGet(env, "HOME"), "/")
	}

	s := &sess{
		id: newID(), name: req.Name, argv: argv, tty: req.TTY, started: time.Now(),
		ring: session.NewRing(session.Scrollback), clients: map[*client]struct{}{},
	}
	cred := &syscall.Credential{Uid: cfg.UID, Gid: cfg.GID, Groups: supplementaryGroups(cfg.UID, cfg.GID)}

	var waitCh <-chan unix.WaitStatus
	var outputs []*os.File // readers to pump
	var stderrPipe *os.File
	if req.TTY {
		ptm, pts, err := openPTY()
		if err != nil {
			return nil, err
		}
		setWinsize(ptm, req.Rows, req.Cols)
		// The slave must belong to the session user (programs like ssh or
		// sudo check their tty).
		_ = pts.Chown(int(cfg.UID), int(cfg.GID))
		pid, ch, err := reap.spawn(path, argv, &syscall.ProcAttr{
			Dir: dir, Env: env, Files: []uintptr{pts.Fd(), pts.Fd(), pts.Fd()},
			Sys: &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0, Credential: cred},
		})
		pts.Close()
		if err != nil {
			ptm.Close()
			return nil, fmt.Errorf("exec %s: %w", path, err)
		}
		s.pid, s.ptm, waitCh = pid, ptm, ch
		outputs = []*os.File{ptm}
	} else {
		inR, inW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		pid, ch, err := reap.spawn(path, argv, &syscall.ProcAttr{
			Dir: dir, Env: env, Files: []uintptr{inR.Fd(), outW.Fd(), errW.Fd()},
			Sys: &syscall.SysProcAttr{Setsid: true, Credential: cred},
		})
		inR.Close()
		outW.Close()
		errW.Close()
		if err != nil {
			inW.Close()
			outR.Close()
			errR.Close()
			return nil, fmt.Errorf("exec %s: %w", path, err)
		}
		s.pid, s.stdin, waitCh = pid, inW, ch
		outputs = []*os.File{outR}
		stderrPipe = errR
	}

	a.mu.Lock()
	a.sess[s.id] = s
	a.mu.Unlock()

	// Output pumps; the exit is published only after they drain, so clients
	// get all output before the Exit frame.
	var pumps sync.WaitGroup
	for _, r := range outputs {
		pumps.Add(1)
		go func(r *os.File) { defer pumps.Done(); s.pump(r, session.FrameStdout) }(r)
	}
	if stderrPipe != nil {
		pumps.Add(1)
		go func() { defer pumps.Done(); s.pump(stderrPipe, session.FrameStderr) }()
	}
	go func() {
		ws := <-waitCh
		code := exitCode(ws)
		// Output normally ends when the process exits, but a background
		// process it left behind may keep the pty slave or the pipes open
		// (`cmd &`): give the pumps a bounded grace period, then report the
		// exit anyway. finish closes our ends, which also stops the pumps.
		done := make(chan struct{})
		go func() { pumps.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		s.finish(code)
		for _, r := range outputs {
			r.Close()
		}
		if stderrPipe != nil {
			stderrPipe.Close()
		}
	}()
	return s, nil
}

func (s *sess) pump(r *os.File, t byte) {
	defer r.Close()
	buf := make([]byte, ptyReadChunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			p := append([]byte(nil), buf[:n]...)
			s.mu.Lock()
			if t == session.FrameStdout {
				s.ring.Write(p)
			}
			for c := range s.clients {
				c.send(frame{t, p})
			}
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (s *sess) finish(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exited, s.code = true, code
	b, _ := json.Marshal(session.Exit{Code: code})
	for c := range s.clients {
		c.send(frame{session.FrameExit, b})
	}
	if s.ptm != nil {
		s.ptm.Close()
	}
	if s.stdin != nil {
		s.stdin.Close()
	}
}

func (s *sess) addClient(c *client, replay bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if replay {
		if b := s.ring.Bytes(); len(b) > 0 {
			c.send(frame{session.FrameStdout, b})
		}
	}
	if s.exited {
		b, _ := json.Marshal(session.Exit{Code: s.code})
		c.send(frame{session.FrameExit, b})
		return
	}
	s.clients[c] = struct{}{}
}

func (s *sess) removeClient(c *client) {
	s.mu.Lock()
	delete(s.clients, c)
	s.mu.Unlock()
	c.close()
}

func (s *sess) kick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.clients {
		c.close()
	}
}

func (s *sess) input(p []byte) {
	s.mu.Lock()
	ptm, stdin, exited := s.ptm, s.stdin, s.exited
	s.mu.Unlock()
	if exited {
		return
	}
	if ptm != nil {
		_, _ = ptm.Write(p)
	} else if stdin != nil {
		_, _ = stdin.Write(p)
	}
}

func (s *sess) eof() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stdin != nil {
		s.stdin.Close()
	} else if s.ptm != nil {
		_, _ = s.ptm.Write([]byte{4}) // ^D
	}
}

func (s *sess) resize(rows, cols uint16) {
	s.mu.Lock()
	ptm := s.ptm
	s.mu.Unlock()
	if ptm != nil {
		setWinsize(ptm, rows, cols)
	}
}

// signal targets the session's process group (setsid: pgid == pid).
func (s *sess) signal(sig int) {
	if sig <= 0 || sig > 64 {
		return
	}
	s.mu.Lock()
	pid, exited := s.pid, s.exited
	s.mu.Unlock()
	if !exited && pid > 1 {
		_ = unix.Kill(-pid, unix.Signal(sig))
	}
}

func openPTY() (ptm, pts *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		return nil, nil, fmt.Errorf("unlockpt: %w", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		m.Close()
		return nil, nil, fmt.Errorf("ptsname: %w", err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

func setWinsize(f *os.File, rows, cols uint16) {
	if rows == 0 || cols == 0 {
		return
	}
	ws := unix.Winsize{Row: rows, Col: cols}
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, f.Fd(), unix.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

// loginShell: the user's shell from /etc/passwd, else bash, else sh.
func loginShell(uid uint32) string {
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			p := strings.Split(l, ":")
			if len(p) >= 7 && p[2] == strconv.FormatUint(uint64(uid), 10) {
				sh := p[6]
				if !strings.HasSuffix(sh, "nologin") && !strings.HasSuffix(sh, "/false") {
					if _, err := os.Stat(sh); err == nil {
						return sh
					}
				}
			}
		}
	}
	for _, sh := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(sh); err == nil {
			return sh
		}
	}
	return "/bin/sh"
}

func firstDir(dirs ...string) string {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return filepath.Clean(d)
		}
	}
	return "/"
}

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// hasTerminfo reports whether the guest's terminfo database knows term.
func hasTerminfo(term string) bool {
	if term == "" || strings.ContainsAny(term, "/.") {
		return false
	}
	for _, dir := range []string{"/etc/terminfo", "/lib/terminfo", "/usr/share/terminfo", "/usr/lib/terminfo"} {
		for _, sub := range []string{term[:1], fmt.Sprintf("%x", term[0])} {
			if _, err := os.Stat(filepath.Join(dir, sub, term)); err == nil {
				return true
			}
		}
	}
	return false
}
