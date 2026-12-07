// Package client is the host side of a session: it talks to the runner's
// session socket (which relays to the guest agent) and wires a local
// terminal to a guest session.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"msbx/internal/session"
)

// EscapeKey is Ctrl-]; Ctrl-] then 'd' detaches, Ctrl-] twice sends one.
const EscapeKey = 0x1d

var ErrDetached = errors.New("detached")

type Client struct {
	sock string
}

func New(sessionSock string) *Client { return &Client{sock: sessionSock} }

func (c *Client) dial(req session.Request) (*session.Conn, net.Conn, *session.Response, error) {
	nc, err := net.DialTimeout("unix", c.sock, 5*time.Second)
	if err != nil {
		return nil, nil, nil, err
	}
	conn := session.NewConn(nc)
	if err := conn.WriteJSON(session.FrameCtrl, req); err != nil {
		nc.Close()
		return nil, nil, nil, err
	}
	_ = nc.SetReadDeadline(time.Now().Add(15 * time.Second))
	typ, p, err := conn.ReadFrame()
	_ = nc.SetReadDeadline(time.Time{})
	if err != nil {
		nc.Close()
		return nil, nil, nil, fmt.Errorf("session agent: %w", err)
	}
	var resp session.Response
	if typ != session.FrameCtrl || json.Unmarshal(p, &resp) != nil {
		nc.Close()
		return nil, nil, nil, errors.New("session agent: bad response")
	}
	return conn, nc, &resp, nil
}

// Call sends a one-shot request (list, kick, settime, poweroff).
func (c *Client) Call(req session.Request) (*session.Response, error) {
	_, nc, resp, err := c.dial(req)
	if err != nil {
		return nil, err
	}
	nc.Close()
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// Find returns the running session with this name, if any.
func (c *Client) Find(name string) (*session.Info, error) {
	resp, err := c.Call(session.Request{Op: session.OpList})
	if err != nil {
		return nil, err
	}
	for i := range resp.Sessions {
		s := &resp.Sessions[i]
		if s.Name == name && !s.Exited {
			return s, nil
		}
	}
	return nil, nil
}

// Interact opens or attaches (per req.Op) and wires stdin/stdout/stderr.
// Returns the remote exit code, or ErrDetached.
func (c *Client) Interact(req session.Request, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	inFd := -1
	if f, ok := stdin.(*os.File); ok {
		inFd = int(f.Fd())
	}
	tty := req.TTY && inFd >= 0 && term.IsTerminal(inFd)
	if req.TTY && tty {
		if w, h, err := term.GetSize(inFd); err == nil {
			req.Cols, req.Rows = uint16(w), uint16(h)
		}
	}
	conn, nc, resp, err := c.dial(req)
	if err != nil {
		return 1, err
	}
	defer nc.Close()
	if !resp.OK {
		return 1, errors.New(resp.Error)
	}

	var restore func()
	if tty {
		old, err := term.MakeRaw(inFd)
		if err == nil {
			restore = func() { _ = term.Restore(inFd, old) }
			defer restore()
		}
	}

	// Window size and signals.
	sigs := make(chan os.Signal, 8)
	if tty {
		signal.Notify(sigs, syscall.SIGWINCH)
	} else {
		// Non-tty: forward the usual termination signals to the remote
		// process group instead of dying locally.
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	}
	defer signal.Stop(sigs)
	go func() {
		for s := range sigs {
			if s == syscall.SIGWINCH {
				if w, h, err := term.GetSize(inFd); err == nil {
					_ = conn.WriteJSON(session.FrameCtrl, session.Request{Op: session.OpResize, Rows: uint16(h), Cols: uint16(w)})
				}
				continue
			}
			_ = conn.WriteJSON(session.FrameCtrl, session.Request{Op: session.OpSignal, Signal: int(s.(syscall.Signal))})
		}
	}()

	detach := make(chan struct{})
	var detachOnce sync.Once
	go pumpStdin(conn, stdin, tty, func() {
		detachOnce.Do(func() {
			_ = conn.WriteJSON(session.FrameCtrl, session.Request{Op: session.OpDetach})
			close(detach)
		})
	})

	for {
		typ, p, err := conn.ReadFrame()
		if err != nil {
			select {
			case <-detach:
				return 0, ErrDetached
			default:
			}
			// No exit frame: the agent dropped us (msbx detach, slow client)
			// or the VM went away.
			return 1, ErrDetached
		}
		switch typ {
		case session.FrameStdout:
			_, _ = stdout.Write(p)
		case session.FrameStderr:
			_, _ = stderr.Write(p)
		case session.FrameExit:
			var e session.Exit
			_ = json.Unmarshal(p, &e)
			return e.Code, nil
		}
	}
}

// pumpStdin forwards local input. In tty mode it handles the escape
// sequence; at EOF it closes the remote stdin (non-tty) so commands reading
// stdin terminate.
func pumpStdin(conn *session.Conn, in io.Reader, tty bool, detach func()) {
	buf := make([]byte, 32<<10)
	escaped := false
	for {
		n, err := in.Read(buf)
		if n > 0 {
			data := buf[:n]
			if tty {
				out := make([]byte, 0, n+1)
				for _, b := range data {
					if escaped {
						escaped = false
						switch b {
						case 'd', 'D':
							if len(out) > 0 {
								_ = conn.WriteFrame(session.FrameStdin, out)
							}
							detach()
							return
						case EscapeKey:
							out = append(out, EscapeKey)
						default:
							out = append(out, EscapeKey, b)
						}
						continue
					}
					if b == EscapeKey {
						escaped = true
						continue
					}
					out = append(out, b)
				}
				data = out
			}
			if len(data) > 0 {
				if conn.WriteFrame(session.FrameStdin, data) != nil {
					return
				}
			}
		}
		if err != nil {
			if !tty {
				_ = conn.WriteJSON(session.FrameCtrl, session.Request{Op: session.OpEOF})
			}
			return
		}
	}
}

// Upload sends req, then r as Stdin frames, and returns the agent's final
// response (home-sync).
func (c *Client) Upload(req session.Request, r io.Reader) (*session.Response, error) {
	conn, nc, resp, err := c.dial(req)
	if err != nil {
		return nil, err
	}
	defer nc.Close()
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if err := conn.WriteFrame(session.FrameStdin, buf[:n]); err != nil {
				return nil, err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	if err := conn.WriteFrame(session.FrameStdin, nil); err != nil {
		return nil, err
	}
	_ = nc.SetReadDeadline(time.Now().Add(2 * time.Minute))
	typ, p, err := conn.ReadFrame()
	if err != nil {
		return nil, err
	}
	var final session.Response
	if typ != session.FrameCtrl || json.Unmarshal(p, &final) != nil {
		return nil, errors.New("session agent: bad response")
	}
	if !final.OK {
		return &final, errors.New(final.Error)
	}
	return &final, nil
}

// Download sends req and copies the Stdout frames that follow to w, until
// the Exit frame (claude-export).
func (c *Client) Download(req session.Request, w io.Writer) error {
	conn, nc, resp, err := c.dial(req)
	if err != nil {
		return err
	}
	defer nc.Close()
	if !resp.OK {
		return errors.New(resp.Error)
	}
	for {
		_ = nc.SetReadDeadline(time.Now().Add(2 * time.Minute))
		typ, p, err := conn.ReadFrame()
		if err != nil {
			return err
		}
		switch typ {
		case session.FrameStdout:
			if _, err := w.Write(p); err != nil {
				return err
			}
		case session.FrameExit:
			var ex session.Exit
			if json.Unmarshal(p, &ex) == nil && ex.Code != 0 {
				return fmt.Errorf("guest: export failed (%d)", ex.Code)
			}
			return nil
		case session.FrameStderr:
			return errors.New(string(p))
		}
	}
}
