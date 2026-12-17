package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"msbx/internal/chapi"
	"msbx/internal/hvsock"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// The supervisor serves proto.SessionSocket and proto.ControlSocket in the
// shared run dir. The run dir is private to the host user (0700 parent on the
// host); inside the runner the only other uid able to reach it is
// virtiofsd's, which is guest-reachable anyway (DESIGN.md §9).

type supervisor struct {
	api     *chapi.Client
	runDir  string
	vsock   string
	timings map[string]float64
	stop    chan<- struct{}
	acc     *accessCtl  // nil without a guest network
	space   *spaceWatch // nil when the free-space guard is off
	usage   *usageWatch

	mu  sync.Mutex
	lns []net.Listener
}

func (s *supervisor) listen() error {
	for _, srv := range []struct {
		name string
		fn   func(net.Conn)
	}{
		{proto.SessionSocket, s.proxySession},
		{proto.ForwardSocket, s.proxyForward},
		{proto.ControlSocket, s.control},
	} {
		p := filepath.Join(s.runDir, srv.name)
		_ = os.Remove(p)
		ln, err := net.Listen("unix", p)
		if err != nil {
			return err
		}
		if err := os.Chmod(p, 0o666); err != nil {
			ln.Close()
			return err
		}
		s.lns = append(s.lns, ln)
		go func(ln net.Listener, fn func(net.Conn)) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go fn(c)
			}
		}(ln, srv.fn)
	}
	return nil
}

func (s *supervisor) close() {
	for _, ln := range s.lns {
		ln.Close()
	}
}

// proxySession relays one host connection to the guest session agent.
func (s *supervisor) proxySession(c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	g, err := hvsock.Dial(ctx, s.vsock, proto.PortSession)
	cancel()
	if err != nil {
		// Speak the protocol so the client gets a readable error.
		_ = session.NewConn(c).WriteJSON(session.FrameCtrl, session.Response{Error: "guest session agent unreachable: " + err.Error()})
		return
	}
	defer g.Close()
	relay(c.(*net.UnixConn), g)
}

// proxyForward relays one forwarded TCP stream (fwd protocol, unparsed here)
// to the guest forwarder.
func (s *supervisor) proxyForward(c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	g, err := hvsock.Dial(ctx, s.vsock, proto.PortForward)
	cancel()
	if err != nil {
		_, _ = io.WriteString(c, "ERR guest forwarder unreachable\n")
		return
	}
	defer g.Close()
	relay(c.(*net.UnixConn), g)
}

// relay copies both ways with half-close, so EOF in one direction is
// propagated without tearing down the other.
func relay(a *net.UnixConn, b *hvsock.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b.UnixConn, a)
		_ = b.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b) // b.Read keeps bytes buffered during the handshake
		_ = a.CloseWrite()
	}()
	wg.Wait()
}

func (s *supervisor) control(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	line, err := bufio.NewReaderSize(c, 4096).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	var req proto.ControlRequest
	resp := proto.ControlResponse{}
	var raw map[string]json.RawMessage
	if json.Unmarshal(line, &req) != nil || json.Unmarshal(line, &raw) != nil {
		resp.Error = "bad request"
	} else if s.acc != nil && isAccessOp(req.Op) {
		data, _, err := s.acc.hostOp(raw, req.Op)
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.OK = true
			resp.Data, _ = json.Marshal(data)
		}
	} else if isAccessOp(req.Op) {
		resp.Error = "this VM has no network"
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		switch req.Op {
		case "status":
			info, err := s.api.Info(ctx)
			if err != nil {
				resp.Error = err.Error()
				break
			}
			resp.OK, resp.State, resp.TimingsMs, resp.Space = true, info.State, s.timings, s.space.state()
			resp.Usage = s.usage.usage()
		case "stop":
			select {
			case s.stop <- struct{}{}:
			default:
			}
			resp.OK = true
		case "pause":
			if err := s.api.Pause(ctx); err != nil {
				resp.Error = err.Error()
			} else {
				resp.OK = true
			}
		case "resume":
			if err := s.api.Resume(ctx); err != nil {
				resp.Error = err.Error()
			} else {
				resp.OK = true
				s.space.userResumed()
				// A paused guest's wall clock stood still (kvm-clock): set it
				// from the host at once (host suspend, long pauses).
				if err := syncClock(s.vsock); err != nil {
					fmt.Fprintf(os.Stderr, "msbx-runner: clock sync after resume: %v\n", err)
				}
			}
		case "sync-clock":
			if err := syncClock(s.vsock); err != nil {
				resp.Error = err.Error()
			} else {
				resp.OK = true
			}
		case "resize-disk":
			resp.Error = s.resizeDisk(ctx, req.Disk, req.SizeMiB)
			resp.OK = resp.Error == ""
		case "fs-add":
			resp.Error = s.fsAdd(req.Name, req.Path, req.ReadOnly)
			resp.OK = resp.Error == ""
		case "fs-remove":
			resp.Error = s.fsRemove(req.Name, req.Path, req.Force)
			resp.OK = resp.Error == ""
		default:
			resp.Error = "unknown op"
		}
	}
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

// gracefulStop asks the guest to stop its processes, sync and power off;
// falls back to a VMM-level shutdown if it does not happen in time.
func gracefulStop(api *chapi.Client, vsock string) {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner: "+f+"\n", a...) }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if g, err := hvsock.Dial(ctx, vsock, proto.PortSession); err == nil {
		_ = g.SetDeadline(time.Now().Add(3 * time.Second))
		conn := session.NewConn(g)
		err := conn.WriteJSON(session.FrameCtrl, session.Request{Op: session.OpPoweroff})
		_, _, rerr := conn.ReadFrame()
		g.Close()
		logf("guest poweroff requested (write: %v, reply: %v)", err, rerr)
		// The guest powers off by itself; CH then exits (exit-vmm default).
		time.Sleep(8 * time.Second)
	} else {
		logf("guest unreachable for poweroff: %v", err)
	}
	// Still here: force it.
	logf("guest still running, forcing a VMM shutdown")
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	logf("vm.shutdown: %v", api.Shutdown(sctx))
	logf("vmm.shutdown: %v", api.ShutdownVMM(sctx))
}

func isAccessOp(op string) bool {
	switch op {
	case "requests", "approve", "deny", "allow", "policy", "set-base", "denied", "resolve":
		return true
	}
	return false
}

// resizeDisk grows a disk online: CH resizes the file and signals the new
// capacity, then the guest grows the ext4 (EXT4_IOC_RESIZE_FS). Grow only.
func (s *supervisor) resizeDisk(ctx context.Context, disk string, sizeMiB int64) string {
	switch disk {
	case "cache", "docker", "upper":
	default:
		return "unknown disk " + strconv.Quote(disk)
	}
	if sizeMiB <= 0 {
		return "size required"
	}
	if err := s.api.ResizeDisk(ctx, disk, sizeMiB<<20); err != nil {
		return "vm.resize-disk: " + err.Error()
	}
	// The guest sees the capacity change asynchronously (config interrupt).
	var last error
	for i := 0; i < 50; i++ {
		resp, err := guestOp(s.vsock, session.Request{Op: session.OpGrowFS, Name: disk}, 30*time.Second)
		if err == nil && resp.Bytes >= uint64(sizeMiB)<<20-(64<<20) {
			return ""
		}
		last = err
		if err == nil {
			last = fmt.Errorf("filesystem is %d MiB, device not grown yet", resp.Bytes>>20)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "guest resize: " + last.Error()
}

// fsAdd hot-plugs an extra share whose sidecar already listens in
// /run/msbx/vfs (msbx mount, DESIGN.md §22), then has the guest mount it.
func (s *supervisor) fsAdd(tag, path string, ro bool) string {
	var l fsList
	if err := l.Set("tag=" + tag + ",socket=" + filepath.Join("/run/msbx", proto.VfsDir, tag+".sock")); err != nil {
		return err.Error()
	}
	if st, err := os.Stat(l[0].Socket); err != nil || st.Mode()&os.ModeSocket == 0 {
		return "no sidecar listening on " + l[0].Socket
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var err error
	for i := 0; i < 20; i++ { // a just-removed device with this id may still be ejecting
		if err = s.api.AddFs(ctx, l[0]); err == nil || !strings.Contains(err.Error(), "Identifier") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		return "vm.add-fs: " + err.Error()
	}
	if _, err := guestOp(s.vsock, session.Request{Op: session.OpMount, Name: tag, Path: path, ReadOnly: ro}, 15*time.Second); err != nil {
		_ = s.api.RemoveDevice(ctx, tag)
		return "guest mount: " + err.Error()
	}
	return ""
}

// fsRemove unmounts an extra share in the guest, then unplugs its device;
// its virtiofsd exits once the VMM lets go of the socket.
func (s *supervisor) fsRemove(tag, path string, force bool) string {
	if !extraTagRe.MatchString(tag) {
		return "invalid tag " + strconv.Quote(tag)
	}
	if _, err := guestOp(s.vsock, session.Request{Op: session.OpUmount, Path: path, Force: force}, 15*time.Second); err != nil {
		return err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.api.RemoveDevice(ctx, tag); err != nil {
		return "vm.remove-device: " + err.Error()
	}
	return ""
}
