package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"msbx/internal/access"
	"msbx/internal/client"
	"msbx/internal/config"
	"msbx/internal/fwd"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// applyForwards starts the VM's host daemon and applies `ports:` and
// `auto_forward:` from the configuration. Called when the VM starts and on
// attach; a port that cannot be bound is reported, never fatal.
func (e *vmEnv) applyForwards() {
	// The host daemon always runs: it also pauses the VM for host sleep
	// and resyncs its clock on wake.
	dir, err := ensureHostd(e.id, e.runDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "msbx: host daemon not started (forwards, suspend handling): %v\r\n", err)
		return
	}
	if len(e.cfg.AutoForward) > 0 {
		var rs []portRng
		for _, r := range e.cfg.AutoForward {
			lo, hi, _ := config.ParseRange(r)
			rs = append(rs, portRng{lo, hi})
		}
		_, _ = hostdCall(dir, hostdRequest{Op: "auto", Auto: rs})
	}
	for _, p := range e.cfg.Ports {
		sp, err := fwd.ParseSpec(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "msbx: ports: %v (%s)\r\n", err, e.cfg.Sources["ports"])
			continue
		}
		if _, err := hostdCall(dir, hostdRequest{Op: "add", Spec: sp, Quiet: true}); err != nil {
			fmt.Fprintf(os.Stderr, "msbx: forward %s not applied: %v\r\n", p, err)
		}
	}
}

// cmdForward: msbx forward [flags] SPEC... | forward ls | forward rm HOSTPORT|--unix PATH
func cmdForward(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "ls" {
		return forwardLs(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "rm" {
		return forwardRm(ctx, args[1:])
	}
	cf, fs := parseWS("forward", args)
	bind := fs.String("bind", "127.0.0.1", "host address to listen on; anything but loopback needs confirmation")
	autoPort := fs.Bool("auto-port", false, "if the host port is taken, pick a free one and print the mapping")
	unixPath := fs.String("unix", "", "listen on this Unix socket (mode 0600) instead of TCP")
	yes := fs.Bool("yes", false, "confirm a non-loopback --bind without prompting")
	_ = fs.Parse(args)
	specs := fs.Args()
	if len(specs) == 0 {
		return errors.New("usage: msbx forward [--bind ADDR] [--auto-port] [--unix PATH] GUEST_PORT|HOST_PORT:GUEST_PORT ...")
	}
	if *unixPath != "" && len(specs) != 1 {
		return errors.New("--unix takes exactly one guest port")
	}
	if !fwd.IsLoopbackBind(*bind) {
		if err := confirmExposure(*bind, *yes); err != nil {
			return err
		}
	}
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	if _, err := e.ensure(ctx); err != nil {
		return err
	}
	dir, err := ensureHostd(e.id, e.runDir)
	if err != nil {
		return err
	}
	var errs []string
	for _, s := range specs {
		sp, err := fwd.ParseSpec(s)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		sp.Bind, sp.Unix = *bind, *unixPath
		resp, err := hostdCall(dir, hostdRequest{Op: "add", Spec: sp, AutoPort: *autoPort})
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		f := resp.Forward
		note := ""
		if sp.Unix == "" && f.HostPort != sp.HostPort {
			note = fmt.Sprintf("  (host port %d was taken)", sp.HostPort)
		}
		fmt.Printf("%s -> guest :%d%s\n", f.Listen, f.GuestPort, note)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// confirmExposure: binding beyond loopback exposes a guest service to the
// network; require an explicit confirmation.
func confirmExposure(bind string, yes bool) error {
	msg := fmt.Sprintf("binding %s exposes a service running in the sandbox to other machines on the network", bind)
	if yes {
		fmt.Fprintf(os.Stderr, "msbx: warning: %s\n", msg)
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("%s; pass --yes to confirm", msg)
	}
	fmt.Fprintf(os.Stderr, "msbx: %s.\nType yes to continue: ", msg)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		return errors.New("not confirmed")
	}
	return nil
}

func forwardLs(ctx context.Context, args []string) error {
	cf, fs := parseWS("forward ls", args)
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	dir, err := hostDir(e.id)
	if err != nil {
		return err
	}
	resp, err := hostdCall(dir, hostdRequest{Op: "ls"})
	if *asJSON {
		var fw []forwardInfo
		if err == nil {
			fw = resp.Forwards
		}
		return printJSON(nonNil(fw))
	}
	if err != nil {
		fmt.Println("no forwards")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "LISTEN\tGUEST\tACTIVE\tTOTAL\tREJECTED\tIN/OUT")
	for _, f := range resp.Forwards {
		a := ""
		if f.Auto {
			a = " (auto)"
		}
		fmt.Fprintf(tw, "%s%s\t:%d\t%d\t%d\t%d\t%s/%s\n", f.Listen, a, f.GuestPort, f.Active, f.Total, f.Rejected, human(f.BytesUp), human(f.BytesDn))
	}
	return tw.Flush()
}

func forwardRm(ctx context.Context, args []string) error {
	cf, fs := parseWS("forward rm", args)
	unixPath := fs.String("unix", "", "remove the forward listening on this Unix socket")
	_ = fs.Parse(args)
	var sp fwd.Spec
	if *unixPath != "" {
		sp.Unix = *unixPath
	} else {
		if fs.NArg() != 1 {
			return errors.New("usage: msbx forward rm HOST_PORT | --unix PATH")
		}
		p, err := fwd.ParseSpec(fs.Arg(0))
		if err != nil {
			return err
		}
		sp.HostPort = p.HostPort
	}
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	dir, err := hostDir(e.id)
	if err != nil {
		return err
	}
	_, err = hostdCall(dir, hostdRequest{Op: "rm", Spec: sp})
	return err
}

// cmdPorts lists TCP ports listening in the guest and their forwards.
func cmdPorts(ctx context.Context, args []string) error {
	cf, fs := parseWS("ports", args)
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	resp, err := client.New(e.sessionSock()).Call(session.Request{Op: session.OpPorts})
	if err != nil {
		return fmt.Errorf("the workspace VM is not running (%v)", err)
	}
	fwds := e.forwardsByGuestPort()
	if *asJSON {
		type port struct {
			session.Port
			Forwards []string `json:"forwards"` // host listen addresses
		}
		out := []port{}
		for _, p := range resp.Ports {
			out = append(out, port{p, nonNil(fwds[p.Port])})
		}
		return printJSON(out)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tADDRESS\tPROCESS\tFORWARDED")
	for _, p := range resp.Ports {
		proc := p.Process
		if p.PID > 0 {
			proc = fmt.Sprintf("%s (%d)", p.Process, p.PID)
		}
		fwdTo := strings.Join(fwds[p.Port], ", ")
		if fwdTo == "" {
			fwdTo = "-"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", p.Port, p.Addr, proc, fwdTo)
	}
	return tw.Flush()
}

func (e *vmEnv) forwardsByGuestPort() map[int][]string {
	out := map[int][]string{}
	dir, err := hostDir(e.id)
	if err != nil {
		return out
	}
	resp, err := hostdCall(dir, hostdRequest{Op: "ls"})
	if err != nil {
		return out
	}
	for _, f := range resp.Forwards {
		out[f.GuestPort] = append(out[f.GuestPort], f.Listen)
	}
	return out
}

// lockedWriter serialises the session output and the notices.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// watchPorts prints a one-line notice in the attached terminal when the
// guest starts listening on a port that is not forwarded. Never forwards
// anything itself (auto-forwarding is the host daemon's, opt-in).
func (e *vmEnv) watchPorts(out io.Writer, stop <-chan struct{}) {
	cl := client.New(e.sessionSock())
	seen := map[int]bool{}
	seenReq := map[string]bool{}
	first := true
	spacePaused := false
	for {
		// Free-space guard: the VM is paused (and cannot answer the port
		// query) until the host has room again.
		if r, err := control(e.runDir, "status", 2*time.Second); err == nil && r.Space != nil {
			if r.Space.Paused && !spacePaused {
				fmt.Fprintf(out, "\r\n\x1b[1m[msbx] the VM is paused: only %s free on the host disk, below the floor (%s). It resumes by itself once %s are free; see `msbx disk ls`.\x1b[0m\r\n",
					human(int64(r.Space.Free)), human(int64(r.Space.Floor)), human(int64(r.Space.Floor)+512<<20))
			} else if !r.Space.Paused && spacePaused {
				fmt.Fprintf(out, "\r\n\x1b[2m[msbx] host disk space is back (%s free): VM resumed\x1b[0m\r\n", human(int64(r.Space.Free)))
			}
			spacePaused = r.Space.Paused
			if spacePaused {
				select {
				case <-stop:
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
		}
		// New agent access requests: a notice, never a prompt (the user
		// decides with msbx requests / approve / deny, in another terminal).
		var reqs []access.Request
		if controlReq(e.runDir, proto.ControlRequest{Op: "requests"}, &reqs) == nil {
			for _, r := range reqs {
				if seenReq[r.ID] {
					continue
				}
				seenReq[r.ID] = true
				fmt.Fprintf(out, "\r\n\x1b[2m[msbx] the agent asks for network access to %s (request %s); see `msbx requests`, then `msbx approve %s` or `msbx deny %s`\x1b[0m\r\n", r.Target(), r.ID, r.ID, r.ID)
			}
		}
		if resp, err := cl.Call(session.Request{Op: session.OpPorts}); err == nil {
			fwds := e.forwardsByGuestPort()
			for _, p := range resp.Ports {
				if seen[p.Port] {
					continue
				}
				seen[p.Port] = true
				// Ports already listening when we attached are not news;
				// `msbx ports` lists them.
				if first || len(fwds[p.Port]) > 0 {
					continue
				}
				fmt.Fprintf(out, "\r\n\x1b[2m[msbx] guest is listening on :%d (%s), run `msbx forward %d` to reach it from the host\x1b[0m\r\n", p.Port, p.Process, p.Port)
			}
			first = false
		}
		select {
		case <-stop:
			return
		case <-time.After(2 * time.Second):
		}
	}
}
