// msbxctl: the in-guest side of msbx's network controls.
//
// It talks to the VM's supervisor over vsock (CID 2, port 1027), never over
// the network. It can read the policy, list recent denials, list listening
// ports, submit an access request and check its status. It cannot approve
// anything, change the policy, see other requests, or open host ports: only
// the human on the host decides.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/guestports"
)

const controlPort = 1027

func usage() {
	fmt.Fprint(os.Stderr, `usage: msbxctl <command>

  whoami                          this VM's workspace name, workspace_id and vm_id
  policy                          show the active network policy (read-only)
  denied [--since 10m]            recent blocked connections and DNS queries
  request-access HOST[:PORT] --reason "why" [--duration session|1h|persistent] [--wait 60s]
                                  ask the human on the host for access (exact host only)
  request-status ID               status of a request
  ports                           TCP ports listening in this VM (read-only)
`)
	os.Exit(2)
}

type request struct {
	Op       string `json:"op"`
	Target   string `json:"target,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Duration string `json:"duration,omitempty"`
	ID       string `json:"id,omitempty"`
	Since    string `json:"since,omitempty"`
}

type accessRequest struct {
	ID        string    `json:"id"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Duration  string    `json:"duration"`
	Status    string    `json:"status"`
	Created   time.Time `json:"created"`
	ExpiresAt time.Time `json:"expires_at"`
}

type event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Name   string    `json:"name"`
	Addr   string    `json:"addr"`
	Port   int       `json:"port"`
	Reason string    `json:"reason"`
}

type response struct {
	OK      bool           `json:"ok"`
	Error   string         `json:"error"`
	Request *accessRequest `json:"request"`
	Open    bool           `json:"open"`
	Rules   []string       `json:"rules"`
	Events  []event        `json:"events"`
}

func call(req request) (*response, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "vsock")
	defer f.Close()
	tv := unix.NsecToTimeval(int64(5 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: controlPort}); err != nil {
		return nil, fmt.Errorf("cannot reach the msbx supervisor (vsock %d): %w", controlPort, err)
	}
	b, _ := json.Marshal(req)
	if _, err := f.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReaderSize(f, 4<<20).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "msbxctl:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	switch cmd {
	case "whoami":
		// Written by the init at boot; the host's identity (host_id, the
		// signing key, cloud roles) is never visible here.
		b, err := os.ReadFile("/etc/msbx/whoami.json")
		if err != nil {
			return err
		}
		var w map[string]string
		if err := json.Unmarshal(b, &w); err != nil {
			return err
		}
		for _, k := range []string{"name", "workspace_id", "vm_id"} {
			fmt.Printf("%-13s %s\n", k, w[k])
		}
	case "policy":
		r, err := call(request{Op: "policy"})
		if err != nil {
			return err
		}
		if r.Open {
			fmt.Println("open: any public TCP destination (no UDP except DNS, no ICMP, no IPv6, no private addresses)")
		}
		for _, x := range r.Rules {
			fmt.Println(x)
		}
		if len(r.Rules) == 0 && !r.Open {
			fmt.Println("(nothing is allowed)")
		}
	case "denied":
		fs := flag.NewFlagSet("denied", flag.ExitOnError)
		since := fs.String("since", "10m", "how far back (e.g. 10m, 1h)")
		_ = fs.Parse(args)
		r, err := call(request{Op: "denied", Since: *since})
		if err != nil {
			return err
		}
		if len(r.Events) == 0 {
			fmt.Printf("nothing blocked in the last %s\n", *since)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "TIME\tKIND\tDESTINATION\tREASON")
		for _, e := range r.Events {
			dst := e.Name
			if dst == "" {
				dst = e.Addr
			}
			if e.Port > 0 {
				dst = fmt.Sprintf("%s:%d", dst, e.Port)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Time.Local().Format("15:04:05"), e.Kind, dst, e.Reason)
		}
		return tw.Flush()
	case "request-access":
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return errors.New(`usage: msbxctl request-access HOST[:PORT] --reason "why" [--duration session|1h|persistent] [--wait 60s]`)
		}
		target := args[0]
		fs := flag.NewFlagSet("request-access", flag.ExitOnError)
		reason := fs.String("reason", "", "why the task needs this host (shown to the human as untrusted text)")
		duration := fs.String("duration", "session", "session, 1h or persistent")
		wait := fs.Duration("wait", 0, "wait up to this long for a decision (max 10m)")
		_ = fs.Parse(args[1:])
		if strings.TrimSpace(*reason) == "" {
			return errors.New("--reason is required")
		}
		r, err := call(request{Op: "request-access", Target: target, Reason: *reason, Duration: *duration})
		if err != nil {
			return err
		}
		if r.Request.Status == "already-allowed" {
			fmt.Printf("%s:%d is already allowed\n", r.Request.Host, r.Request.Port)
			return nil
		}
		fmt.Printf("request %s: %s:%d (%s), pending; a human on the host decides (msbxctl request-status %s)\n",
			r.Request.ID, r.Request.Host, r.Request.Port, r.Request.Duration, r.Request.ID)
		if *wait > 0 {
			if *wait > 10*time.Minute {
				*wait = 10 * time.Minute
			}
			return waitStatus(r.Request.ID, *wait)
		}
	case "request-status":
		if len(args) != 1 {
			return errors.New("usage: msbxctl request-status ID")
		}
		r, err := call(request{Op: "request-status", ID: args[0]})
		if err != nil {
			return err
		}
		printStatus(r.Request)
	case "ports":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tADDRESS\tPROCESS")
		for _, p := range guestports.List() {
			proc := p.Process
			if p.PID > 0 {
				proc = fmt.Sprintf("%s (%d)", p.Process, p.PID)
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\n", p.Port, p.Addr, proc)
		}
		_ = tw.Flush()
		fmt.Println("(only the user on the host can forward a port: msbx forward PORT)")
	default:
		usage()
	}
	return nil
}

func printStatus(r *accessRequest) {
	switch r.Status {
	case "approved":
		exp := ""
		if !r.ExpiresAt.IsZero() {
			exp = " until " + r.ExpiresAt.Local().Format("15:04")
		}
		fmt.Printf("request %s: approved, %s:%d is now allowed%s\n", r.ID, r.Host, r.Port, exp)
	case "denied":
		fmt.Printf("request %s: denied; find another way or report the blocker to the user\n", r.ID)
	default:
		fmt.Printf("request %s: %s\n", r.ID, r.Status)
	}
}

func waitStatus(id string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		r, err := call(request{Op: "request-status", ID: id})
		if err != nil {
			return err
		}
		if r.Request.Status != "pending" {
			printStatus(r.Request)
			return nil
		}
	}
	fmt.Printf("request %s: still pending after %s\n", id, d)
	return nil
}
