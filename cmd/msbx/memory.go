package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"msbx/internal/client"
	"msbx/internal/dockerrt"
	"msbx/internal/proto"
	"msbx/internal/session"
	"msbx/internal/wsreg"
)

// usageCols: the CPU and MEM columns of msbx ls. A "*" marks a VM started
// without free page reporting (see the note under the table).
func usageCols(u *proto.Usage) (cpu, mem string) {
	if u == nil {
		return "-", "-"
	}
	cpu = "-"
	if u.CPUPct != nil {
		cpu = fmt.Sprintf("%.0f%%", *u.CPUPct)
	}
	mem = human(u.MemBytes) + "/" + human(u.MemSize)
	if !u.FreePageReporting {
		mem += "*"
	}
	return cpu, mem
}

func lsUsageNote(rows []vmRow) string {
	for _, r := range rows {
		if r.Usage != nil && !r.Usage.FreePageReporting {
			return "* started before free page reporting: memory the guest frees stays on the host until the VM restarts"
		}
	}
	return ""
}

// reclaimResult is one VM's msbx reclaim (and its --json element).
type reclaimResult struct {
	Name  string           `json:"name"`
	Guest *session.Reclaim `json:"guest,omitempty"`
	// Host memory of the VM before and after (null: the runner does not
	// measure it).
	HostBefore        *int64 `json:"host_before"`
	HostAfter         *int64 `json:"host_after"`
	FreePageReporting bool   `json:"free_page_reporting"`
	Error             string `json:"error,omitempty"`
}

type reclaimTarget struct{ name, runDir string }

// msbx reclaim [--all]: drop the guest's page cache and compact its memory;
// free page reporting then gives the freed memory back to the host.
func cmdReclaim(ctx context.Context, args []string) error {
	cf, fs := parseWS("reclaim", args)
	all := fs.Bool("all", false, "every running VM, not only this workspace's")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	var targets []reclaimTarget
	if *all {
		t, err := runningTargets(ctx)
		if err != nil {
			return err
		}
		if len(t) == 0 {
			return errors.New("no running VM")
		}
		targets = t
	} else {
		e, err := newVMEnv(ctx, cf)
		if err != nil {
			return err
		}
		running := e.running(ctx)
		name := e.id
		if e.ent != nil && e.ent.Name != "" {
			name = e.ent.Name
		}
		runDir := e.runDir
		e.close()
		if !running {
			return errors.New("the workspace VM is not running")
		}
		targets = []reclaimTarget{{name, runDir}}
	}
	var out []reclaimResult
	failed := 0
	for _, t := range targets {
		r := reclaimOne(ctx, t)
		if r.Error != "" {
			failed++
		}
		out = append(out, r)
		if !*asJSON {
			fmt.Println(r.text())
		}
	}
	if *asJSON {
		if err := printJSON(out); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("reclaim failed for %d of %d VMs", failed, len(out))
	}
	return nil
}

func reclaimOne(ctx context.Context, t reclaimTarget) reclaimResult {
	r := reclaimResult{Name: t.name}
	hostMem := func() (int64, *proto.Usage) {
		st, err := control(t.runDir, "status", 3*time.Second)
		if err != nil || st.Usage == nil {
			return 0, nil
		}
		return st.Usage.MemBytes, st.Usage
	}
	if b, u := hostMem(); u != nil {
		r.HostBefore, r.FreePageReporting = &b, u.FreePageReporting
	}
	resp, err := client.New(filepath.Join(t.runDir, proto.SessionSocket)).Call(session.Request{Op: session.OpReclaim})
	if err != nil {
		if strings.Contains(err.Error(), "unknown op") {
			err = errors.New("the guest predates msbx reclaim: restart the VM (msbx stop, then msbx)")
		}
		r.Error = err.Error()
		return r
	}
	r.Guest = resp.Reclaim
	if r.HostBefore == nil {
		return r
	}
	// The guest reports free 2 MiB blocks about 2 s after they are freed, in
	// batches: wait until the host figure settles (or 15 s).
	last, _ := hostMem()
	if r.FreePageReporting {
		deadline := time.Now().Add(15 * time.Second)
		stable := 0
		time.Sleep(2 * time.Second)
		for time.Now().Before(deadline) && stable < 2 && ctx.Err() == nil {
			time.Sleep(time.Second)
			m, u := hostMem()
			if u == nil {
				break
			}
			if last-m < 8<<20 { // less than 8 MiB more given back
				stable++
			} else {
				stable = 0
			}
			last = m
		}
	}
	r.HostAfter = &last
	return r
}

func (r reclaimResult) text() string {
	if r.Error != "" {
		return fmt.Sprintf("%s: %s", r.Name, r.Error)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: ", r.Name)
	if g := r.Guest; g != nil {
		fmt.Fprintf(&b, "guest cache %s -> %s, free %s -> %s (%.0f ms)", human(g.Before.Cache), human(g.After.Cache), human(g.Before.Free), human(g.After.Free), g.Ms)
	}
	switch {
	case r.HostBefore == nil:
		b.WriteString("; host memory not measured (runner predates it: restart the VM)")
	case !r.FreePageReporting:
		fmt.Fprintf(&b, "; host memory %s, unchanged: the VM started before free page reporting, restart it (msbx stop, then msbx) to give memory back", human(*r.HostBefore))
	default:
		d := *r.HostBefore - *r.HostAfter
		sign := "-"
		if d < 0 {
			sign, d = "+", -d
		}
		fmt.Fprintf(&b, "; host memory %s -> %s (%s%s)", human(*r.HostBefore), human(*r.HostAfter), sign, human(d))
	}
	return b.String()
}

// runningTargets: every running VM (Docker and host mode), named as in msbx ls.
func runningTargets(ctx context.Context) ([]reclaimTarget, error) {
	rt, err := dockerrt.New()
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	vms, err := allVMs(ctx, rt)
	if err != nil {
		return nil, err
	}
	base, err := runtimeBase()
	if err != nil {
		return nil, err
	}
	dd, _ := dataDir()
	reg, _ := wsreg.Load(dd)
	var out []reclaimTarget
	for _, v := range vms {
		if !v.Running {
			continue
		}
		id := v.Labels["msbx.id"]
		name := v.Labels["msbx.name"]
		if reg != nil {
			if x := reg.ByKey(id); x != nil {
				name = x.Name
			}
		}
		if name == "" {
			name = id
		}
		out = append(out, reclaimTarget{name, filepath.Join(base, id)})
	}
	return out, nil
}
