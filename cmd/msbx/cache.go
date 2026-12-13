package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/moby/moby/api/types/mount"
	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/registry"
)

// msbx cache ls | purge | reset: the shared registry proxy's cache. Never
// reachable from a guest (the front blocks /api/*; these run on the host).

func cmdCache(ctx context.Context, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	rt, err := dockerrt.New()
	if err != nil {
		return err
	}
	defer rt.Close()
	switch sub {
	case "ls":
		fs := newFlagSet("cache ls")
		asJSON := jsonFlag(fs)
		_ = fs.Parse(args)
		return cacheLs(ctx, rt, *asJSON)
	case "purge":
		return cachePurge(ctx, rt, args)
	case "reset":
		return cacheReset(ctx, rt, args)
	}
	return errors.New("usage: msbx cache ls | purge [--ecosystem npm|pypi|go|cargo|debian|all] [--package PURL] [--older-than 30d] [--yes] | reset [--yes]")
}

func regctl(ctx context.Context, rt *dockerrt.Runtime, args ...string) ([]byte, error) {
	if hostMode() {
		var out, errb bytes.Buffer
		c := exec.CommandContext(ctx, "sudo", append([]string{"-n", hostLauncher(), "host-regctl"}, args...)...)
		c.Stdout, c.Stderr = &out, &errb
		if err := c.Run(); err != nil {
			return nil, fmt.Errorf("regctl %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
		}
		return out.Bytes(), nil
	}
	if st, err := rt.Inspect(ctx, registry.Container); err != nil || !st.Running {
		return nil, errors.New("the registry proxy is not running (it starts with the first VM)")
	}
	out, errOut, code, err := rt.Exec(ctx, registry.Container, "10003", append([]string{"/opt/msbx/bin/msbx-runner", "regctl"}, args...))
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("regctl %s: %s", args[0], strings.TrimSpace(string(errOut)))
	}
	return out, nil
}

func cacheLs(ctx context.Context, rt *dockerrt.Runtime, asJSON bool) error {
	out, err := regctl(ctx, rt, "stats")
	if err != nil {
		return err
	}
	var stats []struct {
		Ecosystem string `json:"ecosystem"`
		Artifacts int    `json:"artifacts"`
		Bytes     int64  `json:"bytes"`
	}
	if err := json.Unmarshal(out, &stats); err != nil {
		return err
	}
	if asJSON {
		return printJSON(nonNil(stats))
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ECOSYSTEM\tARTIFACTS\tSIZE")
	var n int
	var b int64
	for _, s := range stats {
		fmt.Fprintf(tw, "%s\t%d\t%s\n", s.Ecosystem, s.Artifacts, human(s.Bytes))
		n += s.Artifacts
		b += s.Bytes
	}
	fmt.Fprintf(tw, "total\t%d\t%s\n", n, human(b))
	return tw.Flush()
}

// parseAge accepts 30d, 12h, 2w, or a Go duration.
func parseAge(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.Atoi(strings.TrimRight(s, "dw")); err == nil {
		switch {
		case strings.HasSuffix(s, "d"):
			return time.Duration(n) * 24 * time.Hour, nil
		case strings.HasSuffix(s, "w"):
			return time.Duration(n) * 7 * 24 * time.Hour, nil
		}
	}
	return time.ParseDuration(s)
}

func confirm(msg string, yes bool) error {
	if yes {
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("%s: pass --yes to confirm", msg)
	}
	fmt.Fprintf(os.Stderr, "%s. Continue? [y/N] ", msg)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return errors.New("not confirmed")
	}
	return nil
}

// regLock serialises purge/reset on this host.
func regLock() (func(), error) {
	dd, err := dataDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(dd, "registry")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another msbx cache purge/reset is running")
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
}

func cachePurge(ctx context.Context, rt *dockerrt.Runtime, args []string) error {
	fs := newFlagSet("cache purge")
	eco := fs.String("ecosystem", "all", "npm, pypi, go, cargo, debian or all")
	pkg := fs.String("package", "", "only this package (PURL without version, e.g. pkg:npm/left-pad)")
	older := fs.String("older-than", "", "only artifacts fetched longer ago than this (30d, 12h, 2w)")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	_ = fs.Parse(args)
	if *eco != "all" {
		if _, ok := registry.Ecosystems[*eco]; !ok {
			return fmt.Errorf("--ecosystem: one of %s or all", strings.Join(registry.SortedEcosystems(), ", "))
		}
	}
	age, err := parseAge(*older)
	if err != nil {
		return fmt.Errorf("--older-than: %w", err)
	}
	ra := []string{"purge", "--ecosystem", *eco}
	if *pkg != "" {
		if !strings.HasPrefix(*pkg, "pkg:") || strings.Contains(*pkg, "@") {
			return errors.New("--package takes a PURL without version, e.g. pkg:npm/left-pad")
		}
		ra = append(ra, "--package", *pkg)
	}
	if age > 0 {
		ra = append(ra, "--older-than", age.String())
	}
	dry, err := regctl(ctx, rt, append(ra, "--dry-run")...)
	if err != nil {
		return err
	}
	var plan []struct {
		PURL   string `json:"purl"`
		Status string `json:"status"`
		Bytes  int64  `json:"bytes"`
	}
	_ = json.Unmarshal(dry, &plan)
	if len(plan) == 0 {
		fmt.Println("nothing to purge")
		return nil
	}
	var total int64
	for _, p := range plan {
		total += p.Bytes
	}
	if err := confirm(fmt.Sprintf("purge %d cached versions (%s)", len(plan), human(total)), *yes); err != nil {
		return err
	}
	unlock, err := regLock()
	if err != nil {
		return err
	}
	defer unlock()
	out, err := regctl(ctx, rt, ra...)
	if err != nil {
		return err
	}
	_ = json.Unmarshal(out, &plan)
	ok := 0
	for _, p := range plan {
		if p.Status == "deleted" {
			ok++
		} else {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", p.PURL, p.Status)
		}
	}
	fmt.Printf("purged %d of %d versions. Cooldown still applies: purging never lets a too-young version through (ages come from upstream metadata).\n", ok, len(plan))
	return nil
}

// cacheReset: stop the proxy, wipe the cache and its database, recreate
// with the right ownership, restart. Running VMs get 503s from their front
// meanwhile (a clean error, retried by package managers).
func cacheReset(ctx context.Context, rt *dockerrt.Runtime, args []string) error {
	fs := newFlagSet("cache reset")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	_ = fs.Parse(args)
	if err := confirm("delete the whole registry cache and its database", *yes); err != nil {
		return err
	}
	unlock, err := regLock()
	if err != nil {
		return err
	}
	defer unlock()
	if hostMode() {
		if out, err := exec.CommandContext(ctx, "sudo", "-n", hostLauncher(), "host-registry", "--reset").CombinedOutput(); err != nil {
			return fmt.Errorf("reset: %v: %s", err, strings.TrimSpace(string(out)))
		}
		cfg, err := config.Load(config.DetectHost(), "", nil)
		if err != nil {
			return err
		}
		dd, err := dataDir()
		if err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(dd, "registry", "host-config.yaml")) // force the restart
		if err := hostRegistryEnsure(ctx, dd, cfg.Registries); err != nil {
			return err
		}
		fmt.Println("registry cache reset")
		return nil
	}
	st, err := rt.Inspect(ctx, registry.Container)
	if err == nil {
		if err := rt.Stop(ctx, st.ID, 10*time.Second); err != nil {
			return err
		}
		if err := rt.Remove(ctx, st.ID); err != nil {
			return err
		}
	} else if !errors.Is(err, dockerrt.ErrNoContainer) {
		return err
	}
	// Wipe as the proxy's uid, keeping the volume (and its ownership).
	_, errOut, code, err := rt.Run(ctx, dockerrt.RunnerSpec{
		Name: "msbx-registry-reset", Image: dockerrt.DefaultImage, Tool: true, User: "10003:10003",
		Args: []string{}, CPUs: 1, MemBytes: 256 << 20, Pids: 32,
		Binds: []mount.Mount{{Type: mount.TypeVolume, Source: registry.Volume, Target: registry.CacheDir}},
	}.WithEntrypoint("/bin/sh", "-c", "find "+registry.CacheDir+" -mindepth 1 -delete"))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("wiping the cache: %s", errOut)
	}
	cfg, err := config.Load(config.DetectHost(), "", nil)
	if err != nil {
		return err
	}
	dd, err := dataDir()
	if err != nil {
		return err
	}
	if err := registry.Ensure(ctx, rt, dd, dockerrt.DefaultImage, cfg.Registries); err != nil {
		return err
	}
	if err := registry.WaitHealthy(ctx, rt, 30*time.Second); err != nil {
		return err
	}
	fmt.Println("registry cache reset")
	return nil
}

// hostMode: the user's configuration says runtime: host (cache commands act
// on the host-mode registry proxy then).
func hostMode() bool {
	cfg, err := config.Load(config.DetectHost(), "", nil)
	return err == nil && cfg.Runtime == "host"
}
