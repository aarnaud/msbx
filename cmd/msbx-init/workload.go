package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"msbx/internal/proto"
	"msbx/internal/regguest"
)

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// runWorkload starts cfg.Cmd as cfg.UID/cfg.GID and reaps every child until
// the workload exits. Returns its exit code (128+signal when killed).
func runWorkload(cfg *proto.GuestConfig, host *hostConn) (int, error) {
	if len(cfg.Cmd) == 0 {
		return 0, errors.New("no command (image has no ENTRYPOINT/CMD and none was given)")
	}
	env := buildEnv(cfg)
	path, err := lookPath(cfg.Cmd[0], envGet(env, "PATH"))
	if err != nil {
		return 0, err
	}
	dir := cfg.WorkingDir
	if dir == "" {
		dir = envGet(env, "HOME")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir = "/"
	}

	groups := supplementaryGroups(cfg.UID, cfg.GID)
	console, err := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if err != nil {
		console = os.Stdout
	}
	devnull, _ := os.Open("/dev/null")
	_, waitCh, err := reap.spawn(path, cfg.Cmd, &syscall.ProcAttr{
		Dir:   dir,
		Env:   env,
		Files: []uintptr{devnull.Fd(), console.Fd(), console.Fd()},
		Sys: &syscall.SysProcAttr{
			Setsid:     true,
			Credential: &syscall.Credential{Uid: cfg.UID, Gid: cfg.GID, Groups: groups},
		},
	})
	if err != nil {
		return 0, fmt.Errorf("exec %s: %w", path, err)
	}
	host.event(proto.EventWorkloadStarted)
	return exitCode(<-waitCh), nil
}

// buildEnv: defaults, then the image/config env (later entries win), then
// HOME/USER from /etc/passwd when the config does not set them.
func buildEnv(cfg *proto.GuestConfig) []string {
	m := map[string]string{"PATH": defaultPath, "TERM": "xterm-256color"}
	order := []string{"PATH", "TERM"}
	set := func(k, v string) {
		if _, ok := m[k]; !ok {
			order = append(order, k)
		}
		m[k] = v
	}
	for _, kv := range cfg.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			set(k, v)
		}
	}
	if cacheReady {
		_, imageCargoHome := m["CARGO_HOME"]
		for _, kv := range cacheEnv(imageCargoHome) {
			k, v, _ := strings.Cut(kv, "=")
			set(k, v)
		}
		if cfg.ClaudeState {
			set("CLAUDE_CONFIG_DIR", claudeCacheDir)
		}
	}
	for _, kv := range identityEnv(cfg) {
		k, v, _ := strings.Cut(kv, "=")
		set(k, v)
	}
	if cfg.Registry != "" {
		for _, kv := range regguest.Env(cfg.Registry) {
			k, v, _ := strings.Cut(kv, "=")
			set(k, v)
		}
	}
	name, home := passwdEntry(cfg.UID)
	if name == "" {
		name = cfg.UserName
	}
	if home == "" && name != "" {
		home = "/home/" + name
		if _, err := os.Stat(home); errors.Is(err, os.ErrNotExist) {
			if os.MkdirAll(home, 0o755) == nil {
				_ = os.Chown(home, int(cfg.UID), int(cfg.GID))
			}
		}
	}
	if home == "" {
		home = "/"
	}
	if _, ok := m["HOME"]; !ok {
		set("HOME", home)
	}
	if _, ok := m["USER"]; !ok && name != "" {
		set("USER", name)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+m[k])
	}
	return out
}

func envGet(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if k, v, ok := strings.Cut(env[i], "="); ok && k == key {
			return v
		}
	}
	return ""
}

func lookPath(file, pathEnv string) (string, error) {
	if strings.Contains(file, "/") {
		return file, nil
	}
	if pathEnv == "" {
		pathEnv = defaultPath
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		p := filepath.Join(dir, file)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: not found in PATH (%s)", file, pathEnv)
}

// passwdEntry returns name and home of uid from the image's /etc/passwd.
func passwdEntry(uid uint32) (name, home string) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) >= 6 && p[2] == strconv.FormatUint(uint64(uid), 10) {
			return p[0], p[5]
		}
	}
	return "", ""
}

// supplementaryGroups lists the /etc/group groups naming the user, plus gid.
func supplementaryGroups(uid, gid uint32) []uint32 {
	groups := []uint32{gid}
	name, _ := passwdEntry(uid)
	if name == "" {
		return groups
	}
	f, err := os.Open("/etc/group")
	if err != nil {
		return groups
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) < 4 {
			continue
		}
		for _, m := range strings.Split(p[3], ",") {
			if m == name {
				if g, err := strconv.ParseUint(p[2], 10, 32); err == nil && uint32(g) != gid {
					groups = append(groups, uint32(g))
				}
			}
		}
	}
	return groups
}
