// Package gitguard watches the git repositories a VM can write (the
// workspace and the read-write shares) for what the host's git would run
// there: hooks, and config keys that run commands (core.fsmonitor,
// core.hooksPath, filters, aliases, ...). DESIGN.md §24.
//
// A baseline is taken before the VM can write (at start, or when a share is
// added); Check compares the repositories with it. In quarantine mode a new
// or changed hook is moved to <git dir>/msbx-quarantine/<time>/, and new
// config entries that are not on a short list of harmless keys are removed
// (the file is saved there first); in warn mode both are only reported.
// Changes to the files a host hook manager runs (core.hooksPath directory,
// .pre-commit-config.yaml) are reported, never touched: they are tracked
// files. After each check the state found (after quarantine) is the new
// baseline: a finding is reported once.
//
// This is detection, not prevention: between a write and the next check
// (seconds), the host's git can run what the guest wrote.
package gitguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ModeQuarantine = "quarantine"
	ModeWarn       = "warn"
	ModeOff        = "off"

	// QuarantineDir: in the git dir (never searched for repositories).
	QuarantineDir = "msbx-quarantine"

	maxDepth   = 8      // below a root
	maxEntries = 200000 // per discovery, all roots together
	maxHash    = 16 << 20
)

// Not searched for nested repositories: dependency and build trees, large
// and not where the host's git runs.
var skipDirs = map[string]bool{
	"node_modules": true, ".venv": true, "venv": true, "__pycache__": true, ".tox": true,
	".mypy_cache": true, ".pytest_cache": true, ".next": true, ".cache": true, "target": true,
}

// State is the guard of one VM: its roots, the baseline and the findings.
type State struct {
	Roots    []string          `json:"roots"`
	Mode     string            `json:"mode"`
	Repos    map[string]*Repo  `json:"repos"`     // by git dir
	GitFiles map[string]string `json:"git_files"` // .git file or symlink -> fingerprint
	Findings []Finding         `json:"findings"`
	Seen     int               `json:"seen"` // findings already shown

	git string // the host's git ("" when absent: config compared as bytes)
}

// Repo is the baseline of one git dir.
type Repo struct {
	Hooks   map[string]string   `json:"hooks"`   // name -> fingerprint; "." the hooks dir itself
	Config  map[string][]string `json:"config"`  // file (relative to the git dir) -> "key\x00value", sorted
	Raw     map[string]string   `json:"raw"`     // file -> hash of its bytes
	Watched map[string]string   `json:"watched"` // tracked files a host hook manager runs -> fingerprint
}

// Finding is one change reported.
type Finding struct {
	Time     time.Time `json:"time"`
	Repo     string    `json:"repo"` // git dir
	Kind     string    `json:"kind"` // hook, config, git-file, watched
	Path     string    `json:"path"`
	Detail   string    `json:"detail"`
	Saved    string    `json:"saved,omitempty"` // where the original was moved or copied
	Restored bool      `json:"restored,omitempty"`
}

func (f Finding) String() string {
	s := f.Path + ": " + f.Detail
	if f.Saved != "" {
		s += " (original in " + f.Saved + ")"
	}
	if f.Restored {
		s += " [restored]"
	}
	return s
}

// New takes the baseline of roots (absolute, clean directories).
func New(roots []string, mode string) *State {
	s := &State{Mode: mode, Repos: map[string]*Repo{}, GitFiles: map[string]string{}}
	s.init()
	for _, r := range roots {
		s.AddRoot(r)
	}
	return s
}

func (s *State) init() {
	if s.Repos == nil {
		s.Repos = map[string]*Repo{}
	}
	if s.GitFiles == nil {
		s.GitFiles = map[string]string{}
	}
	s.git, _ = exec.LookPath("git")
}

// Load reads a state saved by Save (nil, nil when there is none).
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.init()
	return &s, nil
}

// Save writes the state (0600, atomically).
func (s *State) Save(path string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Rebase keeps the findings of an earlier state and takes a new baseline
// (a new start of the VM: what changed while it was stopped is the host's).
func (s *State) Rebase(roots []string, mode string) {
	s.Mode, s.Roots, s.Repos, s.GitFiles = mode, nil, map[string]*Repo{}, map[string]string{}
	s.init()
	for _, r := range roots {
		s.AddRoot(r)
	}
}

// AddRoot adds a directory the VM can write, after taking its baseline.
func (s *State) AddRoot(root string) {
	for _, r := range s.Roots {
		if r == root {
			return
		}
	}
	s.Roots = append(s.Roots, root)
	f := s.discover([]string{root})
	for gd := range f.gitDirs {
		if _, ok := s.Repos[gd]; !ok {
			s.Repos[gd] = s.scanRepo(gd)
		}
	}
	for p, fp := range f.links {
		s.GitFiles[p] = fp
	}
}

// RemoveRoot forgets a directory the VM no longer reaches.
func (s *State) RemoveRoot(root string) {
	out := s.Roots[:0]
	for _, r := range s.Roots {
		if r != root {
			out = append(out, r)
		}
	}
	s.Roots = out
	for gd := range s.Repos {
		if under(gd, root) && !s.inside(gd) {
			delete(s.Repos, gd)
		}
	}
	for p := range s.GitFiles {
		if under(p, root) && !s.inside(p) {
			delete(s.GitFiles, p)
		}
	}
}

// Unseen returns the findings not shown yet, and marks them shown.
func (s *State) Unseen() []Finding {
	if s.Seen > len(s.Findings) {
		s.Seen = len(s.Findings)
	}
	out := append([]Finding(nil), s.Findings[s.Seen:]...)
	s.Seen = len(s.Findings)
	return out
}

// Check compares the roots with the baseline, acts on what changed (mode),
// and makes the result the new baseline. It returns the new findings.
func (s *State) Check() []Finding {
	now := time.Now()
	f := s.discover(s.Roots)
	var out []Finding
	add := func(x Finding) {
		x.Time = now
		out = append(out, x)
	}
	paths := make([]string, 0, len(f.links))
	for p := range f.links {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		fp := f.links[p]
		if old, ok := s.GitFiles[p]; ok && old == fp {
			continue
		}
		s.GitFiles[p] = fp
		// One pointing inside the roots: its git dir is checked like any.
		if t := f.targets[p]; t == "" || !s.inside(t) {
			add(Finding{Repo: p, Kind: "git-file", Path: p,
				Detail: "a .git file or link written in the VM points outside the shared directories (" + f.targets[p] + "); host git there uses that repository's hooks and config"})
		}
	}
	dirs := make([]string, 0, len(f.gitDirs))
	for gd := range f.gitDirs {
		dirs = append(dirs, gd)
	}
	sort.Strings(dirs)
	q := ""
	quarantine := func(gd string) string {
		if q == "" {
			q = now.Format("20060102-150405")
		}
		return filepath.Join(gd, QuarantineDir, q)
	}
	for _, gd := range dirs {
		cur := s.scanRepo(gd)
		old := s.Repos[gd]
		acted := false
		for _, x := range s.compare(gd, old, cur, quarantine, &acted) {
			add(x)
		}
		if acted {
			cur = s.scanRepo(gd) // the state after quarantine
		}
		s.Repos[gd] = cur
	}
	s.Findings = append(s.Findings, out...)
	return out
}

func (s *State) compare(gd string, old, cur *Repo, qdir func(string) string, acted *bool) []Finding {
	var out []Finding
	if old == nil {
		old = &Repo{}
	}
	act := s.Mode == ModeQuarantine
	verb := "new"
	if len(old.Hooks) > 0 || len(old.Config) > 0 {
		verb = "new or changed"
	}
	hd := filepath.Join(gd, "hooks")
	// The hooks dir replaced (a symlink, a file): everything in it is the guest's.
	if fp, ofp := cur.Hooks["."], old.Hooks["."]; fp != "" && fp != "d" && fp != ofp {
		x := Finding{Repo: gd, Kind: "hook", Path: hd, Detail: "the hooks directory was replaced (" + strings.SplitN(fp, ":", 2)[0] + ")"}
		if act {
			dst := filepath.Join(qdir(gd), "hooks")
			if err := s.moveAside(hd, dst); err != nil {
				x.Detail += "; not quarantined: " + err.Error()
			} else {
				if d, err := s.openDir(gd); err == nil {
					_ = unix.Mkdirat(int(d.Fd()), "hooks", 0o755)
					d.Close()
				}
				x.Saved, *acted = dst, true
				x.Detail += "; quarantined"
			}
		}
		out = append(out, x)
	} else {
		names := sortedKeys(cur.Hooks)
		for _, n := range names {
			if n == "." || cur.Hooks[n] == old.Hooks[n] {
				continue
			}
			p := filepath.Join(hd, n)
			x := Finding{Repo: gd, Kind: "hook", Path: p, Detail: "hook " + verb + " (git on the host runs it)"}
			if act {
				dst := filepath.Join(qdir(gd), "hooks", n)
				if err := s.moveAside(p, dst); err != nil {
					x.Detail += "; not quarantined: " + err.Error()
				} else {
					x.Saved, *acted = dst, true
					x.Detail += "; quarantined"
				}
			}
			out = append(out, x)
		}
	}
	for _, file := range sortedKeys(cur.Raw) {
		p := filepath.Join(gd, file)
		if s.git == "" {
			if cur.Raw[file] != old.Raw[file] {
				out = append(out, Finding{Repo: gd, Kind: "config", Path: p, Detail: "config " + verb + " (git is not installed on the host to tell which keys; nothing removed)"})
			}
			continue
		}
		had := map[string]bool{}
		for _, e := range old.Config[file] {
			had[e] = true
		}
		var bad []string
		for _, e := range cur.Config[file] {
			k, v, _ := strings.Cut(e, "\x00")
			if !had[e] && !SafeKey(k, v) {
				bad = append(bad, e)
			}
		}
		if len(bad) == 0 {
			continue
		}
		var keys []string
		for _, e := range bad {
			k, v, _ := strings.Cut(e, "\x00")
			keys = append(keys, k+"="+shorten(v))
		}
		x := Finding{Repo: gd, Kind: "config", Path: p, Detail: "config entries that run commands or redirect git: " + strings.Join(keys, ", ")}
		if act {
			dst := filepath.Join(qdir(gd), file)
			if err := s.unsetEntries(p, dst, bad); err != nil {
				x.Detail += "; not removed: " + err.Error()
			} else {
				x.Saved, *acted = dst, true
				x.Detail += "; removed"
			}
		}
		out = append(out, x)
	}
	for _, p := range sortedKeys(cur.Watched) {
		if ofp, ok := old.Watched[p]; ok && ofp != cur.Watched[p] {
			out = append(out, Finding{Repo: gd, Kind: "watched", Path: p,
				Detail: "changed in the VM; a hook manager installed on the host runs it: review before committing on the host"})
		}
	}
	return out
}

// Restore puts back what finding i quarantined, and takes it into the
// baseline.
func (s *State) Restore(i int) error {
	if i < 0 || i >= len(s.Findings) {
		return fmt.Errorf("no finding %d", i+1)
	}
	f := &s.Findings[i]
	if f.Saved == "" || f.Restored {
		return fmt.Errorf("finding %d: nothing to restore", i+1)
	}
	if f.Kind != "hook" && f.Kind != "config" {
		return fmt.Errorf("finding %d: nothing to restore", i+1)
	}
	if err := s.restoreFile(f); err != nil {
		return err
	}
	f.Restored = true
	if _, ok := s.Repos[f.Repo]; ok {
		s.Repos[f.Repo] = s.scanRepo(f.Repo)
	}
	return nil
}

// ---- discovery ----

type found struct {
	gitDirs map[string]bool
	links   map[string]string // .git file or symlink -> fingerprint
	targets map[string]string // .git file or symlink -> the git dir it names (resolved; "" unreadable)
}

func (s *State) discover(roots []string) found {
	f := found{gitDirs: map[string]bool{}, links: map[string]string{}, targets: map[string]string{}}
	n := 0
	for _, root := range roots {
		depth0 := strings.Count(root, "/")
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() && p != root {
					return fs.SkipDir
				}
				return nil
			}
			if n++; n > maxEntries {
				return fs.SkipAll
			}
			if p == root {
				return nil
			}
			name := d.Name()
			if name == ".git" {
				if d.IsDir() {
					f.gitDirs[p] = true
					return fs.SkipDir
				}
				f.links[p], f.targets[p] = linkInfo(p)
				return nil
			}
			if d.IsDir() && (skipDirs[name] || name == QuarantineDir || strings.Count(p, "/")-depth0 >= maxDepth) {
				return fs.SkipDir
			}
			return nil
		})
	}
	// Git dirs named by .git files or links inside the roots (submodules,
	// worktrees, a moved .git), and the common dir of a linked one.
	for _, t := range f.targets {
		if t != "" && s.inside(t) && isDir(t) {
			f.gitDirs[t] = true
		}
	}
	for gd := range f.gitDirs {
		if b, err := readSmall(filepath.Join(gd, "commondir")); err == nil {
			c := strings.TrimSpace(string(b))
			if !filepath.IsAbs(c) {
				c = filepath.Join(gd, c)
			}
			if r, err := filepath.EvalSymlinks(c); err == nil && s.inside(r) && isDir(r) {
				f.gitDirs[r] = true
			}
		}
	}
	return f
}

// linkInfo: a .git that is not a directory: a symlink (git follows it) or
// a "gitdir: PATH" file.
func linkInfo(p string) (fp, target string) {
	fi, err := os.Lstat(p)
	if err != nil {
		return "missing", ""
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		l, _ := os.Readlink(p)
		t, _ := filepath.EvalSymlinks(p)
		return "l:" + l, t
	}
	if !fi.Mode().IsRegular() {
		return "o:" + fi.Mode().String(), ""
	}
	b, err := readSmall(p)
	if err != nil {
		return "unreadable", ""
	}
	fp = "f:" + hashBytes(b)
	line, _, _ := strings.Cut(string(b), "\n")
	g, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:")
	if !ok {
		return fp, ""
	}
	g = strings.TrimSpace(g)
	if !filepath.IsAbs(g) {
		g = filepath.Join(filepath.Dir(p), g)
	}
	t, err := filepath.EvalSymlinks(g)
	if err != nil {
		return fp, filepath.Clean(g)
	}
	return fp, t
}

func (s *State) inside(p string) bool {
	for _, r := range s.Roots {
		if under(p, r) {
			return true
		}
	}
	return false
}

func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// ---- one repository ----

func (s *State) scanRepo(gd string) *Repo {
	r := &Repo{Hooks: map[string]string{}, Config: map[string][]string{}, Raw: map[string]string{}, Watched: map[string]string{}}
	hd := filepath.Join(gd, "hooks")
	if fi, err := os.Lstat(hd); err == nil {
		r.Hooks["."] = fingerprint(hd, fi)
		if ents, err := os.ReadDir(hd); err == nil {
			for _, e := range ents {
				if strings.HasSuffix(e.Name(), ".sample") {
					continue
				}
				p := filepath.Join(hd, e.Name())
				if fi, err := os.Lstat(p); err == nil {
					r.Hooks[e.Name()] = fingerprint(p, fi)
				}
			}
		}
	}
	files := []string{"config", "config.worktree"}
	if ms, _ := filepath.Glob(filepath.Join(gd, "worktrees", "*", "config.worktree")); ms != nil {
		for _, m := range ms {
			rel, _ := filepath.Rel(gd, m)
			files = append(files, rel)
		}
	}
	for _, file := range files {
		p := filepath.Join(gd, file)
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		r.Raw[file] = hashFile(p)
		if s.git != "" {
			r.Config[file] = s.readConfig(p)
		}
	}
	s.watched(gd, r)
	return r
}

// watched: the files a hook manager installed on the host runs, which the
// guest can edit (tracked files): the core.hooksPath directory inside the
// worktree (and, for husky's ".husky/_", .husky itself), and
// .pre-commit-config.yaml when pre-commit's hook is installed.
func (s *State) watched(gd string, r *Repo) {
	if filepath.Base(gd) != ".git" {
		return
	}
	wt := filepath.Dir(gd)
	add := func(p string) {
		if fi, err := os.Lstat(p); err == nil && !fi.IsDir() && s.inside(p) {
			r.Watched[p] = fingerprint(p, fi)
		}
	}
	for _, e := range r.Config["config"] {
		k, v, _ := strings.Cut(e, "\x00")
		if k != "core.hookspath" || v == "" {
			continue
		}
		d := v
		if !filepath.IsAbs(d) {
			d = filepath.Join(wt, d)
		}
		dirs := []string{d}
		if filepath.Base(d) == "_" {
			dirs = append(dirs, filepath.Dir(d))
		}
		for _, d := range dirs {
			if ents, err := os.ReadDir(d); err == nil {
				for _, e := range ents {
					add(filepath.Join(d, e.Name()))
				}
			}
		}
	}
	for n, fp := range r.Hooks {
		if n == "." || !strings.HasPrefix(fp, "f:") {
			continue
		}
		if b, err := readSmall(filepath.Join(gd, "hooks", n)); err == nil &&
			(bytes.Contains(b, []byte("File generated by pre-commit")) || bytes.Contains(b, []byte("pre-commit.com"))) {
			add(filepath.Join(wt, ".pre-commit-config.yaml"))
			add(filepath.Join(wt, ".pre-commit-config.yml"))
			break
		}
	}
}

// gitEnv: git reading a file the guest wrote: no system or global config,
// no repository discovery (it runs in /).
func gitEnv() []string {
	return []string{"PATH=/usr/bin:/bin:/usr/local/bin", "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CEILING_DIRECTORIES=/", "LC_ALL=C"}
}

func (s *State) runGit(args ...string) ([]byte, error) { return s.runGitWith(nil, args...) }

func (s *State) runGitWith(set func(*exec.Cmd), args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.git, args...)
	cmd.Dir, cmd.Env = "/", gitEnv()
	if set != nil {
		set(cmd)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// readConfig: the entries of one config file as git reads them (includes
// not followed: include.* is itself flagged). nil when git refuses the file
// (the host's git would refuse it too).
func (s *State) readConfig(p string) []string {
	out, err := s.runGit("config", "--file", p, "--list", "--null", "--no-includes")
	if err != nil {
		return nil
	}
	var es []string
	for _, e := range strings.Split(string(out), "\x00") {
		if e == "" {
			continue
		}
		k, v, _ := strings.Cut(e, "\n")
		es = append(es, k+"\x00"+v)
	}
	sort.Strings(es)
	return es
}

// ---- small helpers ----

// fingerprint: type, exec bits and content hash. A symlink's target content
// is hashed too (git follows it). Only regular files are opened (a FIFO
// would block).
func fingerprint(p string, fi os.FileInfo) string {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		l, _ := os.Readlink(p)
		h := ""
		if t, err := os.Stat(p); err == nil && t.Mode().IsRegular() {
			h = hashFile(p)
		}
		return "l:" + l + ":" + h
	case fi.IsDir():
		return "d"
	case fi.Mode().IsRegular():
		return fmt.Sprintf("f:%o:%s", fi.Mode().Perm()&0o111, hashFile(p))
	default:
		return "o:" + fi.Mode().String()
	}
}

func hashFile(p string) string {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		// A symlink (O_NOFOLLOW): hash what it names, if a regular file.
		if t, serr := os.Stat(p); serr == nil && t.Mode().IsRegular() {
			if f, err = os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0); err != nil {
				return "unreadable"
			}
		} else {
			return "unreadable"
		}
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "not-a-file"
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHash)); err != nil {
		return "unreadable"
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func hashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:32]
}

func readSmall(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func shorten(v string) string {
	v = strings.ReplaceAll(v, "\n", " ")
	if len(v) > 60 {
		return v[:57] + "..."
	}
	return v
}
