package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/homeprofile"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// The host's home profile (internal/homeprofile) and Claude Code state.
//
// Claude Code's config dir is on the cache disk (/var/cache/msbx/claude,
// CLAUDE_CONFIG_DIR) when there is one: sessions survive msbx rm. At every
// start the host sends the profile; the managed part of the Claude dir
// (settings, hooks, skills, plugins...) is removed and replaced from it,
// so whatever the agent changed there does not outlive the VM run. Nothing
// goes back to the host except an explicit `msbx claude export` of the
// transcripts.
//
// Installing and exporting run in a child process as the guest user, never
// as root: a symlink the agent planted in its home cannot turn the install
// into a root write elsewhere, nor the export into a root read.

const (
	claudeCacheDir = CacheMount + "/claude"
	t3CacheDir     = CacheMount + "/t3"
	agentsMD       = "/etc/msbx/AGENTS.md"
	manifestName   = ".msbx-home-manifest"
)

// claudeDir: where the guest's Claude Code keeps its config and sessions.
func claudeDir(cfg *proto.GuestConfig, home string) string {
	if cacheReady && cfg.ClaudeState {
		return claudeCacheDir
	}
	return filepath.Join(home, ".claude")
}

// t3Dir: where the guest's T3 Code keeps its data. T3 finds it as ~/.t3 (its
// SSH launcher hardcodes $HOME/.t3), so on the cache disk ~/.t3 links there.
func t3Dir(cfg *proto.GuestConfig, home string) string {
	if cacheReady && cfg.T3State != "" {
		return t3CacheDir
	}
	return filepath.Join(home, ".t3")
}

func guestHome(cfg *proto.GuestConfig) string { return envGet(buildEnv(cfg), "HOME") }

// selfExe: this binary (the boot disk is unreachable by path after
// switch_root; /proc/self/exe still is).
const selfExe = "/proc/self/exe"

// runAsUser runs this binary in a child mode as the guest user, stdin from
// in (may be nil), stdout to out (may be nil); returns stderr on failure.
func runAsUser(cfg *proto.GuestConfig, args []string, in io.Reader, out io.Writer) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		return err
	}
	_, waitCh, err := reap.spawn(selfExe, append([]string{"msbx-init"}, args...), &syscall.ProcAttr{
		Dir:   "/",
		Env:   []string{"PATH=" + defaultPath},
		Files: []uintptr{inR.Fd(), outW.Fd(), errW.Fd()},
		Sys: &syscall.SysProcAttr{
			Setsid:     true,
			Credential: &syscall.Credential{Uid: cfg.UID, Gid: cfg.GID, Groups: []uint32{}},
		},
	})
	inR.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		errR.Close()
		return err
	}
	go func() {
		if in != nil {
			_, _ = io.Copy(inW, in)
		}
		inW.Close()
	}()
	var stderr bytes.Buffer
	done := make(chan struct{})
	go func() { _, _ = io.Copy(&stderr, io.LimitReader(errR, 64<<10)); errR.Close(); close(done) }()
	if out != nil {
		_, _ = io.Copy(out, outR)
	} else {
		_, _ = io.Copy(io.Discard, outR)
	}
	outR.Close()
	<-done
	if code := exitCode(<-waitCh); code != 0 {
		return fmt.Errorf("%s (exit %d)", strings.TrimSpace(stderr.String()), code)
	}
	return nil
}

// handleHomeSync: OpHomeSync on the session agent.
func (a *agent) handleHomeSync(conn *session.Conn, req *session.Request) {
	if req.Bytes < 0 || req.Bytes > homeprofile.MaxTotal+(4<<20) {
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "profile too large"})
		return
	}
	if err := conn.WriteJSON(session.FrameCtrl, session.Response{OK: true}); err != nil {
		return
	}
	var buf bytes.Buffer
	for {
		typ, p, err := conn.ReadFrame()
		if err != nil {
			return
		}
		if typ != session.FrameStdin {
			continue
		}
		if len(p) == 0 {
			break
		}
		if int64(buf.Len()+len(p)) > req.Bytes {
			_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "more data than announced"})
			return
		}
		buf.Write(p)
	}
	home := guestHome(a.cfg)
	cd := claudeDir(a.cfg, home)
	if home == "" || home == "/" {
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "the guest user has no home directory"})
		return
	}
	_ = mkdirOwned(home, int(a.cfg.UID), int(a.cfg.GID))
	err := runAsUser(a.cfg, []string{"home-install", "--home", home, "--claude", cd}, &buf, nil)
	if err != nil {
		_ = conn.WriteJSON(session.FrameCtrl, session.Response{Error: "home install: " + err.Error()})
		return
	}
	_ = conn.WriteJSON(session.FrameCtrl, session.Response{OK: true, Bytes: uint64(buf.Len())})
}

// handleClaudeExport: OpClaudeExport, a tar of the transcripts.
func (a *agent) handleClaudeExport(conn *session.Conn) {
	cd := claudeDir(a.cfg, guestHome(a.cfg))
	if err := conn.WriteJSON(session.FrameCtrl, session.Response{OK: true}); err != nil {
		return
	}
	w := &frameWriter{conn: conn}
	err := runAsUser(a.cfg, []string{"claude-export", "--claude", cd}, nil, w)
	code := 0
	if err != nil {
		code = 1
		_ = conn.WriteFrame(session.FrameStderr, []byte(err.Error()))
	}
	b, _ := json.Marshal(session.Exit{Code: code})
	_ = conn.WriteFrame(session.FrameExit, b)
}

type frameWriter struct{ conn *session.Conn }

func (f *frameWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := len(p)
		if c > 256<<10 {
			c = 256 << 10
		}
		if err := f.conn.WriteFrame(session.FrameStdout, p[:c]); err != nil {
			return n, err
		}
		n += c
		p = p[c:]
	}
	return n, nil
}

// ---- child modes (run as the guest user) ----

func childFlags(args []string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		m[strings.TrimPrefix(args[i], "--")] = args[i+1]
	}
	return m
}

// homeInstall: reset the managed config, install the profile from stdin.
func homeInstall(args []string) error {
	f := childFlags(args)
	home, cd := f["home"], f["claude"]
	if !filepath.IsAbs(home) || !filepath.IsAbs(cd) {
		return errors.New("bad arguments")
	}
	unix.Umask(0o022)
	data, err := io.ReadAll(io.LimitReader(os.Stdin, homeprofile.MaxTotal+(4<<20)))
	if err != nil {
		return err
	}
	type entry struct {
		dst   string
		mode  os.FileMode
		data  []byte
		dir   bool
		link  string // symlink target (relative, inside the same tree)
		mtime time.Time
	}
	var ents []entry
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean(h.Name)
		if name != h.Name && name+"/" != h.Name || strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
			return fmt.Errorf("bad entry %q", h.Name)
		}
		var dst string
		switch {
		case name == "claude":
			dst = cd
		case strings.HasPrefix(name, "claude/"):
			dst = filepath.Join(cd, strings.TrimPrefix(name, "claude/"))
		case strings.HasPrefix(name, "home/"):
			dst = filepath.Join(home, strings.TrimPrefix(name, "home/"))
		default:
			return fmt.Errorf("bad entry %q", h.Name)
		}
		root := cd
		if strings.HasPrefix(name, "home/") {
			root = home
		}
		switch h.Typeflag {
		case tar.TypeSymlink:
			t := h.Linkname
			res := filepath.Clean(filepath.Join(filepath.Dir(dst), t))
			if filepath.IsAbs(t) || (res != root && !strings.HasPrefix(res, root+"/")) {
				return fmt.Errorf("bad link %q -> %q", h.Name, t)
			}
			ents = append(ents, entry{dst: dst, link: t})
		case tar.TypeDir:
			ents = append(ents, entry{dst: dst, dir: true})
		case tar.TypeReg:
			b, err := io.ReadAll(io.LimitReader(tr, homeprofile.MaxProjectFile+1))
			if err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			ents = append(ents, entry{dst: dst, mode: mode, data: b, mtime: h.ModTime})
		default:
			return fmt.Errorf("bad entry type in %q", h.Name)
		}
	}
	if err := os.MkdirAll(cd, 0o700); err != nil {
		return err
	}
	// Reset: the managed Claude config, and the files a previous profile
	// put in the home directory.
	for _, m := range homeprofile.ManagedClaude {
		if err := os.RemoveAll(filepath.Join(cd, m)); err != nil {
			return err
		}
	}
	manifest := filepath.Join(cd, manifestName)
	if b, err := os.ReadFile(manifest); err == nil {
		for _, rel := range strings.Split(string(b), "\n") {
			if rel != "" && !strings.Contains(rel, "..") && !strings.HasPrefix(rel, "/") {
				_ = os.Remove(filepath.Join(home, rel))
			}
		}
	}
	var installed []string
	// Agent instruction files: the user's own (from the profile) get the
	// sandbox instructions appended; absent ones are linked to them.
	instr := map[string]bool{
		filepath.Join(cd, "CLAUDE.md"):           false,
		filepath.Join(home, "AGENTS.md"):         false,
		filepath.Join(home, ".codex/AGENTS.md"):  false,
		filepath.Join(home, ".gemini/GEMINI.md"): false,
	}
	for _, e := range ents {
		if e.dir {
			if err := os.MkdirAll(e.dst, 0o755); err != nil {
				return err
			}
			continue
		}
		project := strings.HasPrefix(e.dst, filepath.Join(cd, "projects")+"/")
		if e.link != "" {
			if err := os.MkdirAll(filepath.Dir(e.dst), 0o755); err != nil {
				return err
			}
			if project {
				if _, err := os.Lstat(e.dst); err == nil {
					continue // the guest's own file or link stays
				}
			}
			_ = os.Remove(e.dst)
			if err := os.Symlink(e.link, e.dst); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(e.dst), 0o755); err != nil {
			return err
		}
		if project {
			// home.claude_project: the newer copy wins, so sessions continued
			// in the guest are not overwritten at the next start.
			if fi, err := os.Lstat(e.dst); err == nil && !fi.ModTime().Truncate(time.Second).Before(e.mtime.Truncate(time.Second)) {
				continue
			}
			e.mode = 0o600
		}
		if e.dst == filepath.Join(cd, homeprofile.ClaudeCredentials) {
			// The login: seeded once. The guest's Claude refreshes its own
			// tokens; overwriting them at every start would undo that.
			if _, err := os.Lstat(e.dst); err == nil {
				continue
			}
			e.mode = 0o600
		}
		_ = os.Remove(e.dst) // whatever is there (a symlink included) is replaced, not followed
		fh, err := os.OpenFile(e.dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, e.mode)
		if err != nil {
			return err
		}
		_, werr := fh.Write(e.data)
		cerr := fh.Close()
		if werr != nil || cerr != nil {
			return errors.Join(werr, cerr)
		}
		if project {
			_ = os.Chtimes(e.dst, e.mtime, e.mtime)
		}
		if rel, err := filepath.Rel(home, e.dst); err == nil && !strings.HasPrefix(rel, "..") && !strings.HasPrefix(e.dst, cd+"/") {
			installed = append(installed, rel)
		}
		if _, ok := instr[e.dst]; ok {
			instr[e.dst] = true
		}
	}
	// The sandbox instructions always reach the agents: after the user's own
	// file, or as the whole file (a link), unless something else is there.
	if sb, err := os.ReadFile(agentsMD); err == nil {
		for dst, fromProfile := range instr {
			if fromProfile {
				fh, err := os.OpenFile(dst, os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW, 0)
				if err != nil {
					return err
				}
				_, _ = fh.Write(append([]byte("\n\n---\n\n"), sb...))
				fh.Close()
			} else if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
				if os.MkdirAll(filepath.Dir(dst), 0o755) == nil {
					_ = os.Symlink(agentsMD, dst)
				}
			}
		}
	}
	return os.WriteFile(manifest, []byte(strings.Join(installed, "\n")+"\n"), 0o600)
}

// claudeExport: projects/**/*.jsonl, and the auto-memory files
// (projects/<key>/memory/*.md, for msbx claude memory), as a tar on stdout.
// Regular files only; symlinks are skipped, never followed.
func claudeExport(args []string) error {
	cd := childFlags(args)["claude"]
	root := filepath.Join(cd, "projects")
	tw := tar.NewWriter(os.Stdout)
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !(strings.HasSuffix(p, ".jsonl") || isMemoryFile(root, p)) {
			return nil
		}
		fh, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil
		}
		defer fh.Close()
		st, err := fh.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return nil
		}
		if total += st.Size(); total > 1<<30 {
			return errors.New("more than 1 GiB of transcripts")
		}
		rel, _ := filepath.Rel(cd, p)
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: filepath.ToSlash(rel), Mode: 0o600, Size: st.Size(), ModTime: st.ModTime()}); err != nil {
			return err
		}
		_, err = io.CopyN(tw, fh, st.Size())
		return err
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// isMemoryFile: <projects>/<key>/memory/<name>.md.
func isMemoryFile(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	c := strings.Split(rel, string(filepath.Separator))
	return err == nil && len(c) == 3 && c[1] == "memory" && strings.HasSuffix(c[2], ".md")
}

// childMain: the init binary started in a child mode. Returns false if
// args are not a child mode.
func childMain() bool {
	if len(os.Args) < 2 {
		return false
	}
	var err error
	switch os.Args[1] {
	case "home-install":
		err = homeInstall(os.Args[2:])
	case "claude-export":
		err = claudeExport(os.Args[2:])
	case "t3-workspace-dirs":
		err = t3WorkspaceDirs(os.Args[2:])
	default:
		return false
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
	return true
}

// linkClaudeHome: with Claude state on the cache disk, ~/.claude points
// there too, so absolute paths copied from the host's ~/.claude (plugin
// install paths, statusline scripts) resolve in the guest (same home path).
func linkClaudeHome(cfg *proto.GuestConfig, home string) {
	if home == "" || home == "/" {
		return
	}
	linkHomeDir(cfg, filepath.Join(home, ".claude"), claudeDir(cfg, home))
}

// linkT3Home: with T3 state on the cache disk, ~/.t3 points there. With
// t3_state workspace, ~/.t3/userdata (T3's threads database and keys) also
// points to <workspace>/.t3/userdata: the threads stay with the project on
// the host. The runtime T3 downloads, its tools and worktrees stay on the
// cache disk (worktrees nested in the project would confuse its tools).
func linkT3Home(cfg *proto.GuestConfig, home string) {
	if home == "" || home == "/" || cfg.T3State == "" {
		return
	}
	td := t3Dir(cfg, home)
	linkHomeDir(cfg, filepath.Join(home, ".t3"), td)
	if cfg.T3State != "workspace" {
		unlinkT3Userdata(td)
		return
	}
	if cfg.Workspace == "" {
		logf("t3_state workspace: no workspace; T3's data stays in %s", td)
		return
	}
	ud := filepath.Join(cfg.Workspace, ".t3", "userdata")
	// As the guest user: the workspace is the agent's, a planted symlink
	// must not turn this into a root write.
	if err := runAsUser(cfg, []string{"t3-workspace-dirs", "--workspace", cfg.Workspace}, nil, nil); err != nil {
		logf("t3_state workspace: %s: %v; T3's data stays in %s", ud, err, td)
		return
	}
	if err := mkdirOwned(td, int(cfg.UID), int(cfg.GID)); err != nil {
		logf("t3_state workspace: %v", err)
		return
	}
	linkHomeDir(cfg, filepath.Join(td, "userdata"), ud)
}

// unlinkT3Userdata: back to cache after workspace. ~/.t3/userdata linked to
// the project folder is removed (the link only: the threads stay there), and
// the cache disk's own userdata, moved aside when workspace was turned on,
// comes back if nothing replaced it.
func unlinkT3Userdata(td string) {
	ud := filepath.Join(td, "userdata")
	fi, err := os.Lstat(ud)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return
	}
	target, _ := os.Readlink(ud)
	if err := os.Remove(ud); err != nil {
		logf("t3_state cache: %s: %v", ud, err)
		return
	}
	aside := ud + ".msbx-moved"
	if fi, err := os.Lstat(aside); err == nil && fi.IsDir() {
		_ = os.Rename(aside, ud)
	}
	logf("t3_state cache: %s no longer links to %s (its threads stay there)", ud, target)
}

// t3WorkspaceDirs (child, as the guest user): <workspace>/.t3/userdata,
// 0700. Refuses a symlink or a non-directory on the way.
func t3WorkspaceDirs(args []string) error {
	ws := childFlags(args)["workspace"]
	if !filepath.IsAbs(ws) {
		return errors.New("bad arguments")
	}
	for _, d := range []string{filepath.Join(ws, ".t3"), filepath.Join(ws, ".t3", "userdata")} {
		fi, err := os.Lstat(d)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(d, 0o700); err != nil {
				return err
			}
		case err != nil:
			return err
		case !fi.IsDir():
			return fmt.Errorf("%s is not a directory (a symlink?)", d)
		}
	}
	return nil
}

// linkHomeDir makes link (in the guest home) a symlink to dir, where the
// state is kept. The user, tools and docs look at link, and the profile
// (credentials included) is installed in dir. A directory already there (the
// image's, or from a VM that ran before msbx linked it, on the upper disk) is
// moved aside, not deleted.
func linkHomeDir(cfg *proto.GuestConfig, link, dir string) {
	if dir == link {
		return
	}
	name := link
	if fi, err := os.Lstat(link); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			if t, _ := os.Readlink(link); t == dir {
				return
			}
			_ = os.Remove(link)
		} else {
			aside := link + ".msbx-moved"
			if _, err := os.Lstat(aside); err == nil {
				aside = fmt.Sprintf("%s.%d", aside, time.Now().Unix())
			}
			if err := os.Rename(link, aside); err != nil {
				logf("%s: cannot move the existing one aside: %v", name, err)
				return
			}
			logf("%s existed: moved to %s; %s now links to %s", name, aside, name, dir)
		}
	}
	_ = mkdirOwned(filepath.Dir(link), int(cfg.UID), int(cfg.GID))
	if err := os.Symlink(dir, link); err == nil {
		_ = os.Lchown(link, int(cfg.UID), int(cfg.GID))
	}
}
