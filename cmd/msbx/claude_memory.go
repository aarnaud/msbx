package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"msbx/internal/homeprofile"
)

// msbx claude memory: this workspace's Claude Code auto-memory
// (~/.claude/projects/<key>/memory/*.md) as the VM's agent left it,
// compared with the host's, and copied to the host only file by file, on
// request, after the user has read the diff. Nothing comes back on its own
// (DESIGN.md §19): the host's Claude Code loads MEMORY.md in every session
// of the project, so what the VM wrote is untrusted until read.

// maxMemoryFile: memory files are short notes; larger ones are not offered.
const maxMemoryFile = 256 << 10

var memoryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.md$`)

type memFile struct {
	Name       string
	Guest      []byte
	Host       []byte
	HostExists bool
}

func (m memFile) state() string {
	switch {
	case !m.HostExists:
		return "new"
	case bytes.Equal(m.Guest, m.Host):
		return "same"
	}
	return "changed"
}

func cmdClaudeMemory(ctx context.Context, args []string) error {
	cf, fs := parseWS("claude memory", args)
	all := fs.Bool("all", false, "import: every new or changed file")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	usage := errors.New("usage: msbx claude memory | msbx claude memory import NAME... | msbx claude memory import --all")
	importing := len(pos) > 0 && pos[0] == "import"
	if len(pos) > 0 && !importing || importing && (len(pos) == 1) == !*all {
		return usage
	}
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	key, ok := homeprofile.ProjectKey(e.ws)
	if !ok {
		return errors.New("the workspace path is too long for its Claude project folder")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	hostDir := filepath.Join(home, ".claude", "projects", key, "memory")
	var files []memFile
	var skipped []string
	err = e.claudeExport(ctx, func(r io.Reader) (err error) {
		files, skipped, err = readGuestMemory(r, key)
		return err
	})
	if err != nil {
		return err
	}
	for i := range files {
		files[i].Host, err = os.ReadFile(filepath.Join(hostDir, files[i].Name))
		files[i].HostExists = err == nil
	}
	for _, s := range skipped {
		fmt.Fprintf(os.Stderr, "msbx: skipped %s\n", s)
	}
	if !importing {
		return showMemory(files, hostDir)
	}
	want := map[string]bool{}
	for _, n := range pos[1:] {
		want[n] = true
	}
	for _, f := range files {
		delete(want, f.Name)
	}
	for name := range want {
		return fmt.Errorf("%s: not in the VM's memory (msbx claude memory lists it)", name)
	}
	n := 0
	for _, f := range files {
		st := f.state()
		if st == "same" || !(*all || slices.Contains(pos[1:], f.Name)) {
			continue
		}
		if err := writeHostMemory(hostDir, f); err != nil {
			return err
		}
		fmt.Printf("imported %s (%s)\n", f.Name, st)
		n++
	}
	if n == 0 {
		fmt.Println("nothing to import: the host already has the VM's version")
	}
	return nil
}

// parseInterleaved parses flags placed before, between or after the
// positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// readGuestMemory keeps, from the guest's export tar (untrusted), only
// projects/<key>/memory/<name>.md: regular files with a plain name, at
// most maxMemoryFile each.
func readGuestMemory(r io.Reader, key string) ([]memFile, []string, error) {
	tr := tar.NewReader(r)
	prefix := "projects/" + key + "/memory/"
	var files []memFile
	var skipped []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		name, ok := strings.CutPrefix(path.Clean(h.Name), prefix)
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		if !memoryName.MatchString(name) {
			skipped = append(skipped, fmt.Sprintf("%q: not a plain memory file name", name))
			continue
		}
		if h.Size > maxMemoryFile {
			skipped = append(skipped, fmt.Sprintf("%s: larger than %d KiB", name, maxMemoryFile>>10))
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxMemoryFile))
		if err != nil {
			return nil, nil, err
		}
		files = append(files, memFile{Name: name, Guest: b})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, skipped, nil
}

func showMemory(files []memFile, hostDir string) error {
	var todo []string
	for _, f := range files {
		st := f.state()
		if st == "same" {
			continue
		}
		todo = append(todo, f.Name)
		fmt.Printf("==== %s (%s in the VM)\n", f.Name, st)
		if hasControl(f.Guest) {
			fmt.Println("!!!! contains control characters (shown as \\x{NN}): could hide text in a terminal or an editor")
		}
		fmt.Print(memDiff(f))
	}
	if len(todo) == 0 {
		fmt.Printf("no new or changed memory in the VM (host: %s)\n", hostDir)
		return nil
	}
	fmt.Printf("\nThe host's Claude Code loads this memory in every session of the project:\n"+
		"read it, then `msbx claude memory import NAME...` (or --all). Candidates: %s\n", strings.Join(todo, " "))
	return nil
}

// memDiff: a unified diff (the host's diff), with control characters made
// visible. Without diff: the VM's file, each line prefixed with +.
func memDiff(f memFile) string {
	if dp, err := exec.LookPath("diff"); err == nil {
		if tmp, err := os.MkdirTemp("", "msbx-memory-"); err == nil {
			defer os.RemoveAll(tmp)
			a, b := filepath.Join(tmp, "host"), filepath.Join(tmp, "vm")
			if os.WriteFile(a, f.Host, 0o600) == nil && os.WriteFile(b, f.Guest, 0o600) == nil {
				out, _ := exec.Command(dp, "-u", "--label", "host/"+f.Name, "--label", "vm/"+f.Name, a, b).Output()
				if len(out) > 0 {
					return visible(out)
				}
			}
		}
	}
	var sb strings.Builder
	for _, l := range strings.SplitAfter(visible(f.Guest), "\n") {
		if l != "" {
			sb.WriteString("+" + l)
		}
	}
	if !strings.HasSuffix(sb.String(), "\n") {
		sb.WriteString("\n")
	}
	return sb.String()
}

func hasControl(b []byte) bool {
	return visible(b) != string(b)
}

// visible escapes as \x{NN} control characters other than tab and newline,
// DEL, the C1 range, invalid UTF-8 and the bidi overrides (text that reads
// differently from what it says).
func visible(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '\n' || r == '\t':
			sb.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xfffd || r == 0x202e || r == 0x202d || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&sb, "\\x{%x}", r)
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// writeHostMemory writes one file into the host's memory folder, through
// a temporary name and a rename.
func writeHostMemory(dir string, f memFile) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := "." + f.Name + ".msbx-import"
	_ = root.Remove(tmp)
	w, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = w.Write(f.Guest)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, f.Name)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}
