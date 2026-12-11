// Package homeprofile builds what of the host user's home a guest gets: a
// tar of an explicit allow-list (config home.files), sanitized, one way
// (host -> guest, never back). Entries are "home/<rel>" (the guest user's
// home) or "claude/<rel>" (the guest's Claude Code config dir, for host
// paths under ~/.claude).
//
// Refused, with a reason: symlinks anywhere, known secret locations, files
// whose content looks like a credential, oversized files. A refused item is
// skipped (never sent), not fatal.
package homeprofile

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"msbx/internal/config"
)

// Caps: a whole ~/.claude config (skills, plugins with their marketplace
// checkouts) is tens of MiB and thousands of files.
const (
	MaxFile    = 32 << 20
	MaxTotal   = 256 << 20
	MaxEntries = 20000
	// MaxProjectFile: transcripts of long sessions (home.claude_project).
	MaxProjectFile = 64 << 20
)

// ProjectKey is the folder Claude Code keeps a project's sessions in, under
// ~/.claude/projects: the absolute path with every character other than
// [A-Za-z0-9] replaced by '-'. ok is false for paths past 200 characters,
// which Claude Code shortens with a hash.
func ProjectKey(dir string) (key string, ok bool) {
	b := []byte(dir)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			b[i] = '-'
		}
	}
	return string(b), len(b) <= 200
}

// claudeRuntime: Claude Code's own state under ~/.claude, skipped (not
// refused) when the user lists ~/.claude: it is large, private, and the
// guest keeps its own (sessions persist on the cache disk).
var claudeRuntime = map[string]bool{
	"projects": true, "file-history": true, "sessions": true, "session-env": true,
	"shell-snapshots": true, "history.jsonl": true, "debug": true, "cache": true,
	"telemetry": true, "statsig": true, "jobs": true, "backups": true, "paste-cache": true,
	"daemon": true, "daemon.log": true, "tasks": true, "todos": true, "plans": true, "ide": true,
	"stats-cache.json": true, ".last-cleanup": true, "local": true,
}

// ClaudeCredentials: the login (OAuth tokens), sent only with
// home.claude_credentials and installed only if the guest has none.
const ClaudeCredentials = ".credentials.json"

// ManagedClaude: Claude Code config the guest gets fresh at every start
// (replaced from the profile, or removed): settings that can run commands,
// hooks, skills, commands, agents, plugins, rules (instructions loaded in
// every session). Sessions (projects/, history,
// todos) are not managed and persist.
var ManagedClaude = []string{"settings.json", "settings.local.json", "CLAUDE.md", "skills", "commands", "agents", "hooks", "plugins", "output-styles", "rules"}

var secretDirs = map[string]bool{".ssh": true, ".gnupg": true, ".aws": true, ".azure": true, ".kube": true, ".docker": true, ".password-store": true, ".gcloud": true}
var secretNames = map[string]bool{
	".credentials.json": true, ".claude.json": true, // Claude Code
	"auth.json":        true,                               // Codex CLI (~/.codex/auth.json: ChatGPT / API tokens)
	"oauth_creds.json": true, "google_accounts.json": true, // Gemini CLI / Antigravity
	"application_default_credentials.json": true, // gcloud
	".git-credentials":                     true, ".netrc": true, ".pgpass": true, ".pypirc": true, "credentials": true,
}
var secretExt = map[string]bool{".pem": true, ".key": true, ".p12": true, ".pfx": true, ".kdbx": true, ".gpg": true, ".asc": true}

var secretContent = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\b(ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}`),
	regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9]{32,}`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	regexp.MustCompile(`(?i)_authToken\s*=`),
}

// Refusal: an item not sent, and why.
type Refusal struct{ Path, Reason string }

// Profile is the built tar and what went in or was refused.
type Profile struct {
	Tar      []byte
	Entries  []string // tar paths, sorted
	Refused  []Refusal
	Bytes    int64
	Sanitize []string // notes on what was removed from sanitized files
	Skipped  []string // Claude Code runtime state not sent (not an error)
}

func secretPath(rel string) string {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if secretDirs[p] {
			return "inside " + p
		}
	}
	base := parts[len(parts)-1]
	switch {
	case secretDirs[base]:
		return "secret directory " + base
	case base == ClaudeCredentials:
		return "your Claude login (set home.claude_credentials: true to send it)"
	case secretNames[base]:
		return "credential file " + base
	case secretExt[strings.ToLower(path.Ext(base))]:
		return "key/certificate file"
	case strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub"):
		return "looks like an SSH private key"
	}
	return ""
}

// secretHints: a literal every secretContent pattern needs; a file
// without any of them skips the regexps (Go's regexp is slow on \b and
// large inputs: a whole ~/.claude is tens of MiB).
var secretHints = [][]byte{
	[]byte("PRIVATE KEY-----"), []byte("ghp_"), []byte("gho_"), []byte("ghs_"), []byte("ghu_"),
	[]byte("ghr_"), []byte("github_pat_"), []byte("sk-"), []byte("AKIA"), []byte("xox"),
	[]byte("glpat-"), []byte("AIza"), []byte("uthToken"), []byte("UTHTOKEN"), []byte("uthtoken"),
}

func secretData(b []byte) string {
	// Binary files (git packs, images): a NUL in the first 8 KiB. Tokens in
	// them are not what this check is for, and scanning them is slow.
	head := b
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return ""
	}
	hit := false
	for _, h := range secretHints {
		if bytes.Contains(b, h) {
			hit = true
			break
		}
	}
	if !hit {
		return ""
	}
	for _, re := range secretContent {
		for _, m := range re.FindAllIndex(b, -1) {
			if !placeholder(b[m[0]:m[1]]) {
				return "content looks like a credential (" + re.String() + ")"
			}
		}
	}
	return ""
}

// placeholder: a documented example value, not a credential (AWS's
// AKIAIOSFODNN7EXAMPLE and the like: real keys are random, and do not
// spell EXAMPLE).
func placeholder(m []byte) bool { return bytes.Contains(m, []byte("EXAMPLE")) }

// GitConfig is the guest's .gitconfig: identity only (no credential helpers,
// URL rewrites, hooks, aliases or signing keys from the host's).
func GitConfig(name, email string) []byte {
	q := func(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ").Replace(s) }
	return []byte(fmt.Sprintf("# written by msbx from the host's git identity (nothing else is copied)\n[user]\n\tname = \"%s\"\n\temail = \"%s\"\n", q(name), q(email)))
}

// SanitizeClaudeSettings drops keys that carry secrets or host commands;
// hooks only with keepHooks (they would run inside the guest).
func SanitizeClaudeSettings(b []byte, keepHooks bool) ([]byte, []string, error) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, nil, err
	}
	drop := []string{"env", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"}
	if !keepHooks {
		drop = append(drop, "hooks")
	}
	var removed []string
	for _, k := range drop {
		if _, ok := m[k]; ok {
			delete(m, k)
			removed = append(removed, k)
		}
	}
	out, err := json.MarshalIndent(m, "", "  ")
	return append(out, '\n'), removed, err
}

// Build assembles the profile from the host home directory.
// workspace is the workspace path (the same in the guest), for
// home.claude_project.
func Build(home string, h config.Home, gitName, gitEmail, workspace string) (*Profile, error) {
	p := &Profile{}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now()
	seen := map[string]bool{}
	var addT func(name string, mode int64, data []byte, mtime time.Time) error
	add := func(name string, mode int64, data []byte) error { return addT(name, mode, data, now) }
	addT = func(name string, mode int64, data []byte, mtime time.Time) error {
		if seen[name] {
			return nil
		}
		if len(p.Entries) >= MaxEntries {
			return fmt.Errorf("more than %d entries", MaxEntries)
		}
		if p.Bytes+int64(len(data)) > MaxTotal {
			return fmt.Errorf("more than %d MiB in total", MaxTotal>>20)
		}
		seen[name] = true
		typ := byte(tar.TypeReg)
		if data == nil {
			typ = tar.TypeDir
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: typ, Name: name, Mode: mode, Size: int64(len(data)), ModTime: mtime}); err != nil {
			return err
		}
		if data != nil {
			if _, err := tw.Write(data); err != nil {
				return err
			}
		}
		p.Entries = append(p.Entries, name)
		p.Bytes += int64(len(data))
		return nil
	}
	refuse := func(rel, why string) { p.Refused = append(p.Refused, Refusal{"~/" + rel, why}) }
	addLink := func(name, target string) error {
		if len(p.Entries) >= MaxEntries {
			return fmt.Errorf("more than %d entries", MaxEntries)
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target, Mode: 0o777, ModTime: now}); err != nil {
			return err
		}
		p.Entries = append(p.Entries, name)
		return nil
	}

	if h.GitIdentity && gitName != "" && gitEmail != "" {
		if err := add("home/.gitconfig", 0o644, GitConfig(gitName, gitEmail)); err != nil {
			return nil, err
		}
	}
	// dest maps a home-relative path to its tar name.
	dest := func(rel string) string {
		if rel == ".claude" {
			return "claude"
		}
		if r, ok := strings.CutPrefix(rel, ".claude/"); ok {
			return "claude/" + r
		}
		return "home/" + rel
	}
	addFile := func(rel string, fi fs.FileInfo) error {
		if rel == ".claude/"+ClaudeCredentials && h.ClaudeCredentials {
			if fi.Size() >= 64<<10 {
				refuse(rel, "your Claude login, but larger than 64 KiB")
				return nil
			}
			b, err := os.ReadFile(filepath.Join(home, rel))
			if err != nil {
				refuse(rel, err.Error())
				return nil
			}
			return add("claude/"+ClaudeCredentials, 0o600, b) // opted in: not content-scanned
		}
		if why := secretPath(rel); why != "" {
			refuse(rel, why)
			return nil
		}
		if rel == ".gitconfig" {
			refuse(rel, "copied as identity only (home.git_identity), never as is")
			return nil
		}
		name := dest(rel)
		project := strings.HasPrefix(name, "claude/projects/")
		if max := int64(MaxFile); fi.Size() > max && !(project && fi.Size() <= MaxProjectFile) {
			if project {
				max = MaxProjectFile
			}
			refuse(rel, fmt.Sprintf("larger than %d MiB", max>>20))
			return nil
		}
		b, err := os.ReadFile(filepath.Join(home, rel))
		if err != nil {
			refuse(rel, err.Error())
			return nil
		}
		if why := secretData(b); why != "" {
			refuse(rel, why)
			return nil
		}
		if project {
			// The real mtime: the guest keeps whichever copy is newer.
			return addT(name, 0o600, b, fi.ModTime())
		}
		if name == "claude/settings.json" || name == "claude/settings.local.json" {
			clean, removed, err := SanitizeClaudeSettings(b, h.ClaudeHooks)
			if err != nil {
				refuse(rel, "not valid JSON: "+err.Error())
				return nil
			}
			b = clean
			if len(removed) > 0 {
				p.Sanitize = append(p.Sanitize, "~/"+rel+": removed "+strings.Join(removed, ", "))
			}
		}
		mode := int64(0o644)
		if fi.Mode()&0o111 != 0 {
			mode = 0o755
		}
		return add(name, mode, b)
	}
	// addItem sends one listed item. runtime: the item is Claude Code
	// runtime state asked for on purpose (home.claude_project).
	addItem := func(item string, runtime bool) error {
		rel := strings.TrimPrefix(path.Clean(strings.TrimPrefix(item, "~/")), "/")
		if rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
			refuse(rel, "not inside the home directory")
			return nil
		}
		top := filepath.Join(home, rel)
		// No symlink on the way to the item either.
		if r, err := filepath.EvalSymlinks(top); err != nil {
			refuse(rel, "missing")
			return nil
		} else if r != top {
			refuse(rel, "is or goes through a symlink")
			return nil
		}
		fi, err := os.Lstat(top)
		if err != nil {
			refuse(rel, err.Error())
			return nil
		}
		if fi.Mode().IsRegular() {
			return addFile(rel, fi) // checks secretPath itself, after the opt-ins
		}
		if why := secretPath(rel); why != "" {
			refuse(rel, why)
			return nil
		}
		if !fi.IsDir() {
			refuse(rel, "not a regular file or directory")
			return nil
		}
		var walkErr error
		_ = filepath.WalkDir(top, func(pth string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			r, _ := filepath.Rel(home, pth)
			r = filepath.ToSlash(r)
			if c, ok := strings.CutPrefix(r, ".claude/"); ok && !runtime && claudeRuntime[strings.SplitN(c, "/", 2)[0]] {
				if !strings.Contains(c, "/") {
					p.Skipped = append(p.Skipped, "~/"+r)
				}
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			switch {
			case info.Mode()&fs.ModeSymlink != 0:
				// Kept only if relative and staying inside the listed item
				// (e.g. a plugin's node_modules/.bin): sent as a link.
				// An absolute link inside the item is sent as a relative one.
				t, err := os.Readlink(pth)
				if err != nil {
					refuse(r, err.Error())
					return nil
				}
				dst := t
				if !filepath.IsAbs(t) {
					dst = filepath.Join(filepath.Dir(pth), t)
				}
				dst = filepath.Clean(dst)
				if dst != top && !strings.HasPrefix(dst, top+"/") {
					refuse(r, "symlink out of "+item)
					return nil
				}
				if t, err = filepath.Rel(filepath.Dir(pth), dst); err != nil {
					refuse(r, err.Error())
					return nil
				}
				if err := addLink(dest(r), t); err != nil {
					walkErr = err
					return filepath.SkipAll
				}
				return nil
			case d.IsDir():
				if why := secretPath(r); why != "" && pth != top {
					refuse(r, why)
					return filepath.SkipDir
				}
				if err := add(dest(r), 0o755, nil); err != nil {
					walkErr = err
					return filepath.SkipAll
				}
				return nil
			case info.Mode().IsRegular():
				if err := addFile(r, info); err != nil {
					walkErr = err
					return filepath.SkipAll
				}
				return nil
			default:
				refuse(r, "not a regular file")
				return nil
			}
		})
		return walkErr
	}
	for _, item := range h.Files {
		if err := addItem(item, false); err != nil {
			return nil, err
		}
	}
	// home.claude_credentials sends the login whether or not home.files
	// lists it (or ~/.claude).
	if h.ClaudeCredentials && !seen["claude/"+ClaudeCredentials] {
		if err := addItem("~/.claude/"+ClaudeCredentials, false); err != nil {
			return nil, err
		}
	}
	if h.ClaudeProject && workspace != "" {
		if key, ok := ProjectKey(workspace); !ok {
			refuse(".claude/projects/", "the workspace path is too long for its Claude project folder")
		} else if _, err := os.Stat(filepath.Join(home, ".claude/projects", key)); err == nil {
			if err := addItem("~/.claude/projects/"+key, true); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	p.Tar = buf.Bytes()
	sort.Strings(p.Entries)
	return p, nil
}
