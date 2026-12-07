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

const (
	MaxFile    = 2 << 20
	MaxTotal   = 16 << 20
	MaxEntries = 4000
)

// ManagedClaude: Claude Code config the guest gets fresh at every start
// (replaced from the profile, or removed): settings that can run commands,
// hooks, skills, commands, agents, plugins. Sessions (projects/, history,
// todos) are not managed and persist.
var ManagedClaude = []string{"settings.json", "settings.local.json", "CLAUDE.md", "skills", "commands", "agents", "hooks", "plugins", "output-styles"}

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
	case secretNames[base]:
		return "credential file " + base
	case secretExt[strings.ToLower(path.Ext(base))]:
		return "key/certificate file"
	case strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub"):
		return "looks like an SSH private key"
	}
	return ""
}

func secretData(b []byte) string {
	for _, re := range secretContent {
		if re.Match(b) {
			return "content looks like a credential (" + re.String() + ")"
		}
	}
	return ""
}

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
func Build(home string, h config.Home, gitName, gitEmail string) (*Profile, error) {
	p := &Profile{}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now()
	seen := map[string]bool{}
	add := func(name string, mode int64, data []byte) error {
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
		if err := tw.WriteHeader(&tar.Header{Typeflag: typ, Name: name, Mode: mode, Size: int64(len(data)), ModTime: now}); err != nil {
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
		if why := secretPath(rel); why != "" {
			refuse(rel, why)
			return nil
		}
		if rel == ".gitconfig" {
			refuse(rel, "copied as identity only (home.git_identity), never as is")
			return nil
		}
		if fi.Size() > MaxFile {
			refuse(rel, fmt.Sprintf("larger than %d MiB", MaxFile>>20))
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
		name := dest(rel)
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
	for _, item := range h.Files {
		rel := strings.TrimPrefix(path.Clean(strings.TrimPrefix(item, "~/")), "/")
		if rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
			refuse(rel, "not inside the home directory")
			continue
		}
		top := filepath.Join(home, rel)
		// No symlink on the way to the item either.
		if r, err := filepath.EvalSymlinks(top); err != nil {
			refuse(rel, "missing")
			continue
		} else if r != top {
			refuse(rel, "is or goes through a symlink")
			continue
		}
		fi, err := os.Lstat(top)
		if err != nil {
			refuse(rel, err.Error())
			continue
		}
		if why := secretPath(rel); why != "" {
			refuse(rel, why)
			continue
		}
		if fi.Mode().IsRegular() {
			if err := addFile(rel, fi); err != nil {
				return nil, err
			}
			continue
		}
		if !fi.IsDir() {
			refuse(rel, "not a regular file or directory")
			continue
		}
		var walkErr error
		_ = filepath.WalkDir(top, func(pth string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			r, _ := filepath.Rel(home, pth)
			r = filepath.ToSlash(r)
			info, err := d.Info()
			if err != nil {
				return nil
			}
			switch {
			case info.Mode()&fs.ModeSymlink != 0:
				refuse(r, "symlink")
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
		if walkErr != nil {
			return nil, walkErr
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	p.Tar = buf.Bytes()
	sort.Strings(p.Entries)
	return p, nil
}
