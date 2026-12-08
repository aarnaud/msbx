// Package wsreg is the host-side workspace registry: canonical path ->
// {workspace_id, name, created_at}, in $XDG_DATA_HOME/msbx/workspaces.json
// (0600). Security decisions (approvals, identity, trust pins, audit) use
// the workspace_id, never the name and never the path. A new path always
// gets a new workspace_id: a fresh clone or copy never inherits anything.
package wsreg

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const FileName = "workspaces.json"

// Entry is one registered workspace.
type Entry struct {
	ID        string    `json:"workspace_id"` // 32 hex digits (128 random bits)
	Name      string    `json:"name"`         // label, not unique, never a security boundary
	Path      string    `json:"path"`
	CreatedAt time.Time `json:"created_at"`
	// Key names the workspace's directories (vms/<key>, cache/<key>), its
	// runner container (msbx-<key>) and its run dir: the short workspace_id,
	// or the v3 path hash until the migration renames them (only while the
	// VM is stopped).
	Key string `json:"key"`
	// LegacyID: the v3 id (sha256 of the path, 12 hex digits). After the
	// migration vms/<legacy> and cache/<legacy> are symlinks to the new
	// directories, so an older msbx still finds its disks.
	LegacyID string `json:"legacy_id,omitempty"`
	// Trust pins (DESIGN.md §20): hashes of the workspace file's sensitive
	// settings the user approved with `msbx trust`.
	ConfigPin string `json:"config_pin,omitempty"` // identity keys
	// ConfigApproved: canonical text of the approved identity: section,
	// to show what changed since.
	ConfigApproved   string            `json:"config_approved,omitempty"`
	SettingsPin      string            `json:"settings_pin,omitempty"`      // other sensitive keys
	SettingsApproved string            `json:"settings_approved,omitempty"` // its canonical text (diffs)
	ImageDigests     map[string]string `json:"image_digests,omitempty"`     // image ref -> pinned digest
	// IdentityRevoked: `msbx identity revoke`: no new credentials.
	IdentityRevoked bool `json:"identity_revoked,omitempty"`
}

// Short is the display form of a workspace_id.
func Short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func (e *Entry) Short() string { return Short(e.ID) }

// LegacyID is how msbx v3 named a workspace's directories.
func LegacyID(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])[:12]
}

// Normalize turns a label into [a-z0-9][a-z0-9._-]{0,47}.
func Normalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.TrimLeft(b.String(), "._-")
	if len(out) > 48 {
		out = out[:48]
	}
	out = strings.TrimRight(out, ".-")
	if out == "" {
		out = "ws"
	}
	return out
}

// Hostname: the name as a host name label (no '.' or '_').
func Hostname(name string) string {
	h := strings.NewReplacer(".", "-", "_", "-").Replace(name)
	h = strings.Trim(h, "-")
	if len(h) > 48 {
		h = h[:48]
	}
	if h == "" {
		h = "ws"
	}
	return h
}

// Registry is the loaded file.
type Registry struct {
	Version    int               `json:"version"`
	Workspaces map[string]*Entry `json:"workspaces"` // canonical path -> entry
	dir        string
	lock       *os.File
}

// Open loads the registry under an exclusive lock; Close releases it
// (without saving). Keep the lock short: other msbx commands wait on it.
func Open(dataDir string) (*Registry, error) {
	if err := os.MkdirAll(dataDir, 0o770); err != nil {
		return nil, err
	}
	lf, err := os.OpenFile(filepath.Join(dataDir, FileName+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		lf.Close()
		return nil, err
	}
	r := &Registry{Version: 1, Workspaces: map[string]*Entry{}, dir: dataDir, lock: lf}
	b, err := os.ReadFile(filepath.Join(dataDir, FileName))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		r.Close()
		return nil, err
	default:
		if err := json.Unmarshal(b, r); err != nil {
			r.Close()
			return nil, fmt.Errorf("%s: %w", filepath.Join(dataDir, FileName), err)
		}
		if r.Workspaces == nil {
			r.Workspaces = map[string]*Entry{}
		}
	}
	return r, nil
}

// Load reads the registry and releases the lock at once (read-only use).
func Load(dataDir string) (*Registry, error) {
	r, err := Open(dataDir)
	if err != nil {
		return nil, err
	}
	r.Close()
	return r, nil
}

func (r *Registry) Close() {
	if r.lock != nil {
		r.lock.Close()
		r.lock = nil
	}
}

// Save writes the file atomically, mode 0600.
func (r *Registry) Save() error {
	if r.lock == nil {
		return errors.New("registry: save without the lock")
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(r.dir, FileName)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, p)
}

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Lookup returns the entry of a canonical path, or nil.
func (r *Registry) Lookup(path string) *Entry { return r.Workspaces[path] }

// ByID returns the entry with this exact workspace_id.
func (r *Registry) ByID(id string) *Entry {
	for _, e := range r.Workspaces {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// ByKey returns the entry whose directories are named key.
func (r *Registry) ByKey(key string) *Entry {
	for _, e := range r.Workspaces {
		if e.Key == key {
			return e
		}
	}
	return nil
}

// Register returns the entry for path, creating it if needed (name from
// hint, else the basename). legacyExists says whether v3 directories exist
// for this path: the entry then keeps the v3 key until migrated.
func (r *Registry) Register(path, hint string, legacyExists func(key string) bool) (e *Entry, created bool) {
	if e := r.Workspaces[path]; e != nil {
		return e, false
	}
	name := hint
	if name == "" {
		name = filepath.Base(path)
	}
	e = &Entry{Name: Normalize(name), Path: path, CreatedAt: time.Now().UTC().Truncate(time.Second)}
	for {
		e.ID = randomID()
		if r.ByID(e.ID) == nil && r.ByKey(e.Short()) == nil && !(legacyExists != nil && legacyExists(e.Short())) {
			break
		}
	}
	e.Key = e.Short()
	if legacy := LegacyID(path); legacyExists != nil && legacyExists(legacy) && r.ByKey(legacy) == nil {
		e.Key, e.LegacyID = legacy, legacy
	}
	r.Workspaces[path] = e
	return e, true
}

// Entries sorted by name, then path.
func (r *Registry) Entries() []*Entry {
	var out []*Entry
	for _, e := range r.Workspaces {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// ErrAmbiguous: a target matched several workspaces.
type ErrAmbiguous struct {
	Target     string
	Candidates []*Entry
}

func (e *ErrAmbiguous) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%q matches %d workspaces; use a workspace_id prefix:", e.Target, len(e.Candidates))
	for _, c := range e.Candidates {
		fmt.Fprintf(&b, "\n  %s  %-20s %s", c.Short(), c.Name, c.Path)
	}
	return b.String()
}

// Find resolves a target: an exact name (of a workspace whose directory
// exists), or a workspace_id prefix (at least 4 hex digits), or a directory
// key. vm ids are resolved by the caller
// (they live with the VMs). Never guesses: several matches are an
// *ErrAmbiguous.
func (r *Registry) Find(target string) (*Entry, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return nil, errors.New("empty target")
	}
	var byName, byID []*Entry
	for _, e := range r.Entries() {
		if e.Name == t && pathExists(e.Path) { // a gone workspace is reached by its id only
			byName = append(byName, e)
		}
		if len(t) >= 4 && isHex(t) && (strings.HasPrefix(e.ID, t) || e.Key == t) {
			byID = append(byID, e)
		}
	}
	switch {
	case len(byID) == 1 && len(byName) == 0:
		return byID[0], nil
	case len(byName) == 1 && len(byID) == 0:
		return byName[0], nil
	case len(byName) == 1 && len(byID) == 1 && byName[0] == byID[0]:
		return byName[0], nil
	case len(byName)+len(byID) == 0:
		return nil, fmt.Errorf("no workspace matches %q (msbx workspace ls)", target)
	}
	return nil, &ErrAmbiguous{Target: target, Candidates: append(byName, byID...)}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func isHex(s string) bool { return strings.Trim(s, "0123456789abcdef") == "" }

// Rename sets the name (normalized; empty after normalization is refused).
func (r *Registry) Rename(e *Entry, name string) (string, error) {
	n := Normalize(name)
	if strings.TrimSpace(name) == "" {
		return "", errors.New("empty name")
	}
	e.Name = n
	return n, nil
}

// Rebind moves an entry to a new canonical path. The path must not be
// registered already (forget its own entry first).
func (r *Registry) Rebind(e *Entry, newPath string) error {
	if o := r.Workspaces[newPath]; o != nil && o != e {
		return fmt.Errorf("%s is already registered as workspace %s (%s); `msbx workspace forget %s` first", newPath, o.Short(), o.Name, o.Short())
	}
	delete(r.Workspaces, e.Path)
	e.Path = newPath
	r.Workspaces[newPath] = e
	return nil
}

// Forget removes an entry.
func (r *Registry) Forget(e *Entry) { delete(r.Workspaces, e.Path) }
