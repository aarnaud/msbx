package identity

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Revocations: no new credentials for these workspaces or VM instances
// (msbx identity revoke). The hard stop is removing the cloud-side trust:
// credentials already issued stay valid until they expire.
type Revoked struct {
	Workspaces []string `json:"workspaces,omitempty"` // workspace_ids
	VMs        []string `json:"vms,omitempty"`        // vm_ids
}

func (s *Store) revokedFile() string { return filepath.Join(s.Dir, "revoked.json") }

func (s *Store) Revoked() (*Revoked, error) {
	r := &Revoked{}
	b, err := os.ReadFile(s.revokedFile())
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return r, json.Unmarshal(b, r)
}

// IsRevoked: fails closed (an unreadable file revokes everything).
func (s *Store) IsRevoked(workspaceID, vmID string) bool {
	r, err := s.Revoked()
	if err != nil {
		return true
	}
	return slices.Contains(r.Workspaces, workspaceID) || (vmID != "" && slices.Contains(r.VMs, vmID))
}

// SetRevoked adds (on) or removes a workspace_id or vm_id.
func (s *Store) SetRevoked(workspaceID, vmID string, on bool) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	r, err := s.Revoked()
	if err != nil {
		return err
	}
	upd := func(l []string, v string) []string {
		if v == "" {
			return l
		}
		l = slices.DeleteFunc(l, func(x string) bool { return x == v })
		if on {
			l = append(l, v)
		}
		return l
	}
	r.Workspaces, r.VMs = upd(r.Workspaces, workspaceID), upd(r.VMs, vmID)
	b, _ := json.MarshalIndent(r, "", "  ")
	tmp := s.revokedFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.revokedFile())
}

// Issuance is one audit record. Never a token, a credential or a JWT.
type Issuance struct {
	Time          time.Time `json:"time"`
	Provider      string    `json:"provider"` // gcp, aws
	Event         string    `json:"event"`    // issued, refused, error
	WorkspaceID   string    `json:"workspace_id"`
	WorkspaceName string    `json:"workspace_name"`
	VMID          string    `json:"vm_id"`
	Subject       string    `json:"sub,omitempty"`
	Principal     string    `json:"principal,omitempty"` // service account or role ARN
	Scopes        []string  `json:"scopes,omitempty"`
	Expiry        time.Time `json:"expiry,omitzero"`
	Detail        string    `json:"detail,omitempty"`
}

func (s *Store) logFile() string { return filepath.Join(s.Dir, "log.jsonl") }

func (s *Store) Log(r Issuance) {
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	b, _ := json.Marshal(r)
	f, err := os.OpenFile(s.logFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// ReadLog returns the records, oldest first.
func (s *Store) ReadLog() ([]Issuance, error) {
	f, err := os.Open(s.logFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Issuance
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var r Issuance
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			out = append(out, r)
		}
	}
	return out, sc.Err()
}
