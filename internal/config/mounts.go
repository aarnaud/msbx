package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// MountFile is one entry of mounts: (YAML). Either a mapping or a bare
// path (read-only):
//
//	mounts:
//	  - ~/Devs/mylib                # read-only
//	  - path: ../shared-protos
//	    mode: rw                    # everything in it, .git included
type MountFile struct {
	Path string `yaml:"path"`
	Mode string `yaml:"mode,omitempty"` // ro (default) or rw
}

func (m *MountFile) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		m.Path = n.Value
		return nil
	}
	if n.Kind == yaml.MappingNode { // n.Decode does not inherit KnownFields
		for i := 0; i < len(n.Content); i += 2 {
			if k := n.Content[i].Value; k != "path" && k != "mode" {
				return fmt.Errorf("line %d: mounts: unknown key %q (path, mode)", n.Content[i].Line, k)
			}
		}
	}
	type plain MountFile
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*m = MountFile(p)
	return nil
}

// Mount is one configured extra share, not yet checked against the host
// (internal/xmount does that at start: existence, ownership, deny list).
type Mount struct {
	Path     string // absolute or ~/...
	ReadOnly bool
	Source   string
}

func (m Mount) String() string {
	if m.ReadOnly {
		return m.Path + " (ro)"
	}
	return m.Path + " (rw)"
}

// MountsText: config show's value of mounts.
func MountsText(ms []Mount) string {
	if len(ms) == 0 {
		return "[]"
	}
	var out []string
	for _, m := range ms {
		out = append(out, m.String())
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// absMounts makes relative paths absolute against the workspace; they are
// only meaningful in a workspace's own config (its .msbx.yaml or its host
// file), never in the user config.
func absMounts(ms []MountFile, src, workspace string, inWorkspace bool) error {
	for i := range ms {
		p := strings.TrimSpace(ms[i].Path)
		switch {
		case p == "":
			return fmt.Errorf("mounts (%s): empty path", src)
		case p == "~" || strings.HasPrefix(p, "~/") || filepath.IsAbs(p):
		case strings.HasPrefix(p, "~"):
			return fmt.Errorf("mounts (%s): %q: only ~/ (your home) is expanded", src, p)
		case !inWorkspace || workspace == "":
			return fmt.Errorf("mounts (%s): %q: a relative path needs a workspace (give it as ~/... or absolute)", src, p)
		default:
			p = filepath.Join(workspace, p)
		}
		ms[i].Path = p
	}
	return nil
}

const MaxMounts = 8

// applyMounts: entries add up across files; a later file's entry for the
// same path replaces the earlier one (its mode wins).
func (c *Config) applyMounts(ms []MountFile, src string) error {
	if len(ms) == 0 {
		return nil
	}
	for _, mf := range ms {
		m := Mount{Path: filepath.Clean(mf.Path), ReadOnly: true, Source: src}
		if strings.HasPrefix(mf.Path, "~/") {
			m.Path = "~/" + strings.TrimPrefix(filepath.Clean(mf.Path[2:]), "/")
		}
		switch mf.Mode {
		case "", "ro":
		case "rw":
			m.ReadOnly = false
		default:
			return fmt.Errorf("mounts (%s): %s: mode %q is not ro or rw", src, mf.Path, mf.Mode)
		}
		replaced := false
		for i := range c.Mounts {
			if c.Mounts[i].Path == m.Path {
				c.Mounts[i], replaced = m, true
			}
		}
		if !replaced {
			c.Mounts = append(c.Mounts, m)
		}
	}
	if len(c.Mounts) > MaxMounts {
		return fmt.Errorf("mounts (%s): %d entries; at most %d", src, len(c.Mounts), MaxMounts)
	}
	if c.Sources["mounts"] == SourceDefault || c.Sources["mounts"] == "" {
		c.Sources["mounts"] = src
	} else {
		c.Sources["mounts"] += " + " + src
	}
	return nil
}
