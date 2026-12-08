// Package agentsmd renders the instructions msbx gives coding agents in the
// guest (/etc/msbx/AGENTS.md, linked where common agents look).
package agentsmd

import (
	_ "embed"
	"sort"
	"strings"

	"msbx/internal/policy"
)

//go:embed template.md
var tmpl string

// Info is what the template is filled with.
type Info struct {
	Workspace string // path
	Name      string // workspace name (registry)
	Spec      policy.Spec
	Cooldown  string
	// Identity: one sentence on the cloud credentials the sandbox serves,
	// or empty when no identity provider is enabled.
	Identity string
}

// Render fills the template. Hosts are listed compactly; an open policy is
// described as such.
func Render(in Info) string {
	spec := in.Spec
	hosts := "none"
	if spec.Open {
		hosts = "any public host over TCP (open preset; private and local addresses excluded)"
	} else if len(spec.Rules) > 0 {
		seen := map[string]bool{}
		var hs []string
		for _, r := range spec.Rules {
			if s := r.String(); !seen[s] {
				seen[s] = true
				hs = append(hs, s)
			}
		}
		sort.Strings(hs)
		hosts = strings.Join(hs, ", ")
	}
	ident := in.Identity
	if ident == "" {
		ident = "No cloud credentials are provided by this sandbox (no identity provider is enabled)."
	}
	name := in.Name
	if name == "" {
		name = "this workspace"
	}
	r := strings.NewReplacer("<WORKSPACE_PATH>", in.Workspace, "<WORKSPACE_NAME>", name, "<ALLOWED_HOSTS>", hosts, "<COOLDOWN>", in.Cooldown, "<IDENTITY_PROVIDERS>", ident)
	return r.Replace(tmpl)
}
