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

// Render fills the template. Hosts are listed compactly; an open policy is
// described as such.
func Render(workspace string, spec policy.Spec, cooldown string) string {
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
	r := strings.NewReplacer("<WORKSPACE_PATH>", workspace, "<ALLOWED_HOSTS>", hosts, "<COOLDOWN>", cooldown)
	return r.Replace(tmpl)
}
