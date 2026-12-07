package agentsmd

import (
	"strings"
	"testing"

	"msbx/internal/policy"
)

func TestRender(t *testing.T) {
	r, _ := policy.ParseRule("github.com:443")
	out := Render("/home/u/p", policy.Spec{Rules: []policy.Rule{r, r}}, "3 days (7 days for npm)")
	for _, want := range []string{"mounted read-write at /home/u/p", "Only allowed hosts work: github.com:443.", "younger than 3 days (7 days for npm)", "msbxctl request-access"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "<") && strings.Contains(out, "_PATH>") {
		t.Error("placeholder left")
	}
	if !strings.Contains(Render("/w", policy.Spec{Open: true}, "3 days"), "any public host") {
		t.Error("open policy not described")
	}
}
