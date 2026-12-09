// Package policies embeds the reviewable preset files (locked, balanced,
// open) and turns them into rules.
package policies

import (
	"embed"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"msbx/internal/policy"
)

//go:embed *.yaml
var files embed.FS

type file struct {
	Addon   bool     `yaml:"addon"` // gcp, aws: added with policy.include, never a base preset
	Include string   `yaml:"include"`
	Open    bool     `yaml:"open"`
	Rules   []string `yaml:"rules"`
}

// Preset returns the rules of a preset (includes resolved) and whether it is
// the open mode.
func Preset(name string) ([]policy.Rule, bool, error) {
	return load(name, 0)
}

func load(name string, depth int) ([]policy.Rule, bool, error) {
	if depth > 4 {
		return nil, false, fmt.Errorf("preset include loop at %s", name)
	}
	b, err := files.ReadFile(name + ".yaml")
	if err != nil {
		return nil, false, fmt.Errorf("unknown policy preset %q (locked, balanced, open)", name)
	}
	var f file
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, false, fmt.Errorf("preset %s: %w", name, err)
	}
	if f.Addon {
		return nil, false, fmt.Errorf("%s is an add-on: use policy.include: [%s] with a base preset", name, name)
	}
	var rules []policy.Rule
	open := f.Open
	if f.Include != "" {
		r, o, err := load(f.Include, depth+1)
		if err != nil {
			return nil, false, err
		}
		rules, open = append(rules, r...), open || o
	}
	seen := map[string]bool{}
	for _, r := range rules {
		seen[r.String()] = true
	}
	for _, s := range f.Rules {
		r, err := policy.ParseRule(s)
		if err != nil {
			return nil, false, fmt.Errorf("preset %s: %w", name, err)
		}
		r.Source = "preset:" + name
		if !seen[r.String()] {
			rules = append(rules, r)
			seen[r.String()] = true
		}
	}
	return rules, open, nil
}

// Raw returns a preset file as shipped (for `msbx policy show --preset`).
func Raw(name string) ([]byte, error) { return files.ReadFile(name + ".yaml") }

// Addon returns the rules of an add-on preset (gcp, aws), with {region}
// replaced. The hosts are exact: no wildcard is ever generated.
func Addon(name, region string) ([]policy.Rule, error) {
	b, err := files.ReadFile(name + ".yaml")
	if err != nil {
		return nil, fmt.Errorf("unknown policy add-on %q (gcp, aws)", name)
	}
	var f file
	if err := yaml.Unmarshal(b, &f); err != nil || !f.Addon {
		return nil, fmt.Errorf("%q is not an add-on preset (gcp, aws)", name)
	}
	var rules []policy.Rule
	for _, s := range f.Rules {
		if strings.Contains(s, "{region}") {
			if region == "" {
				return nil, fmt.Errorf("policy add-on %s needs a region (identity.aws.region)", name)
			}
			s = strings.ReplaceAll(s, "{region}", region)
		}
		r, err := policy.ParseRule(s)
		if err != nil {
			return nil, fmt.Errorf("add-on %s: %w", name, err)
		}
		if strings.Contains(r.Host, "*") {
			return nil, fmt.Errorf("add-on %s: %s: wildcards are not allowed in add-ons", name, s)
		}
		r.Source = "preset:" + name
		rules = append(rules, r)
	}
	return rules, nil
}
