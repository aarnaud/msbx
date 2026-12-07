package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"msbx/internal/config"
)

// The proxy is shared, so its cooldown is host-wide. It runs the strictest
// cooldown any running VM asked for: per ecosystem and per package, the
// longest effective duration (a package override in one workspace must not
// loosen another workspace's ecosystem cooldown). Cache limits: the largest.

// RequestFile is where a VM records the registry settings it asked for.
const RequestFile = "registry.json"

func durHours(s string) int {
	if s == "" || s == "0" {
		return 0
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil {
		return 0
	}
	switch s[len(s)-1] {
	case 'h':
		return n
	case 'd':
		return n * 24
	case 'w':
		return n * 24 * 7
	}
	return 0
}

func longer(a, b string) string {
	if durHours(b) > durHours(a) {
		return b
	}
	return a
}

func effEco(r config.Registries, eco string) string {
	if v, ok := r.CooldownEcosystems[eco]; ok {
		return v
	}
	return r.CooldownDefault
}

// purlEco: pkg:npm/x -> npm; pkg:golang/x -> go.
func purlEco(purl string) string {
	t := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexByte(t, '/'); i > 0 {
		t = t[:i]
	}
	if t == "golang" {
		return "go"
	}
	return t
}

func effPkg(r config.Registries, purl string) string {
	if v, ok := r.CooldownPackages[purl]; ok {
		return v
	}
	return effEco(r, purlEco(purl))
}

var sizeRe = regexp.MustCompile(`^(\d+)\s*([KMGT]?)i?B?$`)

func sizeBytes(s string) int64 {
	m := sizeRe.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(s)))
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	return n << map[string]uint{"": 0, "K": 10, "M": 20, "G": 30, "T": 40}[m[2]]
}

// Merge returns the strictest combination of rs (at least one).
func Merge(rs ...config.Registries) config.Registries {
	out := config.Registries{Enabled: true, CooldownEcosystems: map[string]string{}, CooldownPackages: map[string]string{}}
	ecos, pkgs := map[string]bool{}, map[string]bool{}
	for _, r := range rs {
		out.CooldownDefault = longer(out.CooldownDefault, r.CooldownDefault)
		for k := range r.CooldownEcosystems {
			ecos[k] = true
		}
		for k := range r.CooldownPackages {
			pkgs[k] = true
		}
		if sizeBytes(r.CacheMaxSize) > sizeBytes(out.CacheMaxSize) {
			out.CacheMaxSize = r.CacheMaxSize
		}
	}
	// Cache max age: "" (no age limit) keeps the most, else the longest.
	for i, r := range rs {
		if r.CacheMaxAge == "" {
			out.CacheMaxAge = ""
			break
		}
		if i == 0 || durHours(r.CacheMaxAge) > durHours(out.CacheMaxAge) {
			out.CacheMaxAge = r.CacheMaxAge
		}
	}
	if out.CooldownDefault == "" {
		out.CooldownDefault = "0"
	}
	for e := range ecos {
		v := "0"
		for _, r := range rs {
			v = longer(v, effEco(r, e))
		}
		if v != out.CooldownDefault {
			out.CooldownEcosystems[e] = v
		}
	}
	for p := range pkgs {
		v := "0"
		for _, r := range rs {
			v = longer(v, effPkg(r, p))
		}
		out.CooldownPackages[p] = v
	}
	return out
}

// SaveRequest records what a VM asked for (in its VM directory).
func SaveRequest(vmDir string, r config.Registries) error {
	b, _ := json.Marshal(r)
	return os.WriteFile(filepath.Join(vmDir, RequestFile), b, 0o660)
}

// requestsOf reads the recorded settings of the given VM ids.
func requestsOf(dataDir string, ids []string) []config.Registries {
	sort.Strings(ids)
	var out []config.Registries
	for _, id := range ids {
		b, err := os.ReadFile(filepath.Join(dataDir, "vms", id, RequestFile))
		if err != nil {
			continue
		}
		var r config.Registries
		if json.Unmarshal(b, &r) == nil && r.Enabled {
			out = append(out, r)
		}
	}
	return out
}
