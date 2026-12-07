package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// regctl runs inside the registry container (uid msbx-proxy) for the host
// CLI: health, stats and purge. Purging uses the proxy's own delete API
// (cache_delete), after listing matching artifacts from its SQLite database
// read-only (WAL: safe while the proxy runs), so the database and the
// storage stay consistent. Never reachable from a guest: the front blocks
// /api/*.

// regBase: the proxy, seen from where regctl runs (its own container; in
// host mode the host address, set by host-regctl).
var regBase = func() string {
	if v := os.Getenv("MSBX_REG_BASE"); v != "" {
		return v
	}
	return "http://127.0.0.1:8080"
}()

var regDB = func() string {
	if v := os.Getenv("MSBX_REG_DB"); v != "" {
		return v
	}
	return "/var/cache/msbx-registry/proxy.db"
}()

type regArtifact struct {
	PURL     string `json:"version_purl"`
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	Fetched  string `json:"fetched_at"`
}

type regStats struct {
	Ecosystem string `json:"ecosystem"`
	Artifacts int    `json:"artifacts"`
	Bytes     int64  `json:"bytes"`
}

func regctlMain(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: msbx-runner regctl health|stats|purge [--ecosystem E] [--package PURL] [--older-than 30d] [--dry-run]")
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "health":
		var r *http.Response
		r, err = (&http.Client{Timeout: 3 * time.Second}).Get(regBase + "/health")
		if err == nil {
			r.Body.Close()
			if r.StatusCode != 200 {
				err = fmt.Errorf("health: %s", r.Status)
			}
		}
	case "stats":
		err = regStats_()
	case "purge":
		err = regPurge(args[1:])
	default:
		err = fmt.Errorf("unknown regctl command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "regctl:", err)
		os.Exit(1)
	}
}

func sqliteJSON(query string, out any) error {
	cmd := exec.Command("sqlite3", "-readonly", "-json", regDB, query)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("sqlite3: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

// purlType -> ecosystem name used by msbx and by the delete API.
var purlEco = map[string]string{"npm": "npm", "pypi": "pypi", "golang": "go", "cargo": "cargo", "deb": "debian"}

func ecoOf(purl string) string {
	t, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	if e, ok := purlEco[t]; ok {
		return e
	}
	return t
}

func regStats_() error {
	var arts []regArtifact
	if err := sqliteJSON("SELECT version_purl, filename, COALESCE(size,0) AS size, COALESCE(fetched_at,'') AS fetched_at FROM artifacts WHERE storage_path IS NOT NULL", &arts); err != nil {
		return err
	}
	by := map[string]*regStats{}
	for _, a := range arts {
		e := ecoOf(a.PURL)
		if by[e] == nil {
			by[e] = &regStats{Ecosystem: e}
		}
		by[e].Artifacts++
		by[e].Bytes += a.Size
	}
	var out []regStats
	for _, s := range by {
		out = append(out, *s)
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// splitPURL: "pkg:npm/%40types/node@1.2.3" -> type npm, name @types/node, version 1.2.3.
func splitPURL(purl string) (typ, name, version string, err error) {
	rest := strings.TrimPrefix(purl, "pkg:")
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return "", "", "", fmt.Errorf("no version in %s", purl)
	}
	rest, version = rest[:at], rest[at+1:]
	typ, name, ok := strings.Cut(rest, "/")
	if !ok {
		return "", "", "", fmt.Errorf("bad purl %s", purl)
	}
	if n, err := url.PathUnescape(name); err == nil {
		name = n
	}
	if v, err := url.PathUnescape(version); err == nil {
		version = v
	}
	return typ, name, version, nil
}

func regPurge(args []string) error {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	eco := fs.String("ecosystem", "all", "npm, pypi, go, cargo, debian or all")
	pkg := fs.String("package", "", "only this package (PURL without version, e.g. pkg:npm/left-pad)")
	older := fs.Duration("older-than", 0, "only artifacts fetched longer ago than this")
	dry := fs.Bool("dry-run", false, "list, do not delete")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var arts []regArtifact
	if err := sqliteJSON("SELECT version_purl, filename, COALESCE(size,0) AS size, COALESCE(fetched_at,'') AS fetched_at FROM artifacts WHERE storage_path IS NOT NULL", &arts); err != nil {
		return err
	}
	type result struct {
		PURL   string `json:"purl"`
		Status string `json:"status"`
		Bytes  int64  `json:"bytes"`
	}
	var results []result
	seen := map[string]bool{}
	cut := time.Now().Add(-*older)
	for _, a := range arts {
		if *eco != "all" && ecoOf(a.PURL) != *eco {
			continue
		}
		if *pkg != "" && !strings.HasPrefix(a.PURL, *pkg+"@") {
			continue
		}
		if *older > 0 {
			ts, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", strings.SplitN(a.Fetched, " m=", 2)[0])
			if err != nil || ts.After(cut) {
				continue
			}
		}
		if seen[a.PURL] {
			continue
		}
		seen[a.PURL] = true
		r := result{PURL: a.PURL, Bytes: a.Size, Status: "would delete"}
		if !*dry {
			r.Status = deleteVersion(a.PURL)
		}
		results = append(results, r)
	}
	return json.NewEncoder(os.Stdout).Encode(results)
}

func deleteVersion(purl string) string {
	typ, name, version, err := splitPURL(purl)
	if err != nil {
		return err.Error()
	}
	apiEco := typ
	if e, ok := purlEco[typ]; ok {
		apiEco = e
	}
	u := fmt.Sprintf("%s/api/cache/%s/%s/%s", regBase, apiEco, url.PathEscape(name), url.PathEscape(version))
	if strings.Contains(name, "/") { // scoped npm, go module paths: keep the slashes
		u = fmt.Sprintf("%s/api/cache/%s/%s/%s", regBase, apiEco, name, url.PathEscape(version))
	}
	req, _ := http.NewRequest(http.MethodDelete, u, nil)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode/100 != 2 {
		return fmt.Sprintf("HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return "deleted"
}
