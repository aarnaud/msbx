// Package regguest is what the guest init needs to point package managers at
// the msbx registry front (kept free of host-side dependencies).
package regguest

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Env points package managers at the front (front = "http://10.233.0.1:8080").
func Env(front string) []string {
	host := hostOf(front)
	return []string{
		"npm_config_registry=" + front + "/npm/",
		"PIP_INDEX_URL=" + front + "/pypi/simple/",
		"PIP_TRUSTED_HOST=" + host,
		"UV_DEFAULT_INDEX=" + front + "/pypi/simple/",
		"UV_INDEX_URL=" + front + "/pypi/simple/",
		"UV_INSECURE_HOST=" + host,
		// "off" after the front: never fall back to direct (blocked anyway).
		"GOPROXY=" + front + "/go,off",
		"CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse",
	}
}

func hostOf(front string) string {
	u, err := url.Parse(front)
	if err != nil {
		return front
	}
	return u.Hostname()
}

// WriteSystemConfigs writes the system-wide files package managers read
// regardless of environment (sudo, cron, IDE tasks): /etc/npmrc,
// /etc/pip.conf, APT sources (Debian archives only). Per-user cargo config
// is written by WriteUserConfigs.
func WriteSystemConfigs(front string) error {
	host := hostOf(front)
	files := map[string]string{
		"/etc/npmrc":    "# written by msbx: packages come through the msbx registry front\nregistry=" + front + "/npm/\n",
		"/etc/pip.conf": "# written by msbx\n[global]\nindex-url = " + front + "/pypi/simple/\ntrusted-host = " + host + "\n",
	}
	for p, c := range files {
		if err := writeFile(p, c, 0o644); err != nil {
			return err
		}
	}
	// npm reads $PREFIX/etc/npmrc; for a Debian/Node image the prefix is /usr
	// or /usr/local: cover both.
	for _, p := range []string{"/usr/etc/npmrc", "/usr/local/etc/npmrc"} {
		if _, err := os.Stat(filepath.Dir(p)); err == nil {
			_ = writeFile(p, files["/etc/npmrc"], 0o644)
		}
	}
	return rewriteAPT(front)
}

// rewriteAPT points Debian's archives at the front (deb822 and .list).
// Other archives (Ubuntu, third-party) are left alone: the front only
// proxies the Debian archive and its security archive.
func rewriteAPT(front string) error {
	repl := strings.NewReplacer(
		"http://deb.debian.org/debian-security", front+"/debian/security",
		"https://deb.debian.org/debian-security", front+"/debian/security",
		"http://security.debian.org/debian-security", front+"/debian/security",
		"https://security.debian.org/debian-security", front+"/debian/security",
		"http://deb.debian.org/debian", front+"/debian",
		"https://deb.debian.org/debian", front+"/debian",
	)
	for _, p := range []string{"/etc/apt/sources.list.d/debian.sources", "/etc/apt/sources.list"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out := repl.Replace(string(b))
		if out != string(b) {
			if err := writeFile(p, out, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteUserConfigs writes cargo's source replacement into cargoHome (the
// image's CARGO_HOME, else ~/.cargo) unless a config already exists there.
func WriteUserConfigs(front, cargoHome string, uid, gid int) error {
	if cargoHome == "" {
		return nil
	}
	p := filepath.Join(cargoHome, "config.toml")
	if _, err := os.Stat(p); err == nil {
		return nil // the user's or the image's own: leave it
	}
	// Directories created here belong to the user: cargo writes its
	// registry cache under CARGO_HOME.
	var created []string
	for d := cargoHome; d != "/" && d != "."; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil {
			break
		}
		created = append(created, d)
	}
	if err := os.MkdirAll(cargoHome, 0o755); err != nil {
		return err
	}
	for _, d := range created {
		if err := os.Lchown(d, uid, gid); err != nil {
			return err
		}
	}
	c := fmt.Sprintf("# written by msbx: crates come through the msbx registry front\n[source.crates-io]\nreplace-with = \"msbx\"\n\n[source.msbx]\nregistry = \"sparse+%s/cargo/\"\n", front)
	if err := writeFile(p, c, 0o644); err != nil {
		return err
	}
	return os.Lchown(p, uid, gid)
}

func writeFile(p, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".msbx-tmp"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
