package main

import (
	"archive/tar"
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadGuestMemory(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, typ byte, body string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: typ, Size: int64(len(body)), Mode: 0o600, Linkname: "/etc/passwd"})
		_, _ = tw.Write([]byte(body))
	}
	add("projects/-ws/memory/MEMORY.md", tar.TypeReg, "index")
	add("projects/-ws/memory/note.md", tar.TypeReg, "note")
	add("projects/-other/memory/x.md", tar.TypeReg, "other project")
	add("projects/-ws/memory/../../-other/memory/y.md", tar.TypeReg, "escape")
	add("projects/-ws/memory/sub/z.md", tar.TypeReg, "nested")
	add("projects/-ws/memory/.hidden.md", tar.TypeReg, "hidden")
	add("projects/-ws/memory/link.md", tar.TypeSymlink, "")
	add("projects/-ws/s1.jsonl", tar.TypeReg, "{}")
	big := strings.Repeat("a", maxMemoryFile+1)
	add("projects/-ws/memory/big.md", tar.TypeReg, big)
	tw.Close()
	files, skipped, err := readGuestMemory(&buf, "-ws")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	if strings.Join(names, " ") != "MEMORY.md note.md" {
		t.Errorf("kept %v", names)
	}
	if len(skipped) != 3 { // sub/z.md, .hidden.md, big.md
		t.Errorf("skipped %v", skipped)
	}
}

func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\n":       "plain\ttext\n",
		"a\x1b[2Kb":           `a\x{1b}[2Kb`,
		"cr\rhides":           `cr\x{d}hides`,
		"bidi‮reversed":       `bidi\x{202e}reversed`,
		"bad\xffutf8":         `bad\x{fffd}utf8`,
		"accents é ok, 日本 ok": "accents é ok, 日本 ok",
	} {
		if got := visible([]byte(in)); got != want {
			t.Errorf("visible(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseInterleaved(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	all := fs.Bool("all", false, "")
	img := fs.String("image", "", "")
	pos, err := parseInterleaved(fs, []string{"import", "--image", "i", "a.md", "--all", "b.md"})
	if err != nil || strings.Join(pos, " ") != "import a.md b.md" || !*all || *img != "i" {
		t.Errorf("pos %v all %v image %q err %v", pos, *all, *img, err)
	}
}

func TestWriteHostMemory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory")
	if err := writeHostMemory(dir, memFile{Name: "n.md", Guest: []byte("v1")}); err != nil {
		t.Fatal(err)
	}
	if err := writeHostMemory(dir, memFile{Name: "n.md", Guest: []byte("v2")}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "n.md"))
	ents, _ := os.ReadDir(dir)
	if string(b) != "v2" || len(ents) != 1 {
		t.Errorf("content %q, %d entries", b, len(ents))
	}
}
