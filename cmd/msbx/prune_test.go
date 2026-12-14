package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"msbx/internal/dockerrt"
	"msbx/internal/imgstore"
	"msbx/internal/wsreg"
)

func TestPrunePlan(t *testing.T) {
	dd := t.TempDir()
	ws := t.TempDir()
	old := time.Now().Add(-2 * pruneGrace)
	mk := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hex := func(c byte) string { return strings.Repeat(string(c), 64) }
	disk := func(c byte, digests ...string) {
		mk(filepath.Join(dd, "rootfs", hex(c)+".ext4"), "x")
		b, _ := json.Marshal(imgstore.Rootfs{Image: dockerrt.ImageInfo{ID: "sha256:" + hex(c), RepoDigests: digests}})
		mk(filepath.Join(dd, "rootfs", hex(c)+".json"), string(b))
	}
	disk('a')                                              // pinned by ID
	disk('b', "ghcr.io/x/img@sha256:"+hex('9'))            // pinned by digest
	disk('c')                                              // running
	disk('d')                                              // last run by digest
	disk('e')                                              // unused: pruned
	mk(filepath.Join(dd, "rootfs", hex('f')+".ext4"), "x") // no metadata, unused: pruned

	reg, err := wsreg.Open(dd)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := reg.Register(ws, "w", func(string) bool { return false })
	e.ImageDigests = map[string]string{"msbx-base": "sha256:" + hex('a'), "img": "ghcr.io/x/img@sha256:" + hex('9')}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	reg.Close()
	mk(filepath.Join(dd, "vms", e.Key, "upper.ext4"), "x")
	mk(filepath.Join(dd, "cache", e.Key, "cache.ext4"), "x")

	// Orphans: a kept msbx run, a running msbx run, a young one, a v3 VM of
	// a live workspace, one of a gone workspace (with its cache disk).
	mk(filepath.Join(dd, "vms", "111111111111", "upper.ext4"), "x")
	mk(filepath.Join(dd, "vms", "222222222222", "upper.ext4"), "x")
	mk(filepath.Join(dd, "vms", "333333333333", "upper.ext4"), "x")
	mk(filepath.Join(dd, "vms", "444444444444", wsFile), ws+"\n")
	mk(filepath.Join(dd, "cache", "444444444444", "cache.ext4"), "x")
	mk(filepath.Join(dd, "vms", "555555555555", wsFile), "/nonexistent/ws\n")
	mk(filepath.Join(dd, "vms", "555555555555", "image"), "foo@sha256:"+hex('d')+"\n")
	mk(filepath.Join(dd, "cache", "555555555555", "cache.ext4"), "x")
	mk(filepath.Join(dd, "tmp", "save-1.tar"), "x")
	for _, p := range []string{"111111111111", "222222222222", "444444444444", "555555555555"} {
		_ = os.Chtimes(filepath.Join(dd, "vms", p), old, old)
		_ = os.Chtimes(filepath.Join(dd, "cache", p), old, old)
	}
	_ = os.Chtimes(filepath.Join(dd, "vms", e.Key), old, old)

	pruneRunning = func(context.Context) ([]dockerrt.ContainerState, error) {
		return []dockerrt.ContainerState{
			{Name: "msbx-" + e.Key, Running: true, Labels: map[string]string{"msbx.role": "vm", "msbx.id": e.Key, "msbx.image": "sha256:" + hex('c')}},
			{Name: "msbx-run-222222222222", Running: true, Labels: map[string]string{"msbx.role": "run"}},
		}, nil
	}
	defer func() { pruneRunning = runningVMs }()

	items, kept, err := prunePlan(context.Background(), dd)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		rel, _ := filepath.Rel(dd, it.Path)
		got = append(got, it.Kind+" "+rel)
	}
	sort.Strings(got)
	want := []string{
		"cache cache/555555555555",
		"rootfs rootfs/" + hex('e') + ".ext4",
		"rootfs rootfs/" + hex('f') + ".ext4",
		"tmp tmp/save-1.tar",
		"vm vms/111111111111",
		"vm vms/555555555555",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("plan:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(kept) != 1 || !strings.Contains(kept[0], "444444444444") {
		t.Errorf("kept: %q", kept)
	}

	for _, it := range items {
		if it.Kind == "rootfs" {
			if err := imgstore.Remove(dd, it.hex); err != nil {
				t.Fatal(err)
			}
		}
	}
	left, _ := imgstore.Disks(dd)
	if len(left) != 4 {
		t.Errorf("%d disks left, want 4", len(left))
	}
	if _, err := os.Stat(filepath.Join(dd, "rootfs", hex('e')+".json")); !os.IsNotExist(err) {
		t.Errorf("metadata of a removed disk: %v", err)
	}
}
