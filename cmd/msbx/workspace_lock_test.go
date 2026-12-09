package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A VM's disks are locked the way cloud-hypervisor locks them (an OFD
// write lock on the whole file): the v3 migration must not move them.
func TestDisksInUse(t *testing.T) {
	dd := t.TempDir()
	disk := filepath.Join(dd, "vms", "c7ca2f3cebc4", "upper.ext4")
	if err := os.MkdirAll(filepath.Dir(disk), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(disk, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if disksInUse(dd, "c7ca2f3cebc4") {
		t.Fatal("unlocked disk reported in use")
	}
	f, err := os.OpenFile(disk, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lk := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lk); err != nil {
		t.Fatal(err)
	}
	if !disksInUse(dd, "c7ca2f3cebc4") {
		t.Fatal("locked disk not seen")
	}
}
