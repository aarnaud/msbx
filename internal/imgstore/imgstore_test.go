package imgstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRemoveBusy(t *testing.T) {
	dd := t.TempDir()
	hex := strings.Repeat("a", 64)
	dir := filepath.Join(dd, "rootfs")
	_ = os.MkdirAll(dir, 0o755)
	disk := filepath.Join(dir, hex+".ext4")
	_ = os.WriteFile(disk, []byte("x"), 0o644)

	// A build holds the lock: the disk stays.
	l, err := os.OpenFile(filepath.Join(dir, hex+".lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(l.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dd, hex); !errors.Is(err, ErrBusy) {
		t.Fatalf("Remove while building: %v, want ErrBusy", err)
	}
	if _, err := os.Stat(disk); err != nil {
		t.Fatal("disk removed during a build")
	}
	l.Close()
	if err := Remove(dd, hex); err != nil {
		t.Fatal(err)
	}
	if d, _ := Disks(dd); len(d) != 0 {
		t.Fatalf("disks left: %v", d)
	}
}
