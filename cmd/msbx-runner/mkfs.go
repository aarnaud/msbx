package main

import (
	"archive/tar"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

type mkfsReport struct {
	OK        bool    `json:"ok"`
	Error     string  `json:"error,omitempty"`
	Out       string  `json:"out"`
	SizeMiB   int64   `json:"size_mib"`
	Inodes    int64   `json:"inodes,omitempty"`
	Entries   int64   `json:"entries,omitempty"`
	ElapsedMs float64 `json:"elapsed_ms"`
}

// mkfs builds an ext4 image. With --tar it is the read-only image rootfs:
// mke2fs >= 1.47.1 reads the tarball directly (through libarchive), so
// ownership, modes, device nodes, xattrs and hard links come from the tar and
// no root is needed. Without --tar it is an empty sparse disk (overlay upper,
// cache disk). Files are written atomically (temp + rename), mode 0660.
func mkfs(args []string) (rep mkfsReport) {
	fs := flag.NewFlagSet("mkfs", flag.ExitOnError)
	tarPath := fs.String("tar", "", "flattened rootfs tarball (read-only image mode)")
	out := fs.String("out", "", "output ext4 file")
	sizeMiB := fs.Int64("size-mib", 0, "size in MiB (default for --tar: computed from the tarball)")
	label := fs.String("label", "", "filesystem label")
	_ = fs.Parse(args)

	t0 := time.Now()
	rep.Out = *out
	fail := func(err error) mkfsReport { rep.Error = err.Error(); return rep }
	if *out == "" {
		return fail(errors.New("--out is required"))
	}
	unix.Umask(0o007)

	mke2fs := []string{"-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0"}
	if *label != "" {
		mke2fs = append(mke2fs, "-L", *label)
	}
	if *tarPath != "" {
		entries, bytes, err := scanTar(*tarPath)
		if err != nil {
			return fail(err)
		}
		rep.Entries = entries
		// Data rounded to blocks + one block of metadata per entry, +10 %,
		// +64 MiB for the fs's own structures. Read-only: no free space needed.
		size := (bytes + entries*4096) * 11 / 10
		size = size>>20 + 64
		if *sizeMiB == 0 {
			*sizeMiB = size
		}
		rep.Inodes = entries + entries/10 + 1024
		mke2fs = append(mke2fs, "-O", "^has_journal", "-N", strconv.FormatInt(rep.Inodes, 10),
			"-E", "root_owner=0:0,nodiscard", "-d", *tarPath)
	} else {
		if *sizeMiB == 0 {
			return fail(errors.New("--size-mib is required without --tar"))
		}
		// Inode tables zeroed now, by discard (hole punching on the sparse
		// file: ~0.4 s for 50 GiB, nothing allocated), so the guest kernel has
		// no lazy itable init to do. That background init issues
		// WRITE_ZEROES, which CH v55's AIO backend fails with an I/O error
		// (DESIGN.md §8). The journal stays lazy: the kernel never zero-fills it.
		mke2fs = append(mke2fs, "-E", "lazy_itable_init=0,lazy_journal_init=1,discard,root_owner=0:0")
	}
	rep.SizeMiB = *sizeMiB

	tmp := *out + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o660)
	if err != nil {
		return fail(err)
	}
	err = f.Truncate(*sizeMiB << 20) // sparse
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return fail(err)
	}
	cmd := exec.Command("mke2fs", append(mke2fs, tmp)...)
	// libarchive converts names through the locale: under "C" it rejects
	// non-ASCII (UTF-8) file and link names found in real images.
	cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8")
	if b, err := cmd.CombinedOutput(); err != nil {
		os.Remove(tmp)
		return fail(fmt.Errorf("mke2fs: %v: %s", err, b))
	}
	if err := os.Chmod(tmp, 0o660); err != nil {
		os.Remove(tmp)
		return fail(err)
	}
	if err := os.Rename(tmp, *out); err != nil {
		os.Remove(tmp)
		return fail(err)
	}
	rep.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000
	rep.OK = true
	return rep
}

// scanTar counts entries and block-rounded data bytes.
func scanTar(path string) (entries, bytes int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return entries, bytes, nil
		}
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", path, err)
		}
		entries++
		if h.Typeflag == tar.TypeReg {
			bytes += (h.Size + 4095) &^ 4095
		}
	}
}
