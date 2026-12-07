package session

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	c := NewConn(&buf)
	if err := c.WriteJSON(FrameCtrl, Request{Op: OpOpen, Argv: []string{"sh"}, TTY: true, Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFrame(FrameStdin, []byte("ls\n")); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFrame(FrameStdin, nil); err != nil {
		t.Fatal(err)
	}
	typ, p, err := c.ReadFrame()
	if err != nil || typ != FrameCtrl || !bytes.Contains(p, []byte(`"op":"open"`)) {
		t.Fatalf("ctrl frame: %d %s %v", typ, p, err)
	}
	typ, p, err = c.ReadFrame()
	if err != nil || typ != FrameStdin || string(p) != "ls\n" {
		t.Fatalf("stdin frame: %d %q %v", typ, p, err)
	}
	typ, p, err = c.ReadFrame()
	if err != nil || typ != FrameStdin || len(p) != 0 {
		t.Fatalf("empty frame: %d %q %v", typ, p, err)
	}
	if _, _, err := c.ReadFrame(); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestFrameLimits(t *testing.T) {
	c := NewConn(&bytes.Buffer{})
	if err := c.WriteFrame(FrameStdin, make([]byte, MaxFrame+1)); err == nil {
		t.Fatal("oversized write accepted")
	}
	// A peer announcing a huge frame must be rejected before allocation.
	var buf bytes.Buffer
	hdr := []byte{FrameStdout, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[1:], MaxFrame+1)
	buf.Write(hdr)
	if _, _, err := NewConn(&buf).ReadFrame(); err != ErrFrameTooLarge {
		t.Fatalf("want ErrFrameTooLarge, got %v", err)
	}
	// Truncated payload.
	buf.Reset()
	binary.BigEndian.PutUint32(hdr[1:], 10)
	buf.Write(hdr)
	buf.WriteString("abc")
	if _, _, err := NewConn(&buf).ReadFrame(); err != io.ErrUnexpectedEOF {
		t.Fatalf("want ErrUnexpectedEOF, got %v", err)
	}
}

func TestRing(t *testing.T) {
	r := NewRing(8)
	r.Write([]byte("abc"))
	r.Write([]byte("defgh"))
	if got := string(r.Bytes()); got != "abcdefgh" {
		t.Fatalf("got %q", got)
	}
	r.Write([]byte("ij"))
	if got := string(r.Bytes()); got != "cdefghij" {
		t.Fatalf("got %q", got)
	}
	r.Write([]byte("0123456789"))
	if got := string(r.Bytes()); got != "23456789" {
		t.Fatalf("got %q", got)
	}
}
