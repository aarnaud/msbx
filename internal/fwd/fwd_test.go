package fwd

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

func TestParseSpec(t *testing.T) {
	for in, want := range map[string]Spec{
		"3000":      {HostPort: 3000, GuestPort: 3000},
		"8080:3000": {HostPort: 8080, GuestPort: 3000},
		" 1:65535 ": {HostPort: 1, GuestPort: 65535},
	} {
		got, err := ParseSpec(in)
		if err != nil || got != want {
			t.Errorf("ParseSpec(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "65536", "a", "80:", ":80", "1:2:3", "08080", "-1"} {
		if _, err := ParseSpec(in); err == nil {
			t.Errorf("ParseSpec(%q) accepted", in)
		}
	}
}

func TestHeaderValidation(t *testing.T) {
	ok := []Header{{Port: 80}, {Port: 3000, Addr: "127.0.0.1"}, {Port: 3000, Addr: "::1"}, {Port: 3000, Addr: "127.1.2.3"}}
	bad := []Header{{Port: 0}, {Port: 70000}, {Port: 80, Addr: "10.0.0.1"}, {Port: 80, Addr: "169.254.169.254"}, {Port: 80, Addr: "example.com"}, {Port: 80, Addr: "0.0.0.0"}}
	for _, h := range ok {
		if err := h.Validate(); err != nil {
			t.Errorf("%+v rejected: %v", h, err)
		}
	}
	for _, h := range bad {
		if err := h.Validate(); err == nil {
			t.Errorf("%+v accepted", h)
		}
	}
}

func TestReadHeaderBounded(t *testing.T) {
	h, err := ReadHeader(bufio.NewReader(strings.NewReader(`{"port":3000}` + "\nrest")))
	if err != nil || h.Port != 3000 || h.Target() != "127.0.0.1:3000" {
		t.Fatalf("%+v %v", h, err)
	}
	if _, err := ReadHeader(bufio.NewReader(strings.NewReader(strings.Repeat("x", MaxHeader+10) + "\n"))); err == nil {
		t.Fatal("oversized header accepted")
	}
	if _, err := ReadHeader(bufio.NewReader(strings.NewReader(`{"port":22,"addr":"192.168.1.1"}` + "\n"))); err == nil {
		t.Fatal("non-loopback target accepted")
	}
	if err := ReadReply(bufio.NewReader(strings.NewReader("ERR connection refused\n"))); err == nil || err.Error() != "connection refused" {
		t.Fatalf("reply error = %v", err)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(0, 0, 2)
	if l.Acquire() != nil || l.Acquire() != nil {
		t.Fatal("first two rejected")
	}
	if l.Acquire() == nil {
		t.Fatal("third concurrent stream admitted")
	}
	l.Release()
	if l.Acquire() != nil {
		t.Fatal("slot not released")
	}
	r := NewLimiter(1000, 3, 0)
	n := 0
	for i := 0; i < 10; i++ {
		if r.Acquire() == nil {
			n++
		}
	}
	if n < 3 || n > 4 {
		t.Fatalf("burst admitted %d, want ~3", n)
	}
	time.Sleep(20 * time.Millisecond)
	if r.Acquire() != nil {
		t.Fatal("tokens not refilled")
	}
}

func TestIsLoopbackBind(t *testing.T) {
	for addr, want := range map[string]bool{"": true, "127.0.0.1": true, "::1": true, "localhost": true, "0.0.0.0": false, "::": false, "192.168.1.5": false} {
		if IsLoopbackBind(addr) != want {
			t.Errorf("IsLoopbackBind(%q) != %v", addr, want)
		}
	}
}
