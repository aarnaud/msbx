package hvsock

import (
	"bufio"
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeMuxer mimics Cloud Hypervisor's vsock muxer: it reads "CONNECT <port>\n"
// and answers "OK <n>\n" followed immediately by payload, or closes on an
// unknown port.
func fakeMuxer(t *testing.T, ln net.Listener, port string, payload string) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil || strings.TrimSpace(line) != "CONNECT "+port {
					return
				}
				// OK and payload in one write: Dial must not swallow the payload.
				_, _ = io.WriteString(c, "OK 1073741824\n"+payload)
			}(c)
		}
	}()
}

func TestDialHandshake(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fakeMuxer(t, ln, "1025", "hello")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := Dial(ctx, sock, 1025)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("payload = %q, %v", b, err)
	}
}

func TestDialClosedPort(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fakeMuxer(t, ln, "1025", "")

	start := time.Now()
	if _, err := Dial(context.Background(), sock, 9999); err == nil {
		t.Fatal("expected error for a port nobody listens on")
	}
	if time.Since(start) > time.Second {
		t.Fatal("closed port must fail fast, not hang")
	}
}

func TestParseOK(t *testing.T) {
	for _, s := range []string{"OK 5\n", "OK 4294967295\n"} {
		if err := parseOK(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "OK\n", "ERR 1\n", "OK x\n", "OK 1 2\n"} {
		if err := parseOK(s); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
}
