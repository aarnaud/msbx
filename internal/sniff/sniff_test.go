package sniff

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// clientHello captures what a real Go TLS client sends for serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: serverName == ""})
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_ = c.Handshake()
		a.Close()
	}()
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 8192)
	n, _ := io.ReadAtLeast(b, buf, 5)
	b.Close()
	return buf[:n]
}

func TestSNI(t *testing.T) {
	hello := clientHello(t, "API.GitHub.com")
	r := bufio.NewReaderSize(bytes.NewReader(hello), MaxClientHello)
	res, err := Sniff(r)
	if err != nil || res.Kind != TLS || res.Name != "api.github.com" {
		t.Fatalf("%+v %v", res, err)
	}
	// Peeked, not consumed.
	if b, _ := r.Peek(len(hello)); !bytes.Equal(b, hello) {
		t.Fatal("bytes consumed")
	}
}

func TestSNISplitRecords(t *testing.T) {
	hello := clientHello(t, "split.example.com")
	// Re-frame the handshake into 3 records.
	body := hello[5:]
	var re []byte
	for i := 0; i < len(body); i += 100 {
		end := i + 100
		if end > len(body) {
			end = len(body)
		}
		re = append(re, 0x16, 0x03, 0x01, byte((end-i)>>8), byte(end-i))
		re = append(re, body[i:end]...)
	}
	res, err := Sniff(bufio.NewReaderSize(bytes.NewReader(re), MaxClientHello))
	if err != nil || res.Name != "split.example.com" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestNoSNI(t *testing.T) {
	hello := clientHello(t, "")
	res, err := Sniff(bufio.NewReaderSize(bytes.NewReader(hello), MaxClientHello))
	if res.Kind != TLS || err != ErrNoSNI {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestMalformedTLS(t *testing.T) {
	for _, in := range [][]byte{
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0xff, 0x03}, // length beyond data
		{0x16, 0x03, 0x01, 0x40, 0x01},                                // record too large
		{0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00},        // not a ClientHello
	} {
		if res, err := Sniff(bufio.NewReaderSize(bytes.NewReader(in), MaxClientHello)); err == nil {
			t.Errorf("%x accepted: %+v", in, res)
		}
	}
}

func TestHTTPHost(t *testing.T) {
	for in, want := range map[string]string{
		"GET / HTTP/1.1\r\nHost: Example.com:8080\r\nAccept: */*\r\n\r\n": "example.com",
		"POST /x HTTP/1.0\r\nhost:  deb.debian.org\r\n\r\nbody":            "deb.debian.org",
		"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n":                          "::1",
		"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n":                             "",
	} {
		res, err := Sniff(bufio.NewReaderSize(strings.NewReader(in), MaxHTTPHead))
		if err != nil || res.Kind != HTTP || res.Name != want {
			t.Errorf("%q: %+v %v", in, res, err)
		}
	}
	res, _ := Sniff(bufio.NewReaderSize(strings.NewReader("SSH-2.0-OpenSSH_9\r\n"), MaxHTTPHead))
	if res.Kind != Unknown {
		t.Errorf("ssh banner classified as %v", res.Kind)
	}
}

func TestForbidden403(t *testing.T) {
	b := string(Forbidden403("evil.com\r\nX-Injected: 1"))
	if !strings.HasPrefix(b, "HTTP/1.1 403 Forbidden\r\n") || strings.Contains(b, "\r\nX-Injected") || !strings.Contains(b, "X-Msbx-Blocked: evil.comX-Injected: 1\r\n") {
		t.Fatalf("%q", b)
	}
}

// A client that sent its whole request head and keeps the connection open
// (waiting for the response) must be classified at once.
func TestHTTPHostDoesNotWaitForMoreBytes(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() { _, _ = b.Write([]byte("GET / HTTP/1.1\r\nHost: 140.82.114.4\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n\r\n")) }()
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	t0 := time.Now()
	res, err := Sniff(bufio.NewReaderSize(a, MaxHTTPHead))
	if err != nil || res.Kind != HTTP || res.Name != "140.82.114.4" {
		t.Fatalf("%+v %v", res, err)
	}
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("waited %s for bytes that never come", d)
	}
	b.Close()
}
