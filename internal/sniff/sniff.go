// Package sniff identifies the destination name of a TCP stream from its
// first bytes, without terminating TLS: the SNI of a TLS ClientHello, or the
// Host header of a plain HTTP request. All parsing is bounded.
package sniff

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// MaxClientHello bounds how much is buffered to find the SNI (ClientHellos
// with post-quantum key shares are ~1.8 KiB; allow multiple records).
const MaxClientHello = 16 << 10

// MaxHTTPHead bounds the request line + headers read to find Host.
const MaxHTTPHead = 16 << 10

type Kind int

const (
	Unknown Kind = iota
	TLS
	HTTP
)

// Result of sniffing.
type Result struct {
	Kind Kind
	Name string // SNI or Host (without port), lower case; may be empty
}

var ErrNoSNI = errors.New("TLS ClientHello without SNI")

// Sniff peeks at r (not consuming: the caller relays r afterwards) and
// classifies the stream.
func Sniff(r *bufio.Reader) (Result, error) {
	b, err := r.Peek(1)
	if err != nil {
		return Result{}, err
	}
	switch {
	case b[0] == 0x16: // TLS handshake record
		name, err := peekSNI(r)
		return Result{Kind: TLS, Name: name}, err
	case isHTTPMethodStart(b[0]):
		name, err := peekHost(r)
		if err != nil {
			return Result{Kind: Unknown}, nil
		}
		return Result{Kind: HTTP, Name: name}, nil
	}
	return Result{Kind: Unknown}, nil
}

func isHTTPMethodStart(c byte) bool { return c >= 'A' && c <= 'Z' }

// peekSNI reassembles the handshake message from TLS records (a ClientHello
// may span several) and extracts server_name.
func peekSNI(r *bufio.Reader) (string, error) {
	var hs []byte
	off := 0
	for {
		hdr, err := r.Peek(off + 5)
		if err != nil {
			return "", fmt.Errorf("short TLS record: %w", err)
		}
		h := hdr[off:]
		if h[0] != 0x16 || h[1] != 0x03 {
			return "", errors.New("not a TLS handshake")
		}
		n := int(binary.BigEndian.Uint16(h[3:5]))
		if n == 0 || off+5+n > MaxClientHello {
			return "", errors.New("TLS record too large")
		}
		rec, err := r.Peek(off + 5 + n)
		if err != nil {
			return "", fmt.Errorf("short TLS record: %w", err)
		}
		hs = append(hs, rec[off+5:]...)
		off += 5 + n
		if len(hs) >= 4 {
			if hs[0] != 0x01 { // client_hello
				return "", errors.New("first handshake message is not a ClientHello")
			}
			total := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if total > MaxClientHello {
				return "", errors.New("ClientHello too large")
			}
			if len(hs) >= total {
				return parseClientHello(hs[4:total])
			}
		}
	}
}

func parseClientHello(b []byte) (string, error) {
	p := parser{b: b}
	p.skip(2 + 32)           // version, random
	p.skip(int(p.u8()))      // session id
	p.skip(int(p.u16()))     // cipher suites
	p.skip(int(p.u8()))      // compression methods
	if p.err != nil || p.left() == 0 {
		return "", ErrNoSNI // no extensions
	}
	ext := parser{b: p.bytes(int(p.u16()))}
	for p.err == nil && ext.err == nil && ext.left() >= 4 {
		typ, data := ext.u16(), ext.bytes(int(ext.u16()))
		if typ != 0 { // server_name
			continue
		}
		sn := parser{b: data}
		list := parser{b: sn.bytes(int(sn.u16()))}
		for list.err == nil && list.left() >= 3 {
			nt, name := list.u8(), list.bytes(int(list.u16()))
			if nt == 0 && list.err == nil {
				return strings.ToLower(string(name)), nil
			}
		}
	}
	if p.err != nil || ext.err != nil {
		return "", errors.New("malformed ClientHello")
	}
	return "", ErrNoSNI
}

type parser struct {
	b   []byte
	err error
}

func (p *parser) left() int { return len(p.b) }
func (p *parser) need(n int) bool {
	if p.err != nil || n < 0 || len(p.b) < n {
		p.err = io.ErrUnexpectedEOF
		return false
	}
	return true
}
func (p *parser) skip(n int) {
	if p.need(n) {
		p.b = p.b[n:]
	}
}
func (p *parser) u8() byte {
	if !p.need(1) {
		return 0
	}
	v := p.b[0]
	p.b = p.b[1:]
	return v
}
func (p *parser) u16() uint16 {
	if !p.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(p.b)
	p.b = p.b[2:]
	return v
}
func (p *parser) bytes(n int) []byte {
	if !p.need(n) {
		return nil
	}
	v := p.b[:n]
	p.b = p.b[n:]
	return v
}

// peekHost finds the Host header of an HTTP/1.x request head. It only ever
// asks for one byte more than is already buffered, so it returns as soon as
// the head is complete: a client that sent its whole request and waits for
// the response must never stall here.
func peekHost(r *bufio.Reader) (string, error) {
	for {
		b, _ := r.Peek(r.Buffered())
		if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
			return parseHost(b[:i])
		}
		if len(b) >= MaxHTTPHead {
			return "", errors.New("HTTP head too large")
		}
		if _, err := r.Peek(len(b) + 1); err != nil {
			return "", err
		}
	}
}

func parseHost(head []byte) (string, error) {
	lines := strings.Split(string(head), "\r\n")
	if len(lines) == 0 || !strings.Contains(lines[0], " HTTP/1.") {
		return "", errors.New("not an HTTP/1.x request")
	}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "host") {
			h := strings.TrimSpace(v)
			if host, _, err := net.SplitHostPort(h); err == nil {
				h = host
			}
			return strings.ToLower(strings.Trim(h, "[]")), nil
		}
	}
	return "", nil
}

// TLSAlert is a fatal access_denied alert record (TLS 1.2 framing, accepted
// by every client before the handshake completes).
var TLSAlert = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 49}

// Forbidden403 is the plain-HTTP denial response.
func Forbidden403(host string) []byte {
	host = sanitizeHeader(host)
	body := fmt.Sprintf("Blocked by msbx network policy: %s. Run `msbxctl denied` or `msbxctl request-access`.\n", host)
	return []byte(fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-Msbx-Blocked: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", sanitizeHeader(host), len(body), body))
}

func sanitizeHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
