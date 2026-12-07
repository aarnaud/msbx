// nettest: one network probe, printed as JSON {"ok","err","ms"}; run inside
// the guest by test/network.sh to measure how each denied path fails.
//
//	nettest dns NAME
//	nettest tcp HOST:PORT          (connect, then wait for the peer's first byte or EOF)
//	nettest tls IP:PORT SNI        (TLS handshake with that SNI)
//	nettest https URL              (GET, status code)
//	nettest udp HOST:PORT          (connected UDP: send, then read: refusal shows up as ECONNREFUSED)
//	nettest icmp IP                (raw ICMP echo; needs root)
package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type out struct {
	OK  bool    `json:"ok"`
	Err string  `json:"err,omitempty"`
	Ms  float64 `json:"ms"`
	Out string  `json:"out,omitempty"`
}

func main() {
	if len(os.Args) < 3 {
		os.Exit(2)
	}
	t0 := time.Now()
	res, err := run(os.Args[1], os.Args[2:])
	o := out{OK: err == nil, Ms: float64(time.Since(t0).Microseconds()) / 1000, Out: res}
	if err != nil {
		o.Err = err.Error()
	}
	_ = json.NewEncoder(os.Stdout).Encode(o)
}

func run(mode string, a []string) (string, error) {
	const to = 10 * time.Second
	switch mode {
	case "dns":
		addrs, err := net.LookupHost(a[0])
		return strings.Join(addrs, ","), err
	case "tcp":
		c, err := net.DialTimeout("tcp", a[0], to)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(to))
		b := make([]byte, 64)
		n, err := c.Read(b)
		if err != nil {
			return "", fmt.Errorf("after connect: %w", err)
		}
		return string(b[:n]), nil
	case "tls":
		d := &net.Dialer{Timeout: to}
		c, err := tls.DialWithDialer(d, "tcp", a[0], &tls.Config{ServerName: a[1]})
		if err != nil {
			return "", err
		}
		c.Close()
		return "handshake ok", nil
	case "https":
		cl := &http.Client{Timeout: to}
		r, err := cl.Get(a[0])
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(r.Body, 300))
		return fmt.Sprintf("%d %s %s", r.StatusCode, r.Header.Get("X-Msbx-Blocked"), strings.TrimSpace(string(b))), nil
	case "udp":
		c, err := net.Dial("udp", a[0])
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(to))
		if _, err := c.Write([]byte("probe")); err != nil {
			return "", err
		}
		b := make([]byte, 512)
		_, err = c.Read(b)
		if err == nil {
			return "", errors.New("unexpected reply")
		}
		return "", err
	case "icmp":
		c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		if err != nil {
			return "", err
		}
		defer c.Close()
		m := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 4242, Seq: 1, Data: []byte("msbx")}}
		wb, _ := m.Marshal(nil)
		if _, err := c.WriteTo(wb, &net.IPAddr{IP: net.ParseIP(a[0])}); err != nil {
			return "", err
		}
		_ = c.SetReadDeadline(time.Now().Add(to))
		rb := make([]byte, 1500)
		n, _, err := c.ReadFrom(rb)
		if err != nil {
			return "", err
		}
		rm, err := icmp.ParseMessage(1, rb[:n])
		if err != nil {
			return "", err
		}
		if rm.Type == ipv4.ICMPTypeEchoReply {
			return "echo reply", nil
		}
		return "", fmt.Errorf("icmp %v code %d", rm.Type, rm.Code)
	}
	return "", fmt.Errorf("unknown mode %s", mode)
}
