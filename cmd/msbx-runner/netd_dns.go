package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"msbx/internal/netsec"
)

// The guest's resolver. It answers only names the policy allows, resolving
// them itself through the runner's resolver (never passing upstream records
// through), returns IPv4 only (IPv6 egress is not offered: AAAA gets an
// empty NOERROR), and answers everything else at once: REFUSED (or NXDOMAIN)
// with an Extended DNS Error (RFC 8914). Every query is logged; queries are
// rate-limited (DNS tunnelling).

const (
	edeBlocked    = 15 // RFC 8914: Blocked
	edeProhibited = 18 // RFC 8914: Prohibited
	answerTTL     = 60
)

func (d *netd) serveDNS(uc *net.UDPConn, tl *net.TCPListener) error {
	go func() {
		for {
			c, err := tl.AcceptTCP()
			if err != nil {
				continue
			}
			go d.dnsTCP(c)
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, from, err := uc.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := d.answer(q, 512); resp != nil {
				_, _ = uc.WriteToUDP(resp, from)
			}
		}()
	}
}

func (d *netd) dnsTCP(c *net.TCPConn) {
	defer c.Close()
	for {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(l[:])
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		resp := d.answer(q, 65535)
		if resp == nil {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out, uint16(len(resp)))
		copy(out[2:], resp)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// answer builds the response to one query; nil drops it (unparsable).
func (d *netd) answer(q []byte, maxSize int) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(q)
	if err != nil || hdr.Response {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	edns := false
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypeOPT {
			edns = true
			if sz := int(h.Class); sz > 512 && sz < maxSize {
				maxSize = sz
			}
		}
		_ = p.SkipAdditional()
	}

	rh := dnsmessage.Header{ID: hdr.ID, Response: true, OpCode: hdr.OpCode, RecursionDesired: hdr.RecursionDesired, RecursionAvailable: true}
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), rh)
	b.EnableCompression()
	fail := func(rc dnsmessage.RCode, ede uint16, text string, ev Event) []byte {
		ev.Action, ev.Kind, ev.Reason = "deny", "dns", text
		d.ev.add(ev)
		rh.RCode = rc
		b = dnsmessage.NewBuilder(make([]byte, 0, 512), rh)
		_ = b.StartQuestions()
		for _, qq := range qs {
			_ = b.Question(qq)
		}
		if edns {
			_ = b.StartAdditionals()
			data := make([]byte, 2+len(text))
			binary.BigEndian.PutUint16(data, ede)
			copy(data[2:], text)
			var rh2 dnsmessage.ResourceHeader
			_ = rh2.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
			_ = b.OPTResource(rh2, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: data}}})
		}
		out, _ := b.Finish()
		return out
	}

	if len(qs) != 1 {
		return fail(dnsmessage.RCodeFormatError, edeProhibited, "one question per query", Event{})
	}
	qq := qs[0]
	name := strings.ToLower(strings.TrimSuffix(qq.Name.String(), "."))
	ev := Event{Name: name, Port: 53}
	if !d.dnsRate.allow() {
		return fail(dnsmessage.RCodeRefused, edeProhibited, "msbx: DNS query rate limit", ev)
	}
	if a, ok := d.localNames[name]; ok {
		// metadata.google.internal: the local endpoint, nothing upstream.
		_ = b.StartQuestions()
		_ = b.Question(qq)
		_ = b.StartAnswers()
		if qq.Class == dnsmessage.ClassINET && qq.Type == dnsmessage.TypeA {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a.As4()})
		}
		out, _ := b.Finish()
		return out
	}
	if !d.pol.NameAllowed(name) {
		rc := dnsmessage.RCodeRefused
		if d.nxdom {
			rc = dnsmessage.RCodeNameError
		}
		msg := "msbx: " + name + " is not in the network policy"
		if d.pol.Blocked(name) {
			msg = "msbx: " + name + " is a package registry; use the msbx registry front"
		}
		return fail(rc, edeBlocked, msg, ev)
	}

	var answers []netip.Addr
	if qq.Class == dnsmessage.ClassINET && qq.Type == dnsmessage.TypeA {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err := d.lookup(ctx, name)
		cancel()
		if err != nil {
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				rh.RCode = dnsmessage.RCodeNameError
			} else {
				rh.RCode = dnsmessage.RCodeServerFailure
			}
		}
		var refusedWhy string
		for _, a := range addrs {
			if why, bad := netsec.Forbidden(a, d.extra...); bad {
				refusedWhy = why
				continue
			}
			answers = append(answers, a.Unmap())
		}
		if len(answers) == 0 && refusedWhy != "" {
			// DNS rebinding / SSRF: an allowed name pointing inside.
			return fail(dnsmessage.RCodeRefused, edeProhibited, "msbx: "+name+" resolves to a forbidden address ("+refusedWhy+")", ev)
		}
		d.names.add(name, answers, 5*time.Minute)
	}
	b = dnsmessage.NewBuilder(make([]byte, 0, 512), rh)
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(qq)
	_ = b.StartAnswers()
	for _, a := range answers {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: answerTTL}, dnsmessage.AResource{A: a.As4()})
	}
	if edns {
		_ = b.StartAdditionals()
		var rh2 dnsmessage.ResourceHeader
		_ = rh2.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		_ = b.OPTResource(rh2, dnsmessage.OPTResource{})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	if len(out) > maxSize {
		rh.Truncated = true
		tb := dnsmessage.NewBuilder(make([]byte, 0, 512), rh)
		_ = tb.StartQuestions()
		_ = tb.Question(qq)
		out, _ = tb.Finish()
	}
	allowEv := ev
	allowEv.Action, allowEv.Kind = "allow", "dns"
	if len(answers) > 0 {
		allowEv.Addr = answers[0].String()
	}
	d.ev.add(allowEv)
	return out
}
