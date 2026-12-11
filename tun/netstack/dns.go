/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const dnsUDPPayloadSize = 1232
const dnsDefaultPort = 53

func normalizeDNSServer(server netip.AddrPort) netip.AddrPort {
	if !server.IsValid() || server.Port() != 0 {
		return server
	}
	return netip.AddrPortFrom(server.Addr(), dnsDefaultPort)
}

func normalizeDNSServers(options CreateNetTUNOptions) []netip.AddrPort {
	if len(options.DNSServerAddrPorts) > 0 {
		servers := make([]netip.AddrPort, 0, len(options.DNSServerAddrPorts))
		for _, server := range options.DNSServerAddrPorts {
			servers = append(servers, normalizeDNSServer(server))
		}
		return servers
	}

	servers := make([]netip.AddrPort, 0, len(options.DNSServers))
	for _, server := range options.DNSServers {
		servers = append(servers, netip.AddrPortFrom(server, dnsDefaultPort))
	}
	return servers
}

func isDomainName(s string) bool {
	l := len(s)
	if l == 0 || l > 254 || l == 254 && s[l-1] != '.' {
		return false
	}
	last := byte('.')
	nonNumeric := false
	partlen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		default:
			return false
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_':
			nonNumeric = true
			partlen++
		case '0' <= c && c <= '9':
			partlen++
		case c == '-':
			if last == '.' {
				return false
			}
			partlen++
			nonNumeric = true
		case c == '.':
			if last == '.' || last == '-' {
				return false
			}
			if partlen > 63 || partlen == 0 {
				return false
			}
			partlen = 0
		}
		last = c
	}
	if last == '-' || partlen > 63 {
		return false
	}
	return nonNumeric
}

func randU16() uint16 {
	var b [2]byte
	_, err := rand.Read(b[:])
	if err != nil {
		panic(err)
	}
	return binary.LittleEndian.Uint16(b[:])
}

func newRequest(q dnsmessage.Question) (id uint16, udpReq, tcpReq []byte, err error) {
	id = randU16()
	b := dnsmessage.NewBuilder(make([]byte, 2, 2+dnsUDPPayloadSize), dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return 0, nil, nil, err
	}
	if err := b.Question(q); err != nil {
		return 0, nil, nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return 0, nil, nil, err
	}
	root, err := dnsmessage.NewName(".")
	if err != nil {
		return 0, nil, nil, err
	}
	if err := b.OPTResource(dnsmessage.ResourceHeader{
		Name:  root,
		Class: dnsmessage.Class(dnsUDPPayloadSize),
	}, dnsmessage.OPTResource{}); err != nil {
		return 0, nil, nil, err
	}
	tcpReq, err = b.Finish()
	if err != nil {
		return 0, nil, nil, err
	}
	udpReq = tcpReq[2:]
	l := len(tcpReq) - 2
	tcpReq[0] = byte(l >> 8)
	tcpReq[1] = byte(l)
	return id, udpReq, tcpReq, err
}

func equalASCIIName(x, y dnsmessage.Name) bool {
	if x.Length != y.Length {
		return false
	}
	for i := 0; i < int(x.Length); i++ {
		a := x.Data[i]
		b := y.Data[i]
		if 'A' <= a && a <= 'Z' {
			a += 0x20
		}
		if 'A' <= b && b <= 'Z' {
			b += 0x20
		}
		if a != b {
			return false
		}
	}
	return true
}

func checkResponse(
	reqID uint16,
	reqQues dnsmessage.Question,
	respHdr dnsmessage.Header,
	respQues dnsmessage.Question,
) bool {
	if !respHdr.Response {
		return false
	}
	if reqID != respHdr.ID {
		return false
	}
	if reqQues.Type != respQues.Type || reqQues.Class != respQues.Class || !equalASCIIName(reqQues.Name, respQues.Name) {
		return false
	}
	return true
}

func dnsPacketRoundTrip(
	c net.Conn,
	id uint16,
	query dnsmessage.Question,
	b []byte,
) (dnsmessage.Parser, dnsmessage.Header, error) {
	if _, err := c.Write(b); err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	b = make([]byte, dnsUDPPayloadSize)
	for {
		n, err := c.Read(b)
		if err != nil {
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
		var p dnsmessage.Parser
		h, err := p.Start(b[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil || !checkResponse(id, query, h, q) {
			continue
		}
		return p, h, nil
	}
}

func dnsStreamRoundTrip(
	c net.Conn,
	id uint16,
	query dnsmessage.Question,
	b []byte,
) (dnsmessage.Parser, dnsmessage.Header, error) {
	if _, err := c.Write(b); err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	b = make([]byte, 1280)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	l := int(b[0])<<8 | int(b[1])
	if l > len(b) {
		b = make([]byte, l)
	}
	n, err := io.ReadFull(c, b[:l])
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	var p dnsmessage.Parser
	h, err := p.Start(b[:n])
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotUnmarshalDNSMessage
	}
	q, err := p.Question()
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotUnmarshalDNSMessage
	}
	if !checkResponse(id, query, h, q) {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errInvalidDNSResponse
	}
	return p, h, nil
}

func normalizeContextError(err error) error {
	switch err {
	case context.Canceled:
		return errCanceled
	case context.DeadlineExceeded:
		return errTimeout
	default:
		return err
	}
}

func (tnet *Net) exchangeRoundTrip(
	parent context.Context,
	server netip.AddrPort,
	q dnsmessage.Question,
	id uint16,
	req []byte,
	useUDP bool,
	timeout time.Duration,
) (dnsmessage.Parser, dnsmessage.Header, error) {
	ctx, cancel := context.WithDeadline(parent, time.Now().Add(timeout))
	defer cancel()

	var c net.Conn
	var err error
	if useUDP {
		c, err = tnet.DialUDPAddrPort(netip.AddrPort{}, server)
	} else {
		c, err = tnet.DialContextTCPAddrPort(ctx, server)
	}
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	defer c.Close()

	if d, ok := ctx.Deadline(); ok && !d.IsZero() {
		if err := c.SetDeadline(d); err != nil {
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
	}

	var p dnsmessage.Parser
	var h dnsmessage.Header
	if useUDP {
		p, h, err = dnsPacketRoundTrip(c, id, q, req)
	} else {
		p, h, err = dnsStreamRoundTrip(c, id, q, req)
	}
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, normalizeContextError(err)
	}
	if err := p.SkipQuestion(); err != dnsmessage.ErrSectionDone {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errInvalidDNSResponse
	}
	return p, h, nil
}

func (tnet *Net) exchange(
	ctx context.Context,
	server netip.AddrPort,
	q dnsmessage.Question,
	timeout time.Duration,
) (dnsmessage.Parser, dnsmessage.Header, error) {
	q.Class = dnsmessage.ClassINET
	id, udpReq, tcpReq, err := newRequest(q)
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotMarshalDNSMessage
	}

	for _, useUDP := range []bool{true, false} {
		req := tcpReq
		if useUDP {
			req = udpReq
		}
		p, h, err := tnet.exchangeRoundTrip(ctx, server, q, id, req, useUDP, timeout)
		if err != nil {
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
		if h.Truncated {
			continue
		}
		return p, h, nil
	}
	return dnsmessage.Parser{}, dnsmessage.Header{}, errNoAnswerFromDNSServer
}

func checkHeader(p *dnsmessage.Parser, h dnsmessage.Header) error {
	if h.RCode == dnsmessage.RCodeNameError {
		return errNoSuchHost
	}
	_, err := p.AnswerHeader()
	if err != nil && err != dnsmessage.ErrSectionDone {
		return errCannotUnmarshalDNSMessage
	}
	if h.RCode == dnsmessage.RCodeSuccess &&
		!h.Authoritative &&
		!h.RecursionAvailable &&
		err == dnsmessage.ErrSectionDone {
		return errLameReferral
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		if h.RCode == dnsmessage.RCodeServerFailure {
			return errServerTemporarilyMisbehaving
		}
		return errServerMisbehaving
	}
	return nil
}

func skipToAnswer(p *dnsmessage.Parser, qtype dnsmessage.Type) error {
	for {
		h, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			return errNoSuchHost
		}
		if err != nil {
			return errCannotUnmarshalDNSMessage
		}
		if h.Type == qtype {
			return nil
		}
		if err := p.SkipAnswer(); err != nil {
			return errCannotUnmarshalDNSMessage
		}
	}
}

func (tnet *Net) tryOneName(
	ctx context.Context,
	name string,
	qtype dnsmessage.Type,
) (dnsmessage.Parser, string, error) {
	var lastErr error
	if len(tnet.dnsServers) == 0 {
		return dnsmessage.Parser{}, "", &net.DNSError{
			Err:  errNoDNSServers.Error(),
			Name: name,
		}
	}

	n, err := dnsmessage.NewName(name)
	if err != nil {
		return dnsmessage.Parser{}, "", errCannotMarshalDNSMessage
	}
	q := dnsmessage.Question{
		Name:  n,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}

	for range 2 {
		for _, server := range tnet.dnsServers {
			p, h, err := tnet.exchange(ctx, server, q, time.Second*5)
			if err != nil {
				dnsErr := &net.DNSError{
					Err:    err.Error(),
					Name:   name,
					Server: server.String(),
				}
				if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
					dnsErr.IsTimeout = true
				}
				if _, ok := err.(*net.OpError); ok {
					dnsErr.IsTemporary = true
				}
				lastErr = dnsErr
				continue
			}

			if err := checkHeader(&p, h); err != nil {
				dnsErr := &net.DNSError{
					Err:    err.Error(),
					Name:   name,
					Server: server.String(),
				}
				if err == errServerTemporarilyMisbehaving {
					dnsErr.IsTemporary = true
				}
				if err == errNoSuchHost {
					dnsErr.IsNotFound = true
					return p, server.String(), dnsErr
				}
				lastErr = dnsErr
				continue
			}

			err = skipToAnswer(&p, qtype)
			if err == nil {
				return p, server.String(), nil
			}
			lastErr = &net.DNSError{
				Err:    err.Error(),
				Name:   name,
				Server: server.String(),
			}
			if err == errNoSuchHost {
				lastErr.(*net.DNSError).IsNotFound = true
				return p, server.String(), lastErr
			}
		}
	}
	return dnsmessage.Parser{}, "", lastErr
}
