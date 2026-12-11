/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"errors"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestLookupContextHostNoDNSServers(t *testing.T) {
	t.Parallel()

	dev := &Net{hasV4: true}
	_, err := dev.LookupContextHost(context.Background(), "example.com")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		t.Fatalf("LookupContextHost error = %v, want DNSError", err)
	}
	if dnsErr.Err != errNoDNSServers.Error() {
		t.Fatalf("DNSError.Err = %q, want %q", dnsErr.Err, errNoDNSServers.Error())
	}
}

// TestNewRequestUsesEDNS0 验证 DNS UDP 查询携带 EDNS0 OPT 记录并声明更大的 UDP payload。
func TestNewRequestUsesEDNS0(t *testing.T) {
	t.Parallel()

	name, err := dnsmessage.NewName("example.com.")
	if err != nil {
		t.Fatalf("NewName unexpected error: %v", err)
	}
	id, udpReq, tcpReq, err := newRequest(dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		t.Fatalf("newRequest unexpected error: %v", err)
	}
	if id == 0 && len(udpReq) == 0 {
		t.Fatal("newRequest returned empty request")
	}
	if len(tcpReq) != len(udpReq)+2 {
		t.Fatalf("tcpReq length = %d, want udpReq+2 = %d", len(tcpReq), len(udpReq)+2)
	}

	var p dnsmessage.Parser
	h, err := p.Start(udpReq)
	if err != nil {
		t.Fatalf("Parser.Start unexpected error: %v", err)
	}
	if h.ID != id || !h.RecursionDesired {
		t.Fatalf("header = %+v, want id=%d RecursionDesired=true", h, id)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("SkipAllQuestions unexpected error: %v", err)
	}
	if err := p.SkipAllAnswers(); err != nil {
		t.Fatalf("SkipAllAnswers unexpected error: %v", err)
	}
	if err := p.SkipAllAuthorities(); err != nil {
		t.Fatalf("SkipAllAuthorities unexpected error: %v", err)
	}
	ah, err := p.AdditionalHeader()
	if err != nil {
		t.Fatalf("AdditionalHeader unexpected error: %v", err)
	}
	if ah.Type != dnsmessage.TypeOPT {
		t.Fatalf("additional type = %v, want OPT", ah.Type)
	}
	if ah.Class != dnsmessage.Class(dnsUDPPayloadSize) {
		t.Fatalf("OPT class = %v, want UDP payload size %d", ah.Class, dnsUDPPayloadSize)
	}
	if _, err := p.OPTResource(); err != nil {
		t.Fatalf("OPTResource unexpected error: %v", err)
	}
	if _, err := p.AdditionalHeader(); err != dnsmessage.ErrSectionDone {
		t.Fatalf("second AdditionalHeader error = %v, want ErrSectionDone", err)
	}
}
