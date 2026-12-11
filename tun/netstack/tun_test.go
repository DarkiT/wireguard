/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// TestParseNetwork 验证网络字符串解析覆盖 happy path 与错误路径。
func TestParseNetwork(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		network  string
		proto    string
		acceptV4 bool
		acceptV6 bool
		wantErr  bool
	}{
		{name: "tcp dual stack", network: "tcp", proto: "tcp", acceptV4: true, acceptV6: true},
		{name: "tcp4", network: "tcp4", proto: "tcp", acceptV4: true, acceptV6: false},
		{name: "udp6", network: "udp6", proto: "udp", acceptV4: false, acceptV6: true},
		{name: "ping6", network: "ping6", proto: "ping", acceptV4: false, acceptV6: true},
		{name: "invalid", network: "unix", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			proto, acceptV4, acceptV6, err := parseNetwork(tt.network)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseNetwork(%q) expected error", tt.network)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseNetwork(%q) unexpected error: %v", tt.network, err)
			}
			if proto != tt.proto ||
				acceptV4 != tt.acceptV4 ||
				acceptV6 != tt.acceptV6 {
				t.Fatalf(
					"parseNetwork(%q) = (%q,%v,%v), want (%q,%v,%v)",
					tt.network,
					proto,
					acceptV4,
					acceptV6,
					tt.proto,
					tt.acceptV4,
					tt.acceptV6,
				)
			}
		})
	}
}

// TestLookupNetIP 验证解析结果的类型过滤与错误返回符合预期。
func TestLookupNetIP(t *testing.T) {
	t.Parallel()

	dev := &Net{
		hasV4: true,
		hasV6: true,
	}

	ctx := context.Background()
	addrs, err := dev.LookupNetIP(ctx, "ip", "127.0.0.1")
	if err != nil {
		t.Fatalf("LookupNetIP(ip) unexpected error: %v", err)
	}
	if len(addrs) != 1 || !addrs[0].Is4() {
		t.Fatalf("LookupNetIP(ip) = %v, want one IPv4 loopback", addrs)
	}

	// 错误路径下 LookupNetIP 一律返回 nil，因此只需校验 err。
	_, err = dev.LookupNetIP(ctx, "ip4", "::1")
	if err == nil {
		t.Fatalf("LookupNetIP(ip4, ::1) expected error")
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("LookupNetIP(ip4, ::1) error = %v, want DNSError IsNotFound", err)
	}

	addrs, err = dev.LookupNetIP(ctx, "ip6", "::1")
	if err != nil {
		t.Fatalf("LookupNetIP(ip6) unexpected error: %v", err)
	}
	if len(addrs) != 1 || !addrs[0].Is6() {
		t.Fatalf("LookupNetIP(ip6) = %v, want one IPv6 loopback", addrs)
	}

	if _, err := dev.LookupNetIP(ctx, "tcp", "127.0.0.1"); err == nil {
		t.Fatal("LookupNetIP with invalid network expected error")
	}
}

// TestDialerContext 验证 Dialer 会把 Timeout/Deadline 收敛为更早的截止时间。
func TestDialerContext(t *testing.T) {
	t.Parallel()

	base := context.Background()
	timeoutDialer := &Dialer{Timeout: 50 * time.Millisecond}
	ctx, cancel := timeoutDialer.context(base)
	defer cancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("Dialer context should carry deadline from Timeout")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > time.Second {
		t.Fatalf("Dialer timeout deadline looks wrong, remaining=%v", remaining)
	}

	explicit := time.Now().Add(25 * time.Millisecond)
	dialer := &Dialer{
		Timeout:  time.Second,
		Deadline: explicit,
	}
	ctx, cancel = dialer.context(base)
	defer cancel()
	deadline, ok = ctx.Deadline()
	if !ok {
		t.Fatal("Dialer context should carry explicit deadline")
	}
	if deadline.After(explicit.Add(5 * time.Millisecond)) {
		t.Fatalf("deadline = %v, want not after %v", deadline, explicit)
	}

	t.Run("fallback delay defaults and disable", func(t *testing.T) {
		var d Dialer
		if !d.dualStack() {
			t.Fatal("zero-value Dialer should enable dual-stack fallback")
		}
		if got := d.fallbackDelay(); got != 300*time.Millisecond {
			t.Fatalf("fallbackDelay() = %v, want 300ms", got)
		}

		d.FallbackDelay = 125 * time.Millisecond
		if got := d.fallbackDelay(); got != 125*time.Millisecond {
			t.Fatalf("fallbackDelay() = %v, want 125ms", got)
		}

		d.FallbackDelay = -1
		if d.dualStack() {
			t.Fatal("negative FallbackDelay should disable dual-stack fallback")
		}
	})
}

// TestPingConnDeadline 验证 PingConn 的 read deadline 能够超时返回。
func TestPingConnDeadline(t *testing.T) {
	t.Parallel()

	pc := &PingConn{}
	pc.deadlineTimer.init()
	if err := pc.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline unexpected error: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, _, err := pc.ReadFrom(buf)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ReadFrom error = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("ReadFrom did not unblock on expired deadline")
	}
}

// TestLocalAddrHelpers 验证本地绑定地址转换覆盖 happy path 与错误路径。
func TestLocalAddrHelpers(t *testing.T) {
	t.Parallel()

	remote4 := netip.MustParseAddr("127.0.0.1")
	remote6 := netip.MustParseAddr("::1")

	t.Run("tcp local addr family mismatch", func(t *testing.T) {
		_, _, err := localAddrToTCPFullAddress("tcp", &net.TCPAddr{IP: net.IPv6loopback, Port: 1}, remote4)
		if err == nil {
			t.Fatal("expected mismatch error")
		}
	})

	t.Run("udp local addr unspecified with port", func(t *testing.T) {
		ap, ok, err := localAddrToUDPAddrPort("udp", &net.UDPAddr{Port: 53}, remote6)
		if err != nil || !ok {
			t.Fatalf("localAddrToUDPAddrPort unexpected result: ok=%v err=%v", ok, err)
		}
		if ap.IsValid() {
			t.Fatalf("expected invalid AddrPort with preserved port, got %v", ap)
		}
		if ap.Port() != 53 {
			t.Fatalf("expected preserved port 53, got %d", ap.Port())
		}
	})

	t.Run("ping local addr from net.IPAddr", func(t *testing.T) {
		addr, ok, err := localAddrToPingAddr("ping6", &net.IPAddr{IP: net.IPv6loopback}, remote6)
		if err != nil || !ok {
			t.Fatalf("localAddrToPingAddr unexpected result: addr=%v ok=%v err=%v", addr, ok, err)
		}
		if addr != netip.MustParseAddr("::1") {
			t.Fatalf("expected ::1, got %v", addr)
		}
	})
}

// TestResolveAddrs 验证 typed resolve API 与标准库风格返回保持一致。
func TestResolveAddrs(t *testing.T) {
	t.Parallel()

	dev := &Net{
		hasV4: true,
		hasV6: true,
	}

	t.Run("resolve ip addr with zone", func(t *testing.T) {
		addr, err := dev.ResolveIPAddr("ip6", "::1%lo0")
		if err != nil {
			t.Fatalf("ResolveIPAddr unexpected error: %v", err)
		}
		if addr == nil || !addr.IP.Equal(net.IPv6loopback) || addr.Zone != "lo0" {
			t.Fatalf("ResolveIPAddr = %#v, want ::1%%lo0", addr)
		}
	})

	t.Run("resolve tcp addr service name", func(t *testing.T) {
		addr, err := dev.ResolveTCPAddr("tcp4", "127.0.0.1:http")
		if err != nil {
			t.Fatalf("ResolveTCPAddr unexpected error: %v", err)
		}
		if addr == nil || !addr.IP.Equal(net.IPv4(127, 0, 0, 1).To4()) || addr.Port != 80 {
			t.Fatalf("ResolveTCPAddr = %#v, want 127.0.0.1:80", addr)
		}
	})

	t.Run("resolve udp wildcard", func(t *testing.T) {
		addr, err := dev.ResolveUDPAddr("udp", ":53")
		if err != nil {
			t.Fatalf("ResolveUDPAddr unexpected error: %v", err)
		}
		if addr == nil || addr.Port != 53 || len(addr.IP) != 0 {
			t.Fatalf("ResolveUDPAddr = %#v, want wildcard port 53", addr)
		}
	})

	t.Run("resolve ping addr", func(t *testing.T) {
		addr, err := dev.ResolvePingAddr("ping6", "::1")
		if err != nil {
			t.Fatalf("ResolvePingAddr unexpected error: %v", err)
		}
		if addr == nil || addr.Addr() != netip.MustParseAddr("::1") {
			t.Fatalf("ResolvePingAddr = %#v, want ::1", addr)
		}
	})
}

// TestCreateNetTUNWithOptions 验证可配置创建入口的基本约束与配置生效。
func TestCreateNetTUNWithOptions(t *testing.T) {
	t.Parallel()

	t.Run("invalid mtu", func(t *testing.T) {
		_, _, err := CreateNetTUNWithOptions(CreateNetTUNOptions{})
		if err == nil {
			t.Fatal("expected invalid MTU error")
		}
	})

	t.Run("invalid queue size", func(t *testing.T) {
		_, _, err := CreateNetTUNWithOptions(CreateNetTUNOptions{
			MTU:             1420,
			PacketQueueSize: -1,
		})
		if err == nil {
			t.Fatal("expected invalid queue size error")
		}
	})

	t.Run("custom stack options and dns clone", func(t *testing.T) {
		dns := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		stackOptions := defaultStackOptions()
		stackOptions.TransportProtocols = []stack.TransportProtocolFactory{tcp.NewProtocol}

		dev, ns, err := CreateNetTUNWithOptions(CreateNetTUNOptions{
			LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			DNSServers:     dns,
			MTU:            1400,
			StackOptions:   &stackOptions,
			DisableTCPSACK: true,
		})
		if err != nil {
			t.Fatalf("CreateNetTUNWithOptions unexpected error: %v", err)
		}
		defer func() { _ = dev.Close() }()

		if mtu, err := dev.MTU(); err != nil || mtu != 1400 {
			t.Fatalf("MTU = %d, err=%v, want 1400,nil", mtu, err)
		}
		wantDNS := netip.AddrPortFrom(dns[0], dnsDefaultPort)
		if len(ns.dnsServers) != 1 || ns.dnsServers[0] != wantDNS {
			t.Fatalf("dnsServers = %v, want cloned value %v", ns.dnsServers, wantDNS)
		}
		dns[0] = netip.MustParseAddr("8.8.8.8")
		if ns.dnsServers[0].Addr() == dns[0] {
			t.Fatal("dnsServers should be cloned from caller slice")
		}
	})

	t.Run("dns addr ports override legacy dns servers", func(t *testing.T) {
		dev, ns, err := CreateNetTUNWithOptions(CreateNetTUNOptions{
			LocalAddresses:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			DNSServers:         []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			DNSServerAddrPorts: []netip.AddrPort{netip.MustParseAddrPort("9.9.9.9:5353")},
			MTU:                1400,
		})
		if err != nil {
			t.Fatalf("CreateNetTUNWithOptions unexpected error: %v", err)
		}
		defer func() { _ = dev.Close() }()

		if len(ns.dnsServers) != 1 || ns.dnsServers[0] != netip.MustParseAddrPort("9.9.9.9:5353") {
			t.Fatalf("dnsServers = %v, want explicit AddrPort", ns.dnsServers)
		}
	})
}

// TestPartitionDialAddrs 验证 TCP 双栈地址按首地址族进行 primary/fallback 分组。
func TestPartitionDialAddrs(t *testing.T) {
	t.Parallel()

	v6a := netip.MustParseAddrPort("[::1]:80")
	v6b := netip.MustParseAddrPort("[2001:db8::1]:80")
	v4a := netip.MustParseAddrPort("127.0.0.1:80")
	v4b := netip.MustParseAddrPort("192.0.2.1:80")

	tests := []struct {
		name       string
		proto      string
		acceptV4   bool
		acceptV6   bool
		dialer     *Dialer
		addrs      []netip.AddrPort
		wantPrim   []netip.AddrPort
		wantFall   []netip.AddrPort
		wantEnable bool
	}{
		{
			name:       "disabled for udp",
			proto:      "udp",
			acceptV4:   true,
			acceptV6:   true,
			dialer:     &Dialer{},
			addrs:      []netip.AddrPort{v6a, v4a},
			wantEnable: false,
		},
		{
			name:       "disabled by negative fallback",
			proto:      "tcp",
			acceptV4:   true,
			acceptV6:   true,
			dialer:     &Dialer{FallbackDelay: -1},
			addrs:      []netip.AddrPort{v6a, v4a},
			wantEnable: false,
		},
		{
			name:       "first address ipv6",
			proto:      "tcp",
			acceptV4:   true,
			acceptV6:   true,
			dialer:     &Dialer{},
			addrs:      []netip.AddrPort{v6a, v6b, v4a, v4b},
			wantPrim:   []netip.AddrPort{v6a, v6b},
			wantFall:   []netip.AddrPort{v4a, v4b},
			wantEnable: true,
		},
		{
			name:       "first address ipv4",
			proto:      "tcp",
			acceptV4:   true,
			acceptV6:   true,
			dialer:     &Dialer{},
			addrs:      []netip.AddrPort{v4a, v4b, v6a},
			wantPrim:   []netip.AddrPort{v4a, v4b},
			wantFall:   []netip.AddrPort{v6a},
			wantEnable: true,
		},
		{
			name:       "single family only",
			proto:      "tcp",
			acceptV4:   true,
			acceptV6:   false,
			dialer:     &Dialer{},
			addrs:      []netip.AddrPort{v4a, v4b},
			wantEnable: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			prim, fall, ok := partitionDialAddrs(tt.proto, tt.acceptV4, tt.acceptV6, tt.addrs, tt.dialer)
			if ok != tt.wantEnable {
				t.Fatalf("partitionDialAddrs ok = %v, want %v", ok, tt.wantEnable)
			}
			if !ok {
				return
			}
			if len(prim) != len(tt.wantPrim) || len(fall) != len(tt.wantFall) {
				t.Fatalf(
					"partitionDialAddrs lengths = (%d,%d), want (%d,%d)",
					len(prim),
					len(fall),
					len(tt.wantPrim),
					len(tt.wantFall),
				)
			}
			for i := range prim {
				if prim[i] != tt.wantPrim[i] {
					t.Fatalf("primary[%d] = %v, want %v", i, prim[i], tt.wantPrim[i])
				}
			}
			for i := range fall {
				if fall[i] != tt.wantFall[i] {
					t.Fatalf("fallback[%d] = %v, want %v", i, fall[i], tt.wantFall[i])
				}
			}
		})
	}
}
