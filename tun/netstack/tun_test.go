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
		tt := tt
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
			if proto != tt.proto || acceptV4 != tt.acceptV4 || acceptV6 != tt.acceptV6 {
				t.Fatalf("parseNetwork(%q) = (%q,%v,%v), want (%q,%v,%v)", tt.network, proto, acceptV4, acceptV6, tt.proto, tt.acceptV4, tt.acceptV6)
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

	addrs, err = dev.LookupNetIP(ctx, "ip4", "::1")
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
