/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"net"
	"net/netip"
	"testing"
)

func TestAddressHelpersPreserveIPv6Zone(t *testing.T) {
	t.Parallel()

	remote := netip.MustParseAddr("fe80::1")
	ap, ok, err := localAddrToUDPAddrPort("udp6", &net.UDPAddr{
		IP:   net.ParseIP("fe80::2"),
		Port: 5353,
		Zone: "eth0",
	}, remote)
	if err != nil || !ok {
		t.Fatalf("localAddrToUDPAddrPort unexpected result: ok=%v err=%v", ok, err)
	}
	if ap.Addr().Zone() != "eth0" {
		t.Fatalf("UDP AddrPort zone = %q, want eth0", ap.Addr().Zone())
	}

	addr, ok, err := localAddrToPingAddr("ping6", &net.IPAddr{
		IP:   net.ParseIP("fe80::2"),
		Zone: "eth0",
	}, remote)
	if err != nil || !ok {
		t.Fatalf("localAddrToPingAddr unexpected result: ok=%v err=%v", ok, err)
	}
	if addr.Zone() != "eth0" {
		t.Fatalf("Ping addr zone = %q, want eth0", addr.Zone())
	}
}
