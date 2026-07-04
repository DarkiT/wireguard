/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

func protocolNumberForAddr(addr netip.Addr) tcpip.NetworkProtocolNumber {
	if addr.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func addrFromIPZone(ip net.IP, zone string) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if ok && zone != "" && addr.Is6() {
		addr = addr.WithZone(zone)
	}
	return addr, ok
}

func nicIDForAddr(addr netip.Addr) tcpip.NICID {
	// netstack 当前只创建一个虚拟 NIC。IPv6 zone 在标准库地址里用于选接口，
	// 这里统一映射到该虚拟 NIC，避免静默丢弃 zone 后落到未指定接口语义。
	return netTunNICID
}

func convertToFullAddr(endpoint netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	addr := endpoint.Addr()
	protoNumber := protocolNumberForAddr(addr)
	return tcpip.FullAddress{
		NIC:  nicIDForAddr(addr),
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: endpoint.Port(),
	}, protoNumber
}

func chooseProtocol(acceptV4, acceptV6, hasV4, hasV6 bool) (tcpip.NetworkProtocolNumber, error) {
	switch {
	case acceptV4 && hasV4 && (!acceptV6 || !hasV6):
		return ipv4.ProtocolNumber, nil
	case acceptV6 && hasV6:
		return ipv6.ProtocolNumber, nil
	case acceptV4 && hasV4:
		return ipv4.ProtocolNumber, nil
	case acceptV6 && !acceptV4:
		return ipv6.ProtocolNumber, nil
	case acceptV4 && !acceptV6:
		return ipv4.ProtocolNumber, nil
	default:
		return 0, errNoSuitableAddress
	}
}

func parseNetwork(network string) (proto string, acceptV4, acceptV6 bool, err error) {
	matches := protoSplitter.FindStringSubmatch(network)
	if matches == nil {
		return "", false, false, net.UnknownNetworkError(network)
	}
	proto = matches[1]
	if len(matches[2]) == 0 {
		return proto, true, true, nil
	}
	acceptV4 = matches[2][0] == '4'
	return proto, acceptV4, !acceptV4, nil
}

func splitHostZone(host string) string {
	if zidx := strings.LastIndexByte(host, '%'); zidx != -1 {
		return host[:zidx]
	}
	return host
}

func splitHostZoneInfo(host string) (name, zone string) {
	if zidx := strings.LastIndexByte(host, '%'); zidx != -1 {
		return host[:zidx], host[zidx+1:]
	}
	return host, ""
}

func parseListenAddr(
	network, address string,
	acceptV4, acceptV6 bool,
	hasV4, hasV6 bool,
) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	host, sport, err := net.SplitHostPort(address)
	if err != nil {
		return tcpip.FullAddress{}, 0, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil || port < 0 || port > 65535 {
		return tcpip.FullAddress{}, 0, errNumericPort
	}

	fa := tcpip.FullAddress{NIC: netTunNICID, Port: uint16(port)}
	if host == "" {
		pn, err := chooseProtocol(acceptV4, acceptV6, hasV4, hasV6)
		if err != nil {
			return tcpip.FullAddress{}, 0, err
		}
		if pn == ipv4.ProtocolNumber {
			fa.Addr = tcpip.AddrFromSlice(netip.IPv4Unspecified().AsSlice())
		} else {
			fa.Addr = tcpip.AddrFromSlice(netip.IPv6Unspecified().AsSlice())
		}
		return fa, pn, nil
	}

	ip, err := netip.ParseAddr(splitHostZone(host))
	if err != nil {
		return tcpip.FullAddress{}, 0, err
	}
	if ip.Is4() && !acceptV4 {
		return tcpip.FullAddress{}, 0, errNoSuitableAddress
	}
	if ip.Is6() && !acceptV6 {
		return tcpip.FullAddress{}, 0, errNoSuitableAddress
	}
	fa.Addr = tcpip.AddrFromSlice(ip.AsSlice())
	return fa, protocolNumberForAddr(ip), nil
}

func localAddrToTCPFullAddress(network string, addr net.Addr, remote netip.Addr) (tcpip.FullAddress, bool, error) {
	if addr == nil {
		return tcpip.FullAddress{}, false, nil
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return tcpip.FullAddress{}, false, fmt.Errorf("%s local address must be *net.TCPAddr, got %T", network, addr)
	}
	if tcpAddr.Port < 0 || tcpAddr.Port > 65535 {
		return tcpip.FullAddress{}, false, errNumericPort
	}
	fa := tcpip.FullAddress{NIC: netTunNICID, Port: uint16(tcpAddr.Port)}
	if len(tcpAddr.IP) == 0 || tcpAddr.IP.IsUnspecified() {
		return fa, true, nil
	}
	ip, ok := addrFromIPZone(tcpAddr.IP, tcpAddr.Zone)
	if !ok {
		return tcpip.FullAddress{}, false, fmt.Errorf("%s local address is invalid", network)
	}
	if (remote.Is4() && !ip.Is4()) || (remote.Is6() && !ip.Is6()) {
		return tcpip.FullAddress{}, false, fmt.Errorf("%s local address family does not match remote", network)
	}
	fa.NIC = nicIDForAddr(ip)
	fa.Addr = tcpip.AddrFromSlice(ip.AsSlice())
	return fa, true, nil
}

func localAddrToUDPAddrPort(network string, addr net.Addr, remote netip.Addr) (netip.AddrPort, bool, error) {
	if addr == nil {
		return netip.AddrPort{}, false, nil
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false, fmt.Errorf("%s local address must be *net.UDPAddr, got %T", network, addr)
	}
	if udpAddr.Port < 0 || udpAddr.Port > 65535 {
		return netip.AddrPort{}, false, errNumericPort
	}
	if len(udpAddr.IP) == 0 || udpAddr.IP.IsUnspecified() {
		return netip.AddrPortFrom(netip.Addr{}, uint16(udpAddr.Port)), true, nil
	}
	ip, ok := addrFromIPZone(udpAddr.IP, udpAddr.Zone)
	if !ok {
		return netip.AddrPort{}, false, fmt.Errorf("%s local address is invalid", network)
	}
	if (remote.Is4() && !ip.Is4()) || (remote.Is6() && !ip.Is6()) {
		return netip.AddrPort{}, false, fmt.Errorf("%s local address family does not match remote", network)
	}
	return netip.AddrPortFrom(ip, uint16(udpAddr.Port)), true, nil
}

func localAddrToPingAddr(network string, addr net.Addr, remote netip.Addr) (netip.Addr, bool, error) {
	if addr == nil {
		return netip.Addr{}, false, nil
	}
	var ip netip.Addr
	switch v := addr.(type) {
	case *PingAddr:
		ip = v.addr
	case *net.IPAddr:
		if len(v.IP) == 0 || v.IP.IsUnspecified() {
			if remote.Is4() {
				return netip.IPv4Unspecified(), true, nil
			}
			return netip.IPv6Unspecified(), true, nil
		}
		var ok bool
		ip, ok = addrFromIPZone(v.IP, v.Zone)
		if !ok {
			return netip.Addr{}, false, fmt.Errorf("%s local address is invalid", network)
		}
	default:
		return netip.Addr{}, false, fmt.Errorf("%s local address must be *PingAddr or *net.IPAddr, got %T", network, addr)
	}
	if !ip.IsValid() || ip.IsUnspecified() {
		if remote.Is4() {
			return netip.IPv4Unspecified(), true, nil
		}
		return netip.IPv6Unspecified(), true, nil
	}
	if (remote.Is4() && !ip.Is4()) || (remote.Is6() && !ip.Is6()) {
		return netip.Addr{}, false, fmt.Errorf("%s local address family does not match remote", network)
	}
	return ip, true, nil
}

func ipNetworkFor(acceptV4, acceptV6 bool) string {
	switch {
	case acceptV4 && acceptV6:
		return "ip"
	case acceptV4:
		return "ip4"
	default:
		return "ip6"
	}
}

func cloneIP(addr netip.Addr) net.IP {
	return append(net.IP(nil), addr.AsSlice()...)
}

func parsePort(network, service string) (int, error) {
	port, err := strconv.Atoi(service)
	if err == nil {
		if port < 0 || port > 65535 {
			return 0, errNumericPort
		}
		return port, nil
	}

	port, err = net.LookupPort(network, service)
	if err != nil {
		return 0, err
	}
	if port < 0 || port > 65535 {
		return 0, errNumericPort
	}
	return port, nil
}

func partialDeadline(now, deadline time.Time, addrsRemaining int) (time.Time, error) {
	if deadline.IsZero() {
		return deadline, nil
	}
	timeRemaining := deadline.Sub(now)
	if timeRemaining <= 0 {
		return time.Time{}, errTimeout
	}
	timeout := timeRemaining / time.Duration(addrsRemaining)
	const saneMinimum = 2 * time.Second
	if timeout < saneMinimum {
		timeout = min(timeRemaining, saneMinimum)
	}
	return now.Add(timeout), nil
}

func partitionAddrPorts(
	addrs []netip.AddrPort,
	strategy func(netip.AddrPort) bool,
) (primaries, fallbacks []netip.AddrPort) {
	var primaryLabel bool
	for i, addr := range addrs {
		label := strategy(addr)
		if i == 0 || label == primaryLabel {
			primaryLabel = label
			primaries = append(primaries, addr)
		} else {
			fallbacks = append(fallbacks, addr)
		}
	}
	return primaries, fallbacks
}

func isIPv4AddrPort(addr netip.AddrPort) bool {
	return addr.IsValid() && addr.Addr().Is4()
}

func partitionDialAddrs(
	proto string,
	acceptV4, acceptV6 bool,
	addrs []netip.AddrPort,
	dialer *Dialer,
) (primaries, fallbacks []netip.AddrPort, ok bool) {
	if proto != "tcp" || dialer == nil || !dialer.dualStack() || !acceptV4 || !acceptV6 {
		return nil, nil, false
	}
	primaries, fallbacks = partitionAddrPorts(addrs, isIPv4AddrPort)
	if len(fallbacks) == 0 {
		return nil, nil, false
	}
	return primaries, fallbacks, true
}

var protoSplitter = regexp.MustCompile(`^(tcp|udp|ping)(4|6)?$`)
