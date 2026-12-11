/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

func (tnet *Net) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ctx == nil {
		panic("nil context")
	}

	switch network {
	case "ip":
	case "ip4":
		if !tnet.hasV4 {
			return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
		}
	case "ip6":
		if !tnet.hasV6 {
			return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
		}
	default:
		return nil, net.UnknownNetworkError(network)
	}

	saddrs, err := tnet.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}

	addrs := make([]netip.Addr, 0, len(saddrs))
	for _, s := range saddrs {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		switch network {
		case "ip4":
			if !addr.Is4() {
				continue
			}
		case "ip6":
			if !addr.Is6() {
				continue
			}
		}
		addrs = append(addrs, addr)
	}

	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}
	return addrs, nil
}

func (net *Net) LookupHost(host string) (addrs []string, err error) {
	return net.LookupContextHost(context.Background(), host)
}

func (tnet *Net) resolveNetIP(ctx context.Context, network, host string) (netip.Addr, string, error) {
	if ctx == nil {
		panic("nil context")
	}

	name, zone := splitHostZoneInfo(host)
	if ip, err := netip.ParseAddr(name); err == nil {
		switch network {
		case "ip":
			return ip, zone, nil
		case "ip4":
			if ip.Is4() {
				return ip, zone, nil
			}
		case "ip6":
			if ip.Is6() {
				return ip, zone, nil
			}
		default:
			return netip.Addr{}, "", net.UnknownNetworkError(network)
		}
		return netip.Addr{}, "", &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}

	addrs, err := tnet.LookupNetIP(ctx, network, name)
	if err != nil {
		return netip.Addr{}, "", err
	}
	return addrs[0], "", nil
}

// ResolveIPAddr 解析 IP 地址，语义与 net.ResolveIPAddr 对齐。
func (tnet *Net) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	ip, zone, err := tnet.resolveNetIP(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	return &net.IPAddr{IP: cloneIP(ip), Zone: zone}, nil
}

// ResolveTCPAddr 解析 TCP 地址，语义与 net.ResolveTCPAddr 对齐。
func (tnet *Net) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, err
	}
	if proto != "tcp" {
		return nil, net.UnknownNetworkError(network)
	}

	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := parsePort(network, service)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.TCPAddr{Port: port}, nil
	}

	ip, zone, err := tnet.resolveNetIP(context.Background(), ipNetworkFor(acceptV4, acceptV6), host)
	if err != nil {
		return nil, err
	}
	return &net.TCPAddr{IP: cloneIP(ip), Port: port, Zone: zone}, nil
}

// ResolveUDPAddr 解析 UDP 地址，语义与 net.ResolveUDPAddr 对齐。
func (tnet *Net) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, err
	}
	if proto != "udp" {
		return nil, net.UnknownNetworkError(network)
	}

	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := parsePort(network, service)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.UDPAddr{Port: port}, nil
	}

	ip, zone, err := tnet.resolveNetIP(context.Background(), ipNetworkFor(acceptV4, acceptV6), host)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: cloneIP(ip), Port: port, Zone: zone}, nil
}

// ResolvePingAddr 解析 ping 地址，供 DialPing / ListenPing 等接口复用。
func (tnet *Net) ResolvePingAddr(network, address string) (*PingAddr, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, err
	}
	if proto != "ping" {
		return nil, net.UnknownNetworkError(network)
	}
	if address == "" {
		return nil, errMissingAddress
	}

	ip, zone, err := tnet.resolveNetIP(context.Background(), ipNetworkFor(acceptV4, acceptV6), address)
	if err != nil {
		return nil, err
	}
	if zone != "" && ip.Is6() {
		ip = ip.WithZone(zone)
	}
	return &PingAddr{addr: ip}, nil
}

// Listen 提供与 net.Listen 对齐的标准库风格入口，目前支持 tcp/tcp4/tcp6。
func (tnet *Net) Listen(network, address string) (net.Listener, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Err: err}
	}
	if proto != "tcp" {
		return nil, &net.OpError{Op: "listen", Err: net.UnknownNetworkError(network)}
	}

	fa, pn, err := parseListenAddr(network, address, acceptV4, acceptV6, tnet.hasV4, tnet.hasV6)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}

	ln, err := gonet.ListenTCP(tnet.stack, fa, pn)
	if err != nil {
		return nil, err
	}
	return ln, nil
}

// ListenPacket 提供与 net.ListenPacket 对齐的标准库风格入口，目前支持 udp/udp4/udp6。
func (tnet *Net) ListenPacket(network, address string) (net.PacketConn, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Err: err}
	}
	if proto != "udp" {
		return nil, &net.OpError{Op: "listen", Err: net.UnknownNetworkError(network)}
	}

	fa, pn, err := parseListenAddr(network, address, acceptV4, acceptV6, tnet.hasV4, tnet.hasV6)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}

	lfa := fa
	pc, err := gonet.DialUDP(tnet.stack, &lfa, nil, pn)
	if err != nil {
		return nil, err
	}
	return pc, nil
}
