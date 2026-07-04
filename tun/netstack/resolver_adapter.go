/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"net"
	"net/netip"
)

// ResolverOptions 定义通过虚拟栈创建 net.Resolver 的选项。
type ResolverOptions struct {
	// Server 指定 DNS 服务器地址；零值时使用创建 Net 时配置的第一个 DNS 服务器。
	Server netip.AddrPort
	// Dialer 指定自定义虚拟栈 Dialer；nil 时使用当前 Net 的 DialContext。
	Dialer *Dialer
}

func (tnet *Net) resolverServer(options ResolverOptions) (netip.AddrPort, bool) {
	if options.Server.IsValid() {
		return normalizeDNSServer(options.Server), true
	}
	if len(tnet.dnsServers) == 0 {
		return netip.AddrPort{}, false
	}
	return tnet.dnsServers[0], true
}

// NetResolver 返回一个使用当前虚拟栈拨号的标准库 DNS Resolver。
//
// Resolver 会忽略标准库传入的系统 DNS 地址，改为使用 options.Server 或当前 Net
// 创建时配置的第一个 DNS 服务器，从而保证 DNS 查询也通过虚拟栈。
func (tnet *Net) NetResolver(options ...ResolverOptions) *net.Resolver {
	var option ResolverOptions
	if len(options) > 0 {
		option = options[0]
	}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			server, ok := tnet.resolverServer(option)
			if !ok {
				return nil, &net.DNSError{
					Err:    errNoDNSServers.Error(),
					Server: address,
				}
			}
			if option.Dialer != nil {
				return option.Dialer.DialContext(ctx, network, server.String())
			}
			return tnet.DialContext(ctx, network, server.String())
		},
	}
}
