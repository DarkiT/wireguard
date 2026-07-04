/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"net"
)

// ContextDialer 返回适合第三方库注入的 context-aware 拨号函数。
//
// 返回的函数会直接复用当前 Net 的 DialContext，适合接入 gRPC、Redis、
// database driver 等接受 func(context.Context, string, string) 的库。
func (tnet *Net) ContextDialer() func(context.Context, string, string) (net.Conn, error) {
	return tnet.DialContext
}

// DialerForNetwork 返回固定 network 的 context-aware 拨号函数。
//
// 该方法适合 gRPC 等只接收 address 参数的库；network 通常为 tcp、tcp4 或 tcp6。
func (tnet *Net) DialerForNetwork(network string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, address string) (net.Conn, error) {
		return tnet.DialContext(ctx, network, address)
	}
}

// DialFunc 返回兼容旧式第三方库的拨号函数。
func (tnet *Net) DialFunc() func(string, string) (net.Conn, error) {
	return tnet.Dial
}
