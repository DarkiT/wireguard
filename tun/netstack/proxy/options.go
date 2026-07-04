/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package proxy 提供基于 tun/netstack 的 SOCKS5 与 HTTP CONNECT 代理。
package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"

	"github.com/darkit/wireguard/tun/netstack"
)

// ContextDialer 是代理出站连接使用的拨号函数。
type ContextDialer func(context.Context, string, string) (net.Conn, error)

// Authenticator 定义代理认证接口。
type Authenticator interface {
	// Authenticate 校验用户名和密码，返回 true 表示认证通过。
	Authenticate(ctx context.Context, username, password string) (bool, error)
}

// StaticCredentials 使用内存用户名密码表进行代理认证。
type StaticCredentials map[string]string

// Authenticate 校验用户名密码是否匹配 StaticCredentials 中的条目。
func (s StaticCredentials) Authenticate(_ context.Context, username, password string) (bool, error) {
	want, ok := s[username]
	if !ok || len(want) != len(password) {
		return false, nil
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(password)) == 1, nil
}

func resolveDialer(ns *netstack.Net, dialer ContextDialer) (ContextDialer, error) {
	if dialer != nil {
		return dialer, nil
	}
	if ns == nil {
		return nil, errors.New("proxy: nil Net")
	}
	return ns.DialContext, nil
}
