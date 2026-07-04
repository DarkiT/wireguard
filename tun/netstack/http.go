/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import "net/http"

// HTTPTransportOptions 定义基于虚拟栈创建 HTTP Transport 的选项。
type HTTPTransportOptions struct {
	// Base 指定要克隆的基础 Transport；nil 时克隆 http.DefaultTransport。
	Base *http.Transport
	// DisableProxy 控制是否禁用基础 Transport 的 Proxy 配置。
	DisableProxy bool
	// Dialer 指定自定义虚拟栈 Dialer；nil 时使用当前 Net 的 DialContext。
	Dialer *Dialer
}

// HTTPTransport 返回一个通过当前虚拟栈拨号的 HTTP Transport。
//
// 该方法会克隆 Base 或 http.DefaultTransport，保留连接池、TLS、HTTP/2 等标准库
// 默认行为，仅替换 DialContext，使出站 TCP 连接进入当前虚拟栈。
func (tnet *Net) HTTPTransport(options HTTPTransportOptions) *http.Transport {
	base := options.Base
	if base == nil {
		base = http.DefaultTransport.(*http.Transport)
	}

	transport := base.Clone()
	if options.Dialer != nil {
		transport.DialContext = options.Dialer.DialContext
	} else {
		transport.DialContext = tnet.DialContext
	}
	if options.DisableProxy {
		transport.Proxy = nil
	}
	return transport
}

// HTTPClient 返回一个通过当前虚拟栈出站的 HTTP Client。
func (tnet *Net) HTTPClient(options HTTPTransportOptions) *http.Client {
	return &http.Client{Transport: tnet.HTTPTransport(options)}
}
