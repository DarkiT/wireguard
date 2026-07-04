/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// TestHTTPClientUsesNetstack 验证 HTTPClient 会通过虚拟栈 DialContext 访问栈内服务。
func TestHTTPClientUsesNetstack(t *testing.T) {
	t.Parallel()

	dev, tnet, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN unexpected error: %v", err)
	}
	defer func() { _ = dev.Close() }()

	ln, err := tnet.Listen("tcp", "10.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen unexpected error: %v", err)
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}),
	}
	defer func() { _ = server.Close() }()
	go func() { _ = server.Serve(ln) }()

	client := tnet.HTTPClient(HTTPTransportOptions{})
	resp, err := client.Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("HTTPClient.Get unexpected error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll unexpected error: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
}

// TestHTTPTransportOptions 验证 HTTPTransport 克隆基础配置且可禁用代理。
func TestHTTPTransportOptions(t *testing.T) {
	t.Parallel()

	tnet := &Net{}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = http.ProxyFromEnvironment

	transport := tnet.HTTPTransport(HTTPTransportOptions{
		Base:         base,
		DisableProxy: true,
	})
	if transport == base {
		t.Fatal("HTTPTransport should clone base transport")
	}
	if transport.Proxy != nil {
		t.Fatal("HTTPTransport should clear Proxy when DisableProxy is true")
	}
	if base.Proxy == nil {
		t.Fatal("HTTPTransport should not mutate base transport")
	}
	if transport.DialContext == nil {
		t.Fatal("HTTPTransport should install DialContext")
	}
}

// TestContextDialerHelpers 验证通用拨号适配函数能接入栈内 TCP 服务。
func TestContextDialerHelpers(t *testing.T) {
	t.Parallel()

	dev, tnet, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN unexpected error: %v", err)
	}
	defer func() { _ = dev.Close() }()

	ln, err := tnet.Listen("tcp", "10.0.0.2:0")
	if err != nil {
		t.Fatalf("Listen unexpected error: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("hello"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	conn, err := tnet.DialerForNetwork("tcp")(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialerForNetwork unexpected error: %v", err)
	}
	defer func() { _ = conn.Close() }()

	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull unexpected error: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("read %q, want hello", buf)
	}
}

// TestNetResolverDialNoDNSServers 验证 NetResolver 在未配置 DNS 时返回明确错误。
func TestNetResolverDialNoDNSServers(t *testing.T) {
	t.Parallel()

	resolver := (&Net{}).NetResolver()
	_, err := resolver.Dial(context.Background(), "udp", "ignored:53")
	if err == nil {
		t.Fatal("NetResolver Dial expected no DNS server error")
	}
}
