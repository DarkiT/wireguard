/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

// Package forward 提供基于 tun/netstack 的端口转发工具。
package forward

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/darkit/wireguard/tun/netstack"
)

// ContextDialer 是 TCP 转发出站连接使用的拨号函数。
type ContextDialer func(context.Context, string, string) (net.Conn, error)

// TCPForwardOptions 定义宿主机监听到虚拟栈目标的 TCP 转发选项。
type TCPForwardOptions struct {
	// Net 是用于出站连接的虚拟栈；Dialer 为空时必须设置。
	Net *netstack.Net
	// Listen 是宿主机监听地址，例如 127.0.0.1:15432。
	Listen string
	// Target 是虚拟栈目标地址，例如 10.0.0.2:5432。
	Target string
	// ListenNetwork 指定宿主机监听网络；空值表示 tcp。
	ListenNetwork string
	// DialNetwork 指定虚拟栈出站网络；空值表示 tcp。
	DialNetwork string
	// Dialer 可覆盖默认虚拟栈拨号函数。
	Dialer ContextDialer
}

// ReverseTCPForwardOptions 定义虚拟栈监听到宿主机目标的 TCP 转发选项。
type ReverseTCPForwardOptions struct {
	// Net 是用于监听虚拟地址的虚拟栈。
	Net *netstack.Net
	// Listen 是虚拟栈监听地址，例如 10.0.0.1:8080。
	Listen string
	// Target 是宿主机目标地址，例如 127.0.0.1:8080。
	Target string
	// ListenNetwork 指定虚拟栈监听网络；空值表示 tcp。
	ListenNetwork string
	// DialNetwork 指定宿主机出站网络；空值表示 tcp。
	DialNetwork string
	// Dialer 可覆盖默认宿主机拨号函数。
	Dialer ContextDialer
}

// ForwardTCP 启动宿主机到虚拟栈目标的 TCP 转发。
func ForwardTCP(ctx context.Context, options TCPForwardOptions) error {
	if ctx == nil {
		panic("nil context")
	}
	listenNetwork := defaultNetwork(options.ListenNetwork)
	dialNetwork := defaultNetwork(options.DialNetwork)
	if options.Target == "" {
		return errors.New("forward: empty target")
	}
	dialer, err := forwardDialer(options.Net, options.Dialer)
	if err != nil {
		return err
	}

	ln, err := net.Listen(listenNetwork, options.Listen)
	if err != nil {
		return err
	}
	return serveTCPForward(ctx, ln, func(ctx context.Context) (net.Conn, error) {
		return dialer(ctx, dialNetwork, options.Target)
	})
}

// ReverseForwardTCP 启动虚拟栈监听到宿主机目标的 TCP 转发。
func ReverseForwardTCP(ctx context.Context, options ReverseTCPForwardOptions) error {
	if ctx == nil {
		panic("nil context")
	}
	if options.Net == nil {
		return errors.New("forward: nil Net")
	}
	if options.Target == "" {
		return errors.New("forward: empty target")
	}
	listenNetwork := defaultNetwork(options.ListenNetwork)
	dialNetwork := defaultNetwork(options.DialNetwork)
	dialer := options.Dialer
	if dialer == nil {
		var hostDialer net.Dialer
		dialer = hostDialer.DialContext
	}

	ln, err := options.Net.Listen(listenNetwork, options.Listen)
	if err != nil {
		return err
	}
	return serveTCPForward(ctx, ln, func(ctx context.Context) (net.Conn, error) {
		return dialer(ctx, dialNetwork, options.Target)
	})
}

func defaultNetwork(network string) string {
	if network == "" {
		return "tcp"
	}
	return network
}

func forwardDialer(ns *netstack.Net, dialer ContextDialer) (ContextDialer, error) {
	if dialer != nil {
		return dialer, nil
	}
	if ns == nil {
		return nil, errors.New("forward: nil Net")
	}
	return ns.DialContext, nil
}

func serveTCPForward(ctx context.Context, ln net.Listener, dial func(context.Context) (net.Conn, error)) error {
	done := make(chan struct{})
	defer close(done)
	defer func() { _ = ln.Close() }()
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleTCPForwardConn(ctx, conn, dial)
	}
}

func handleTCPForwardConn(ctx context.Context, conn net.Conn, dial func(context.Context) (net.Conn, error)) {
	defer closeConn(conn)

	upstream, err := dial(ctx)
	if err != nil {
		return
	}
	defer closeConn(upstream)
	pipeConns(conn, upstream)
}

func closeConn(conn net.Conn) {
	if conn != nil {
		_ = conn.Close()
	}
}

func pipeConns(left, right net.Conn) {
	var once sync.Once
	closeBoth := func() {
		closeConn(left)
		closeConn(right)
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(left, right)
		once.Do(closeBoth)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(right, left)
		once.Do(closeBoth)
		done <- struct{}{}
	}()

	<-done
	<-done
}
