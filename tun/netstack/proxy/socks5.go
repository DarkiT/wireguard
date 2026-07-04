/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/darkit/wireguard/tun/netstack"
)

const (
	socksVersion5 = 0x05

	socksMethodNoAuth       = 0x00
	socksMethodUserPassword = 0x02
	socksMethodNoAcceptable = 0xff

	socksCmdConnect = 0x01

	socksAddrIPv4   = 0x01
	socksAddrDomain = 0x03
	socksAddrIPv6   = 0x04

	socksReplySuccess        = 0x00
	socksReplyGeneralFailure = 0x01
)

// SOCKS5Options 定义 SOCKS5 代理选项。
type SOCKS5Options struct {
	// Net 是用于出站连接的虚拟栈；Dialer 为空时必须设置。
	Net *netstack.Net
	// Dialer 可覆盖默认出站拨号函数。
	Dialer ContextDialer
	// Auth 可选；nil 表示不启用认证。
	Auth Authenticator
}

// ServeSOCKS5 在指定 listener 上运行 SOCKS5 代理。
//
// 当前正式支持 CONNECT 命令；BIND 与 UDP ASSOCIATE 会返回 general failure。
func ServeSOCKS5(ctx context.Context, ln net.Listener, options SOCKS5Options) error {
	if ctx == nil {
		panic("nil context")
	}
	if ln == nil {
		return errors.New("proxy: nil listener")
	}

	dialer, err := resolveSOCKS5Dialer(options)
	if err != nil {
		return err
	}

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
		go handleSOCKS5Conn(ctx, conn, dialer, options.Auth)
	}
}

func resolveSOCKS5Dialer(options SOCKS5Options) (ContextDialer, error) {
	return resolveDialer(options.Net, options.Dialer)
}

func handleSOCKS5Conn(ctx context.Context, conn net.Conn, dialer ContextDialer, auth Authenticator) {
	defer closeConn(conn)

	if err := socks5Handshake(ctx, conn, auth); err != nil {
		return
	}

	target, err := readSOCKS5Request(conn)
	if err != nil {
		_ = writeSOCKS5Reply(conn, socksReplyGeneralFailure, nil)
		return
	}

	upstream, err := dialer(ctx, "tcp", target)
	if err != nil {
		_ = writeSOCKS5Reply(conn, socksReplyGeneralFailure, nil)
		return
	}
	defer closeConn(upstream)

	if err := writeSOCKS5Reply(conn, socksReplySuccess, upstream.LocalAddr()); err != nil {
		return
	}
	pipeConns(conn, upstream)
}

func socks5Handshake(ctx context.Context, conn net.Conn, auth Authenticator) error {
	header := []byte{0, 0}
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != socksVersion5 {
		return fmt.Errorf("proxy: unsupported SOCKS version %d", header[0])
	}

	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	method := chooseSOCKS5Method(methods, auth != nil)
	if _, err := conn.Write([]byte{socksVersion5, method}); err != nil {
		return err
	}
	if method == socksMethodNoAcceptable {
		return errors.New("proxy: no acceptable SOCKS5 auth method")
	}
	if method == socksMethodUserPassword {
		return socks5UserPasswordAuth(ctx, conn, auth)
	}
	return nil
}

func chooseSOCKS5Method(methods []byte, needAuth bool) byte {
	want := byte(socksMethodNoAuth)
	if needAuth {
		want = socksMethodUserPassword
	}
	for _, method := range methods {
		if method == want {
			return want
		}
	}
	return socksMethodNoAcceptable
}

func socks5UserPasswordAuth(ctx context.Context, conn net.Conn, auth Authenticator) error {
	header := []byte{0, 0}
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != 0x01 {
		return fmt.Errorf("proxy: unsupported SOCKS5 auth version %d", header[0])
	}

	username := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, username); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, header[:1]); err != nil {
		return err
	}
	password := make([]byte, int(header[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return err
	}

	ok, err := auth.Authenticate(ctx, string(username), string(password))
	if err != nil || !ok {
		_, _ = conn.Write([]byte{0x01, 0x01})
		if err != nil {
			return err
		}
		return errors.New("proxy: SOCKS5 authentication failed")
	}
	_, err = conn.Write([]byte{0x01, 0x00})
	return err
}

func readSOCKS5Request(conn net.Conn) (string, error) {
	header := []byte{0, 0, 0, 0}
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}
	if header[0] != socksVersion5 || header[1] != socksCmdConnect || header[2] != 0 {
		return "", errors.New("proxy: unsupported SOCKS5 request")
	}

	host, err := readSOCKS5Host(conn, header[3])
	if err != nil {
		return "", err
	}
	portBuf := []byte{0, 0}
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf)
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func readSOCKS5Host(conn net.Conn, atyp byte) (string, error) {
	switch atyp {
	case socksAddrIPv4:
		addr := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", err
		}
		return net.IP(addr).String(), nil
	case socksAddrIPv6:
		addr := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", err
		}
		return net.IP(addr).String(), nil
	case socksAddrDomain:
		lenBuf := []byte{0}
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", err
		}
		if lenBuf[0] == 0 {
			return "", errors.New("proxy: empty SOCKS5 domain")
		}
		name := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return "", err
		}
		return string(name), nil
	default:
		return "", fmt.Errorf("proxy: unsupported SOCKS5 address type %d", atyp)
	}
}

func writeSOCKS5Reply(conn net.Conn, reply byte, addr net.Addr) error {
	host := net.IPv4zero
	port := 0
	if tcpAddr, ok := addr.(*net.TCPAddr); ok && tcpAddr != nil {
		port = tcpAddr.Port
		if ip4 := tcpAddr.IP.To4(); ip4 != nil {
			host = ip4
		} else if ip16 := tcpAddr.IP.To16(); ip16 != nil {
			buf := []byte{socksVersion5, reply, 0, socksAddrIPv6}
			buf = append(buf, ip16...)
			buf = binary.BigEndian.AppendUint16(buf, uint16(port))
			_, err := conn.Write(buf)
			return err
		}
	}

	buf := []byte{socksVersion5, reply, 0, socksAddrIPv4}
	buf = append(buf, host.To4()...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(port))
	_, err := conn.Write(buf)
	return err
}
