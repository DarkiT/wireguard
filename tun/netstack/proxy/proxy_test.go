/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func echoDialer(captured *string) ContextDialer {
	return func(_ context.Context, network, address string) (net.Conn, error) {
		*captured = network + " " + address
		client, server := net.Pipe()
		go func() {
			defer closeConn(server)
			_, _ = io.Copy(server, server)
		}()
		return client, nil
	}
}

func startTCPListener(t *testing.T) net.Listener {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen unexpected error: %v", err)
	}
	return ln
}

// TestStaticCredentials 验证静态认证器覆盖成功与失败路径。
func TestStaticCredentials(t *testing.T) {
	t.Parallel()

	auth := StaticCredentials{"user": "pass"}
	ok, err := auth.Authenticate(context.Background(), "user", "pass")
	if err != nil || !ok {
		t.Fatalf("Authenticate success = (%v,%v), want true,nil", ok, err)
	}
	ok, err = auth.Authenticate(context.Background(), "user", "bad")
	if err != nil || ok {
		t.Fatalf("Authenticate failure = (%v,%v), want false,nil", ok, err)
	}
}

// TestServeSOCKS5Connect 验证 SOCKS5 CONNECT 会通过配置的 Dialer 建立出站连接并转发数据。
func TestServeSOCKS5Connect(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var captured string
	ln := startTCPListener(t)
	done := make(chan error, 1)
	go func() {
		done <- ServeSOCKS5(ctx, ln, SOCKS5Options{Dialer: echoDialer(&captured)})
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial SOCKS5 server unexpected error: %v", err)
	}
	defer closeConn(conn)

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting unexpected error: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read greeting reply unexpected error: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting reply = %v, want no-auth", reply)
	}

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len("example.test"))}
	req = append(req, "example.test"...)
	req = binary.BigEndian.AppendUint16(req, 443)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write request unexpected error: %v", err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read connect reply unexpected error: %v", err)
	}
	if resp[1] != 0x00 {
		t.Fatalf("connect reply = %v, want success", resp)
	}
	if captured != "tcp example.test:443" {
		t.Fatalf("captured dial = %q, want tcp example.test:443", captured)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write payload unexpected error: %v", err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read payload unexpected error: %v", err)
	}
	if string(payload) != "ping" {
		t.Fatalf("payload = %q, want ping", payload)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeSOCKS5 returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ServeSOCKS5 did not stop after context cancel")
	}
}

// TestServeHTTPConnect 验证 HTTP CONNECT 代理会转发隧道数据。
func TestServeHTTPConnect(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var captured string
	ln := startTCPListener(t)
	done := make(chan error, 1)
	go func() {
		done <- ServeHTTPConnect(ctx, ln, HTTPConnectOptions{Dialer: echoDialer(&captured)})
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial HTTP CONNECT server unexpected error: %v", err)
	}
	defer closeConn(conn)

	if _, err := conn.Write([]byte("CONNECT service.test:443 HTTP/1.1\r\nHost: service.test:443\r\n\r\n")); err != nil {
		t.Fatalf("write CONNECT unexpected error: %v", err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read status unexpected error: %v", err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("status line = %q, want 200", line)
	}
	for {
		line, err = reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read header unexpected error: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if captured != "tcp service.test:443" {
		t.Fatalf("captured dial = %q, want tcp service.test:443", captured)
	}

	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatalf("write tunnel payload unexpected error: %v", err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(reader, payload); err != nil {
		t.Fatalf("read tunnel payload unexpected error: %v", err)
	}
	if string(payload) != "pong" {
		t.Fatalf("payload = %q, want pong", payload)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeHTTPConnect returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ServeHTTPConnect did not stop after context cancel")
	}
}
