/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package forward

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func testEchoDialer(captured *string) ContextDialer {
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

// TestServeTCPForward 验证 TCP 转发器会通过配置 Dialer 转发数据。
func TestServeTCPForward(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen unexpected error: %v", err)
	}

	var captured string
	done := make(chan error, 1)
	go func() {
		done <- serveTCPForward(ctx, ln, func(ctx context.Context) (net.Conn, error) {
			return testEchoDialer(&captured)(ctx, "tcp", "target.test:443")
		})
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial forward listener unexpected error: %v", err)
	}
	defer closeConn(conn)

	if _, err := conn.Write([]byte("data")); err != nil {
		t.Fatalf("write payload unexpected error: %v", err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read payload unexpected error: %v", err)
	}
	if string(payload) != "data" {
		t.Fatalf("payload = %q, want data", payload)
	}
	if captured != "tcp target.test:443" {
		t.Fatalf("captured dial = %q, want tcp target.test:443", captured)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveTCPForward returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("serveTCPForward did not stop after context cancel")
	}
}
