/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
)

func TestNetTunCloseIsIdempotent(t *testing.T) {
	t.Parallel()

	dev, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN unexpected error: %v", err)
	}

	if err := dev.Close(); err != nil {
		t.Fatalf("first Close unexpected error: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close unexpected error: %v", err)
	}

	bufs := [][]byte{make([]byte, 64)}
	sizes := make([]int, 1)
	if _, err := dev.Read(bufs, sizes, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close error = %v, want os.ErrClosed", err)
	}
	if _, err := dev.Write(bufs, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after Close error = %v, want os.ErrClosed", err)
	}
}

// TestNetTunWriteValidation 验证 Write 释放路径前先校验协议，并正确返回部分成功计数。
func TestNetTunWriteValidation(t *testing.T) {
	t.Parallel()

	dev, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN unexpected error: %v", err)
	}
	defer func() { _ = dev.Close() }()

	ipv4 := []byte{
		0x45, 0, 0, 20,
		0, 0, 0, 0,
		64, 1, 0, 0,
		10, 0, 0, 2,
		10, 0, 0, 1,
	}
	n, err := dev.Write([][]byte{ipv4, {0xf0}}, 0)
	if !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("Write invalid packet error = %v, want EAFNOSUPPORT", err)
	}
	if n != 1 {
		t.Fatalf("Write invalid packet count = %d, want 1", n)
	}

	n, err = dev.Write([][]byte{{}}, 0)
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Write empty packet error = %v, want io.ErrShortBuffer", err)
	}
	if n != 0 {
		t.Fatalf("Write empty packet count = %d, want 0", n)
	}
}

// TestNetTunReadValidation 验证 Read 对调用方缓冲区做边界检查，避免 panic 和静默截断。
func TestNetTunReadValidation(t *testing.T) {
	t.Parallel()

	tun := &netTun{
		incomingPacket: make(chan *buffer.View, 1),
		closed:         make(chan struct{}),
	}

	if _, err := tun.Read(nil, []int{0}, 0); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Read nil bufs error = %v, want io.ErrShortBuffer", err)
	}
	if _, err := tun.Read([][]byte{make([]byte, 4)}, nil, 0); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Read nil sizes error = %v, want io.ErrShortBuffer", err)
	}
	if _, err := tun.Read([][]byte{make([]byte, 4)}, []int{0}, 5); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Read bad offset error = %v, want io.ErrShortBuffer", err)
	}

	tun.incomingPacket <- buffer.NewViewWithData([]byte{1, 2, 3, 4})
	if _, err := tun.Read([][]byte{make([]byte, 2)}, []int{0}, 0); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Read small buffer error = %v, want io.ErrShortBuffer", err)
	}
}
