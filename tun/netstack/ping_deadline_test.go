/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPingConnWriteDeadline(t *testing.T) {
	t.Parallel()

	pc := &PingConn{laddr: PingAddr{addr: netip.IPv4Unspecified()}}
	pc.deadlineTimer.init()
	if err := pc.SetWriteDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline unexpected error: %v", err)
	}

	n, err := pc.WriteTo([]byte("ping"), &PingAddr{addr: netip.MustParseAddr("127.0.0.1")})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteTo error = %v, want os.ErrDeadlineExceeded", err)
	}
	if n != 0 {
		t.Fatalf("WriteTo count = %d, want 0", n)
	}
}
