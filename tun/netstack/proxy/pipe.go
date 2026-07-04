/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"io"
	"net"
	"sync"
)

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
