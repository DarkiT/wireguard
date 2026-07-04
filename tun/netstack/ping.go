/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// PingConn 是基于 gVisor ICMP endpoint 的 net.Conn 风格 ping 连接。
type PingConn struct {
	laddr PingAddr
	raddr PingAddr
	wq    waiter.Queue
	ep    tcpip.Endpoint
	deadlineTimer
}

// PingAddr 表示 ping 连接使用的 IP 地址。
type PingAddr struct{ addr netip.Addr }

// String 返回 ping 地址的字符串表示。
func (ia PingAddr) String() string {
	return ia.addr.String()
}

// Network 返回 ping 地址对应的网络族名称。
func (ia PingAddr) Network() string {
	if ia.addr.Is4() {
		return "ping4"
	} else if ia.addr.Is6() {
		return "ping6"
	}
	return "ping"
}

// Addr 返回底层 netip.Addr。
func (ia PingAddr) Addr() netip.Addr {
	return ia.addr
}

// PingAddrFromAddr 将 netip.Addr 包装为 PingAddr。
func PingAddrFromAddr(addr netip.Addr) *PingAddr {
	return &PingAddr{addr}
}

// DialPingAddr 使用 netip.Addr 建立 ping 连接。
func (net *Net) DialPingAddr(laddr, raddr netip.Addr) (*PingConn, error) {
	if !laddr.IsValid() && !raddr.IsValid() {
		return nil, errors.New("ping dial: invalid address")
	}
	v6 := laddr.Is6() || raddr.Is6()
	bind := laddr.IsValid()
	if !bind {
		if v6 {
			laddr = netip.IPv6Unspecified()
		} else {
			laddr = netip.IPv4Unspecified()
		}
	}

	tn := icmp.ProtocolNumber4
	pn := ipv4.ProtocolNumber
	if v6 {
		tn = icmp.ProtocolNumber6
		pn = ipv6.ProtocolNumber
	}

	pc := &PingConn{
		laddr: PingAddr{laddr},
	}
	pc.deadlineTimer.init()

	ep, tcpipErr := net.stack.NewEndpoint(tn, pn, &pc.wq)
	if tcpipErr != nil {
		return nil, fmt.Errorf("ping socket: endpoint: %s", tcpipErr)
	}
	pc.ep = ep

	if bind {
		fa, _ := convertToFullAddr(netip.AddrPortFrom(laddr, 0))
		if tcpipErr = pc.ep.Bind(fa); tcpipErr != nil {
			return nil, fmt.Errorf("ping bind: %s", tcpipErr)
		}
	}

	if raddr.IsValid() {
		pc.raddr = PingAddr{raddr}
		fa, _ := convertToFullAddr(netip.AddrPortFrom(raddr, 0))
		if tcpipErr = pc.ep.Connect(fa); tcpipErr != nil {
			return nil, fmt.Errorf("ping connect: %s", tcpipErr)
		}
	}

	return pc, nil
}

// ListenPingAddr 在指定本地地址上监听 ping 报文。
func (net *Net) ListenPingAddr(laddr netip.Addr) (*PingConn, error) {
	return net.DialPingAddr(laddr, netip.Addr{})
}

// DialPing 使用 PingAddr 建立 ping 连接。
func (net *Net) DialPing(laddr, raddr *PingAddr) (*PingConn, error) {
	var la, ra netip.Addr
	if laddr != nil {
		la = laddr.addr
	}
	if raddr != nil {
		ra = raddr.addr
	}
	return net.DialPingAddr(la, ra)
}

// ListenPing 在指定 PingAddr 上监听 ping 报文。
func (net *Net) ListenPing(laddr *PingAddr) (*PingConn, error) {
	var la netip.Addr
	if laddr != nil {
		la = laddr.addr
	}
	return net.ListenPingAddr(la)
}

// Stack 返回底层 gVisor stack，供高级调用方进行定制操作。
func (net *Net) Stack() *stack.Stack {
	return net.stack
}

// LocalAddr 返回 ping 连接的本地地址。
func (pc *PingConn) LocalAddr() net.Addr {
	return pc.laddr
}

// RemoteAddr 返回 ping 连接的远端地址。
func (pc *PingConn) RemoteAddr() net.Addr {
	return pc.raddr
}

// Close 关闭 ping endpoint 并唤醒等待中的读写操作。
func (pc *PingConn) Close() error {
	_ = pc.SetDeadline(time.Now())
	pc.ep.Close()
	return nil
}

// SetWriteDeadline 设置 ping 写操作截止时间。
func (pc *PingConn) SetWriteDeadline(t time.Time) error {
	return pc.deadlineTimer.SetWriteDeadline(t)
}

// WriteTo 向指定 ping 地址写入 ICMP payload。
func (pc *PingConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	var na netip.Addr
	switch v := addr.(type) {
	case *PingAddr:
		na = v.addr
	case *net.IPAddr:
		na, _ = addrFromIPZone(v.IP, v.Zone)
	default:
		return 0, fmt.Errorf("ping write: wrong net.Addr type")
	}
	if !((na.Is4() && pc.laddr.addr.Is4()) || (na.Is6() && pc.laddr.addr.Is6())) {
		return 0, fmt.Errorf("ping write: mismatched protocols")
	}
	select {
	case <-pc.writeCancel():
		return 0, os.ErrDeadlineExceeded
	default:
	}

	buf := bytes.NewReader(p)
	rfa, _ := convertToFullAddr(netip.AddrPortFrom(na, 0))
	n64, tcpipErr := pc.ep.Write(buf, tcpip.WriteOptions{
		To: &rfa,
	})
	if tcpipErr != nil {
		return int(n64), fmt.Errorf("ping write: %s", tcpipErr)
	}

	return int(n64), nil
}

// Write 向已连接的 ping 远端写入 ICMP payload。
func (pc *PingConn) Write(p []byte) (n int, err error) {
	return pc.WriteTo(p, &pc.raddr)
}

// ReadFrom 从 ping endpoint 读取 ICMP payload 和远端地址。
func (pc *PingConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	e, notifyCh := waiter.NewChannelEntry(waiter.EventIn)
	pc.wq.EventRegister(&e)
	defer pc.wq.EventUnregister(&e)

	select {
	case <-pc.readCancel():
		return 0, nil, os.ErrDeadlineExceeded
	case <-notifyCh:
	}

	w := tcpip.SliceWriter(p)

	res, tcpipErr := pc.ep.Read(&w, tcpip.ReadOptions{
		NeedRemoteAddr: true,
	})
	if tcpipErr != nil {
		return 0, nil, fmt.Errorf("ping read: %s", tcpipErr)
	}

	remoteAddr, _ := netip.AddrFromSlice(res.RemoteAddr.Addr.AsSlice())
	return res.Count, &PingAddr{remoteAddr}, nil
}

// Read 从已连接的 ping endpoint 读取 ICMP payload。
func (pc *PingConn) Read(p []byte) (n int, err error) {
	n, _, err = pc.ReadFrom(p)
	return
}

// SetDeadline 同时设置 ping 读写截止时间。
func (pc *PingConn) SetDeadline(t time.Time) error {
	return pc.deadlineTimer.SetDeadline(t)
}

// SetReadDeadline 设置 ping 读操作截止时间。
func (pc *PingConn) SetReadDeadline(t time.Time) error {
	return pc.deadlineTimer.SetReadDeadline(t)
}
