/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// Dialer 是绑定到当前 Net 的拨号器，提供类似 net.Dialer 的超时与本地绑定能力。
//
// LocalAddr 在不同网络下支持的类型如下：
//   - tcp/tcp4/tcp6: *net.TCPAddr
//   - udp/udp4/udp6: *net.UDPAddr
//   - ping/ping4/ping6: *PingAddr 或 *net.IPAddr
type Dialer struct {
	net *Net
	// LocalAddr 指定拨号时使用的本地绑定地址。
	LocalAddr net.Addr
	// Timeout 限制单次拨号允许消耗的总时长；零值表示不额外设置超时。
	Timeout time.Duration
	// Deadline 指定拨号截止时间；若早于 Timeout 计算出的截止时间，则优先生效。
	Deadline time.Time
	// FallbackDelay 指定双栈 TCP 拨号时，主地址族领先多长时间后启动 fallback。
	//
	// 零值表示使用默认值 300ms；负值表示禁用 fast fallback。
	FallbackDelay time.Duration
}

// NewDialer 返回一个绑定到当前 Net 的拨号器。
func (net *Net) NewDialer() *Dialer {
	return &Dialer{net: net}
}

// DialContext 使用 Dialer 配置在当前 Net 上建立连接。
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		panic("nil context")
	}
	if d == nil || d.net == nil {
		return nil, errNilDialer
	}

	dialCtx, cancel := d.context(ctx)
	defer cancel()

	return d.net.dialContext(dialCtx, network, address, d.LocalAddr, d)
}

// Dial 使用 background context 建立连接。
func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *Dialer) dualStack() bool {
	return d.FallbackDelay >= 0
}

func (d *Dialer) fallbackDelay() time.Duration {
	if d.FallbackDelay > 0 {
		return d.FallbackDelay
	}
	return 300 * time.Millisecond
}

func (d *Dialer) context(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := d.Deadline
	if d.Timeout > 0 {
		timeoutDeadline := time.Now().Add(d.Timeout)
		if deadline.IsZero() || timeoutDeadline.Before(deadline) {
			deadline = timeoutDeadline
		}
	}
	if deadline.IsZero() {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, deadline)
}

// DialContext 使用当前 Net 建立标准库风格连接。
func (tnet *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return tnet.dialContext(ctx, network, address, nil, nil)
}

func (tnet *Net) dialContext(
	ctx context.Context,
	network, address string,
	localAddr net.Addr,
	dialer *Dialer,
) (net.Conn, error) {
	if ctx == nil {
		panic("nil context")
	}
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Err: err}
	}
	var host string
	var port int
	if proto == "ping" {
		host = address
	} else {
		var sport string
		host, sport, err = net.SplitHostPort(address)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Err: err}
		}
		port, err = strconv.Atoi(sport)
		if err != nil || port < 0 || port > 65535 {
			return nil, &net.OpError{Op: "dial", Err: errNumericPort}
		}
	}
	literalZone := ""
	if name, zone := splitHostZoneInfo(host); zone != "" {
		if ip, err := netip.ParseAddr(name); err == nil && ip.Is6() {
			literalZone = zone
		}
	}
	allAddr, err := tnet.LookupContextHost(ctx, host)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Err: err}
	}
	var addrs []netip.AddrPort
	for _, addr := range allAddr {
		ip, err := netip.ParseAddr(addr)
		if err == nil && ((ip.Is4() && acceptV4) || (ip.Is6() && acceptV6)) {
			if literalZone != "" && ip.Is6() {
				ip = ip.WithZone(literalZone)
			}
			addrs = append(addrs, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	if len(addrs) == 0 && len(allAddr) != 0 {
		return nil, &net.OpError{Op: "dial", Err: errNoSuitableAddress}
	}

	if primaries, fallbacks, ok := partitionDialAddrs(proto, acceptV4, acceptV6, addrs, dialer); ok {
		return tnet.dialParallel(ctx, network, localAddr, proto, primaries, fallbacks, dialer)
	}

	return tnet.dialSerial(ctx, network, localAddr, proto, addrs)
}

func (tnet *Net) dialOne(
	ctx context.Context,
	network string,
	localAddr net.Addr,
	proto string,
	addr netip.AddrPort,
) (net.Conn, error) {
	var err error
	var c net.Conn
	switch proto {
	case "tcp":
		var localFull tcpip.FullAddress
		var hasLocal bool
		localFull, hasLocal, err = localAddrToTCPFullAddress(network, localAddr, addr.Addr())
		if err == nil {
			remoteFull, pn := convertToFullAddr(addr)
			if hasLocal {
				c, err = gonet.DialTCPWithBind(ctx, tnet.stack, localFull, remoteFull, pn)
			} else {
				c, err = gonet.DialContextTCP(ctx, tnet.stack, remoteFull, pn)
			}
		}
	case "udp":
		var localAP netip.AddrPort
		var hasLocal bool
		localAP, hasLocal, err = localAddrToUDPAddrPort(network, localAddr, addr.Addr())
		if err == nil {
			if hasLocal {
				c, err = tnet.DialUDPAddrPort(localAP, addr)
			} else {
				c, err = tnet.DialUDPAddrPort(netip.AddrPort{}, addr)
			}
		}
	case "ping":
		var localIP netip.Addr
		var hasLocal bool
		localIP, hasLocal, err = localAddrToPingAddr(network, localAddr, addr.Addr())
		if err == nil {
			if !hasLocal {
				localIP = netip.Addr{}
			}
			c, err = tnet.DialPingAddr(localIP, addr.Addr())
		}
	default:
		err = net.UnknownNetworkError(network)
	}
	return c, err
}

func (tnet *Net) dialSerial(
	ctx context.Context,
	network string,
	localAddr net.Addr,
	proto string,
	addrs []netip.AddrPort,
) (net.Conn, error) {
	var firstErr error
	for i, addr := range addrs {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			if err == context.Canceled {
				err = errCanceled
			} else if err == context.DeadlineExceeded {
				err = errTimeout
			}
			return nil, &net.OpError{Op: "dial", Err: err}
		default:
		}

		dialCtx := ctx
		cancel := func() {}
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			partialDeadline, err := partialDeadline(time.Now(), deadline, len(addrs)-i)
			if err != nil {
				if firstErr == nil {
					firstErr = &net.OpError{Op: "dial", Err: err}
				}
				break
			}
			if partialDeadline.Before(deadline) {
				dialCtx, cancel = context.WithDeadline(ctx, partialDeadline)
			}
		}

		c, err := tnet.dialOne(dialCtx, network, localAddr, proto, addr)
		cancel()
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = &net.OpError{Op: "dial", Err: errMissingAddress}
	}
	return nil, firstErr
}

func (tnet *Net) dialParallel(
	ctx context.Context,
	network string,
	localAddr net.Addr,
	proto string,
	primaries, fallbacks []netip.AddrPort,
	dialer *Dialer,
) (net.Conn, error) {
	if len(fallbacks) == 0 {
		return tnet.dialSerial(ctx, network, localAddr, proto, primaries)
	}

	returned := make(chan struct{})
	defer close(returned)

	type dialResult struct {
		conn    net.Conn
		err     error
		primary bool
		done    bool
	}

	results := make(chan dialResult)
	startRacer := func(ctx context.Context, primary bool) {
		addrs := primaries
		if !primary {
			addrs = fallbacks
		}
		conn, err := tnet.dialSerial(ctx, network, localAddr, proto, addrs)
		select {
		case results <- dialResult{conn: conn, err: err, primary: primary, done: true}:
		case <-returned:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}

	var primaryRes, fallbackRes dialResult

	primaryCtx, primaryCancel := context.WithCancel(ctx)
	defer primaryCancel()
	go startRacer(primaryCtx, true)

	fallbackTimer := time.NewTimer(dialer.fallbackDelay())
	defer fallbackTimer.Stop()

	for {
		select {
		case <-fallbackTimer.C:
			fallbackCtx, fallbackCancel := context.WithCancel(ctx)
			defer fallbackCancel()
			go startRacer(fallbackCtx, false)

		case res := <-results:
			if res.err == nil {
				return res.conn, nil
			}
			if res.primary {
				primaryRes = res
				if fallbackRes.done {
					return nil, primaryRes.err
				}
				if fallbackTimer.Stop() {
					fallbackTimer.Reset(0)
				}
			} else {
				fallbackRes = res
				if primaryRes.done {
					return nil, primaryRes.err
				}
			}

		case <-ctx.Done():
			err := ctx.Err()
			if err == context.Canceled {
				err = errCanceled
			} else if err == context.DeadlineExceeded {
				err = errTimeout
			}
			return nil, &net.OpError{Op: "dial", Err: err}
		}
	}
}

// Dial 使用 background context 建立标准库风格连接。
func (tnet *Net) Dial(network, address string) (net.Conn, error) {
	return tnet.DialContext(context.Background(), network, address)
}
