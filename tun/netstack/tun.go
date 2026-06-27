/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/darkit/wireguard/tun"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type netTun struct {
	ep             *channel.Endpoint
	stack          *stack.Stack
	events         chan tun.Event
	notifyHandle   *channel.NotificationHandle
	incomingPacket chan *buffer.View
	mtu            int
	dnsServers     []netip.Addr
	hasV4, hasV6   bool
}

type Net netTun

const defaultPacketQueueSize = 1024

var errNilDialer = errors.New("netstack: nil Dialer")

// CreateNetTUNOptions 定义创建 netstack TUN 设备时的可选参数。
//
// 若 StackOptions 为 nil，则使用包内默认配置；若显式提供，则调用方需要自行确保
// 所需的 network / transport protocols 已完整注册。
type CreateNetTUNOptions struct {
	// LocalAddresses 是创建时绑定到虚拟网卡上的本地地址列表。
	LocalAddresses []netip.Addr
	// DNSServers 是内建解析器使用的 DNS 服务器列表。
	DNSServers []netip.Addr
	// MTU 指定虚拟网卡的最大传输单元，必须大于 0。
	MTU int
	// PacketQueueSize 指定链路层收发队列深度；零值表示使用默认值。
	PacketQueueSize int
	// StackOptions 允许调用方覆盖默认的 gVisor stack 配置。
	StackOptions *stack.Options
	// DisableTCPSACK 控制是否关闭默认开启的 TCP SACK。
	DisableTCPSACK bool
}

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

type deadlineTimer struct {
	mu sync.Mutex

	readTimer     *time.Timer
	readCancelCh  chan struct{}
	writeTimer    *time.Timer
	writeCancelCh chan struct{}
}

func (d *deadlineTimer) init() {
	d.readCancelCh = make(chan struct{})
	d.writeCancelCh = make(chan struct{})
}

func (d *deadlineTimer) readCancel() <-chan struct{} {
	d.mu.Lock()
	c := d.readCancelCh
	d.mu.Unlock()
	return c
}

func (d *deadlineTimer) writeCancel() <-chan struct{} {
	d.mu.Lock()
	c := d.writeCancelCh
	d.mu.Unlock()
	return c
}

func (d *deadlineTimer) setDeadline(cancelCh *chan struct{}, timer **time.Timer, t time.Time) {
	if *timer != nil && !(*timer).Stop() {
		*cancelCh = make(chan struct{})
	}

	select {
	case <-*cancelCh:
		*cancelCh = make(chan struct{})
	default:
	}

	if t.IsZero() {
		*timer = nil
		return
	}

	timeout := t.Sub(time.Now())
	if timeout <= 0 {
		close(*cancelCh)
		return
	}

	ch := *cancelCh
	*timer = time.AfterFunc(timeout, func() {
		close(ch)
	})
}

func (d *deadlineTimer) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.setDeadline(&d.readCancelCh, &d.readTimer, t)
	d.mu.Unlock()
	return nil
}

func (d *deadlineTimer) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	d.setDeadline(&d.writeCancelCh, &d.writeTimer, t)
	d.mu.Unlock()
	return nil
}

func (d *deadlineTimer) SetDeadline(t time.Time) error {
	d.mu.Lock()
	d.setDeadline(&d.readCancelCh, &d.readTimer, t)
	d.setDeadline(&d.writeCancelCh, &d.writeTimer, t)
	d.mu.Unlock()
	return nil
}

func defaultStackOptions() stack.Options {
	return stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	}
}

// CreateNetTUN 使用默认配置创建一个内存中的 TUN 设备与配套 netstack。
func CreateNetTUN(localAddresses, dnsServers []netip.Addr, mtu int) (tun.Device, *Net, error) {
	return CreateNetTUNWithOptions(CreateNetTUNOptions{
		LocalAddresses: localAddresses,
		DNSServers:     dnsServers,
		MTU:            mtu,
	})
}

// CreateNetTUNWithOptions 使用可配置选项创建一个内存中的 TUN 设备与配套 netstack。
func CreateNetTUNWithOptions(options CreateNetTUNOptions) (tun.Device, *Net, error) {
	if options.MTU <= 0 {
		return nil, nil, fmt.Errorf("CreateNetTUN: MTU must be positive, got %d", options.MTU)
	}
	queueSize := options.PacketQueueSize
	if queueSize == 0 {
		queueSize = defaultPacketQueueSize
	}
	if queueSize < 0 {
		return nil, nil, fmt.Errorf("CreateNetTUN: PacketQueueSize must be non-negative, got %d", queueSize)
	}

	opts := defaultStackOptions()
	if options.StackOptions != nil {
		opts = *options.StackOptions
	}
	dev := &netTun{
		ep:             channel.New(queueSize, uint32(options.MTU), ""),
		stack:          stack.New(opts),
		events:         make(chan tun.Event, 10),
		incomingPacket: make(chan *buffer.View),
		dnsServers:     append([]netip.Addr(nil), options.DNSServers...),
		mtu:            options.MTU,
	}
	if !options.DisableTCPSACK {
		sackEnabledOpt := tcpip.TCPSACKEnabled(true) // TCP SACK is disabled by default
		tcpipErr := dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt)
		if tcpipErr != nil {
			return nil, nil, fmt.Errorf("could not enable TCP SACK: %v", tcpipErr)
		}
	}
	dev.notifyHandle = dev.ep.AddNotify(dev)
	tcpipErr := dev.stack.CreateNIC(1, dev.ep)
	if tcpipErr != nil {
		return nil, nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}
	for _, ip := range options.LocalAddresses {
		var protoNumber tcpip.NetworkProtocolNumber
		if ip.Is4() {
			protoNumber = ipv4.ProtocolNumber
		} else if ip.Is6() {
			protoNumber = ipv6.ProtocolNumber
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          protoNumber,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		tcpipErr := dev.stack.AddProtocolAddress(1, protoAddr, stack.AddressProperties{})
		if tcpipErr != nil {
			return nil, nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, tcpipErr)
		}
		if ip.Is4() {
			dev.hasV4 = true
		} else if ip.Is6() {
			dev.hasV6 = true
		}
	}
	if dev.hasV4 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if dev.hasV6 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}

	dev.events <- tun.EventUp
	return dev, (*Net)(dev), nil
}

func (tun *netTun) Name() (string, error) {
	return "vtun", nil
}

func (tun *netTun) File() *os.File {
	return nil
}

func (tun *netTun) Events() <-chan tun.Event {
	return tun.events
}

func (tun *netTun) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	view, ok := <-tun.incomingPacket
	if !ok {
		return 0, os.ErrClosed
	}

	n, err := view.Read(buf[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (tun *netTun) Write(buf [][]byte, offset int) (int, error) {
	for _, buf := range buf {
		packet := buf[offset:]
		if len(packet) == 0 {
			continue
		}

		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		switch packet[0] >> 4 {
		case 4:
			tun.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		case 6:
			tun.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
		default:
			return 0, syscall.EAFNOSUPPORT
		}
	}
	return len(buf), nil
}

func (tun *netTun) WriteNotify() {
	pkt := tun.ep.Read()
	if pkt == nil {
		return
	}

	view := pkt.ToView()
	pkt.DecRef()

	tun.incomingPacket <- view
}

func (tun *netTun) Close() error {
	tun.stack.RemoveNIC(1)
	tun.stack.Close()
	tun.ep.RemoveNotify(tun.notifyHandle)
	tun.ep.Close()

	if tun.events != nil {
		close(tun.events)
	}

	if tun.incomingPacket != nil {
		close(tun.incomingPacket)
	}

	return nil
}

func (tun *netTun) MTU() (int, error) {
	return tun.mtu, nil
}

func (tun *netTun) BatchSize() int {
	return 1
}

func protocolNumberForAddr(addr netip.Addr) tcpip.NetworkProtocolNumber {
	if addr.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func convertToFullAddr(endpoint netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	protoNumber := protocolNumberForAddr(endpoint.Addr())
	return tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFromSlice(endpoint.Addr().AsSlice()),
		Port: endpoint.Port(),
	}, protoNumber
}

func addrPortToFullAddr(endpoint netip.AddrPort) tcpip.FullAddress {
	addr := tcpip.FullAddress{NIC: 1, Port: endpoint.Port()}
	if endpoint.IsValid() {
		addr.Addr = tcpip.AddrFromSlice(endpoint.Addr().AsSlice())
	}
	return addr
}

func chooseProtocol(acceptV4, acceptV6, hasV4, hasV6 bool) (tcpip.NetworkProtocolNumber, error) {
	switch {
	case acceptV4 && hasV4 && (!acceptV6 || !hasV6):
		return ipv4.ProtocolNumber, nil
	case acceptV6 && hasV6:
		return ipv6.ProtocolNumber, nil
	case acceptV4 && hasV4:
		return ipv4.ProtocolNumber, nil
	case acceptV6 && !acceptV4:
		return ipv6.ProtocolNumber, nil
	case acceptV4 && !acceptV6:
		return ipv4.ProtocolNumber, nil
	default:
		return 0, errNoSuitableAddress
	}
}

func parseNetwork(network string) (proto string, acceptV4, acceptV6 bool, err error) {
	matches := protoSplitter.FindStringSubmatch(network)
	if matches == nil {
		return "", false, false, net.UnknownNetworkError(network)
	}
	proto = matches[1]
	if len(matches[2]) == 0 {
		return proto, true, true, nil
	}
	acceptV4 = matches[2][0] == '4'
	return proto, acceptV4, !acceptV4, nil
}

func splitHostZone(host string) string {
	if zidx := strings.LastIndexByte(host, '%'); zidx != -1 {
		return host[:zidx]
	}
	return host
}

func splitHostZoneInfo(host string) (name, zone string) {
	if zidx := strings.LastIndexByte(host, '%'); zidx != -1 {
		return host[:zidx], host[zidx+1:]
	}
	return host, ""
}

func parseListenAddr(network, address string, acceptV4, acceptV6 bool, hasV4, hasV6 bool) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	host, sport, err := net.SplitHostPort(address)
	if err != nil {
		return tcpip.FullAddress{}, 0, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil || port < 0 || port > 65535 {
		return tcpip.FullAddress{}, 0, errNumericPort
	}

	fa := tcpip.FullAddress{NIC: 1, Port: uint16(port)}
	if host == "" {
		pn, err := chooseProtocol(acceptV4, acceptV6, hasV4, hasV6)
		if err != nil {
			return tcpip.FullAddress{}, 0, err
		}
		if pn == ipv4.ProtocolNumber {
			fa.Addr = tcpip.AddrFromSlice(netip.IPv4Unspecified().AsSlice())
		} else {
			fa.Addr = tcpip.AddrFromSlice(netip.IPv6Unspecified().AsSlice())
		}
		return fa, pn, nil
	}

	ip, err := netip.ParseAddr(splitHostZone(host))
	if err != nil {
		return tcpip.FullAddress{}, 0, err
	}
	if ip.Is4() && !acceptV4 {
		return tcpip.FullAddress{}, 0, errNoSuitableAddress
	}
	if ip.Is6() && !acceptV6 {
		return tcpip.FullAddress{}, 0, errNoSuitableAddress
	}
	fa.Addr = tcpip.AddrFromSlice(ip.AsSlice())
	return fa, protocolNumberForAddr(ip), nil
}

func localAddrToTCPFullAddress(network string, addr net.Addr, remote netip.Addr) (tcpip.FullAddress, bool, error) {
	if addr == nil {
		return tcpip.FullAddress{}, false, nil
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return tcpip.FullAddress{}, false, fmt.Errorf("%s local address must be *net.TCPAddr, got %T", network, addr)
	}
	if tcpAddr.Port < 0 || tcpAddr.Port > 65535 {
		return tcpip.FullAddress{}, false, errNumericPort
	}
	fa := tcpip.FullAddress{NIC: 1, Port: uint16(tcpAddr.Port)}
	if len(tcpAddr.IP) == 0 || tcpAddr.IP.IsUnspecified() {
		return fa, true, nil
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return tcpip.FullAddress{}, false, fmt.Errorf("%s local address is invalid", network)
	}
	if (remote.Is4() && !ip.Is4()) || (remote.Is6() && !ip.Is6()) {
		return tcpip.FullAddress{}, false, fmt.Errorf("%s local address family does not match remote", network)
	}
	fa.Addr = tcpip.AddrFromSlice(ip.AsSlice())
	return fa, true, nil
}

func localAddrToUDPAddrPort(network string, addr net.Addr, remote netip.Addr) (netip.AddrPort, bool, error) {
	if addr == nil {
		return netip.AddrPort{}, false, nil
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false, fmt.Errorf("%s local address must be *net.UDPAddr, got %T", network, addr)
	}
	if udpAddr.Port < 0 || udpAddr.Port > 65535 {
		return netip.AddrPort{}, false, errNumericPort
	}
	if len(udpAddr.IP) == 0 || udpAddr.IP.IsUnspecified() {
		return netip.AddrPortFrom(netip.Addr{}, uint16(udpAddr.Port)), true, nil
	}
	ip, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return netip.AddrPort{}, false, fmt.Errorf("%s local address is invalid", network)
	}
	if (remote.Is4() && !ip.Is4()) || (remote.Is6() && !ip.Is6()) {
		return netip.AddrPort{}, false, fmt.Errorf("%s local address family does not match remote", network)
	}
	return netip.AddrPortFrom(ip, uint16(udpAddr.Port)), true, nil
}

func localAddrToPingAddr(network string, addr net.Addr, remote netip.Addr) (netip.Addr, bool, error) {
	if addr == nil {
		return netip.Addr{}, false, nil
	}
	var ip netip.Addr
	switch v := addr.(type) {
	case *PingAddr:
		ip = v.addr
	case *net.IPAddr:
		if len(v.IP) == 0 || v.IP.IsUnspecified() {
			if remote.Is4() {
				return netip.IPv4Unspecified(), true, nil
			}
			return netip.IPv6Unspecified(), true, nil
		}
		var ok bool
		ip, ok = netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, false, fmt.Errorf("%s local address is invalid", network)
		}
	default:
		return netip.Addr{}, false, fmt.Errorf("%s local address must be *PingAddr or *net.IPAddr, got %T", network, addr)
	}
	if !ip.IsValid() || ip.IsUnspecified() {
		if remote.Is4() {
			return netip.IPv4Unspecified(), true, nil
		}
		return netip.IPv6Unspecified(), true, nil
	}
	if (remote.Is4() && !ip.Is4()) || (remote.Is6() && !ip.Is6()) {
		return netip.Addr{}, false, fmt.Errorf("%s local address family does not match remote", network)
	}
	return ip, true, nil
}

func (net *Net) DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (*gonet.TCPConn, error) {
	fa, pn := convertToFullAddr(addr)
	return gonet.DialContextTCP(ctx, net.stack, fa, pn)
}

func (net *Net) DialContextTCP(ctx context.Context, addr *net.TCPAddr) (*gonet.TCPConn, error) {
	if addr == nil {
		return net.DialContextTCPAddrPort(ctx, netip.AddrPort{})
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	return net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, uint16(addr.Port)))
}

func (net *Net) DialTCPAddrPort(addr netip.AddrPort) (*gonet.TCPConn, error) {
	fa, pn := convertToFullAddr(addr)
	return gonet.DialTCP(net.stack, fa, pn)
}

func (net *Net) DialTCP(addr *net.TCPAddr) (*gonet.TCPConn, error) {
	if addr == nil {
		return net.DialTCPAddrPort(netip.AddrPort{})
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	return net.DialTCPAddrPort(netip.AddrPortFrom(ip, uint16(addr.Port)))
}

func (net *Net) ListenTCPAddrPort(addr netip.AddrPort) (*gonet.TCPListener, error) {
	fa, pn := convertToFullAddr(addr)
	return gonet.ListenTCP(net.stack, fa, pn)
}

func (net *Net) ListenTCP(addr *net.TCPAddr) (*gonet.TCPListener, error) {
	if addr == nil {
		return net.ListenTCPAddrPort(netip.AddrPort{})
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	return net.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(addr.Port)))
}

func (net *Net) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	var lfa, rfa *tcpip.FullAddress
	var pn tcpip.NetworkProtocolNumber
	if laddr.IsValid() || laddr.Port() > 0 {
		var addr tcpip.FullAddress
		addr, pn = convertToFullAddr(laddr)
		lfa = &addr
	}
	if raddr.IsValid() || raddr.Port() > 0 {
		var addr tcpip.FullAddress
		addr, pn = convertToFullAddr(raddr)
		rfa = &addr
	}
	return gonet.DialUDP(net.stack, lfa, rfa, pn)
}

func (net *Net) ListenUDPAddrPort(laddr netip.AddrPort) (*gonet.UDPConn, error) {
	return net.DialUDPAddrPort(laddr, netip.AddrPort{})
}

func (net *Net) DialUDP(laddr, raddr *net.UDPAddr) (*gonet.UDPConn, error) {
	var la, ra netip.AddrPort
	if laddr != nil {
		ip, _ := netip.AddrFromSlice(laddr.IP)
		la = netip.AddrPortFrom(ip, uint16(laddr.Port))
	}
	if raddr != nil {
		ip, _ := netip.AddrFromSlice(raddr.IP)
		ra = netip.AddrPortFrom(ip, uint16(raddr.Port))
	}
	return net.DialUDPAddrPort(la, ra)
}

func (net *Net) ListenUDP(laddr *net.UDPAddr) (*gonet.UDPConn, error) {
	return net.DialUDP(laddr, nil)
}

// LookupNetIP 以 netip.Addr 形式返回解析结果，接口语义与 net.Resolver.LookupNetIP 对齐。
func (tnet *Net) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ctx == nil {
		panic("nil context")
	}

	switch network {
	case "ip":
	case "ip4":
		if !tnet.hasV4 {
			return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
		}
	case "ip6":
		if !tnet.hasV6 {
			return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
		}
	default:
		return nil, net.UnknownNetworkError(network)
	}

	saddrs, err := tnet.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}

	addrs := make([]netip.Addr, 0, len(saddrs))
	for _, s := range saddrs {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		switch network {
		case "ip4":
			if !addr.Is4() {
				continue
			}
		case "ip6":
			if !addr.Is6() {
				continue
			}
		}
		addrs = append(addrs, addr)
	}

	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}
	return addrs, nil
}

type PingConn struct {
	laddr PingAddr
	raddr PingAddr
	wq    waiter.Queue
	ep    tcpip.Endpoint
	deadlineTimer
}

type PingAddr struct{ addr netip.Addr }

func (ia PingAddr) String() string {
	return ia.addr.String()
}

func (ia PingAddr) Network() string {
	if ia.addr.Is4() {
		return "ping4"
	} else if ia.addr.Is6() {
		return "ping6"
	}
	return "ping"
}

func (ia PingAddr) Addr() netip.Addr {
	return ia.addr
}

func PingAddrFromAddr(addr netip.Addr) *PingAddr {
	return &PingAddr{addr}
}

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

func (net *Net) ListenPingAddr(laddr netip.Addr) (*PingConn, error) {
	return net.DialPingAddr(laddr, netip.Addr{})
}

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

func (net *Net) ListenPing(laddr *PingAddr) (*PingConn, error) {
	var la netip.Addr
	if laddr != nil {
		la = laddr.addr
	}
	return net.ListenPingAddr(la)
}

func (net *Net) Stack() *stack.Stack {
	return net.stack
}

func (pc *PingConn) LocalAddr() net.Addr {
	return pc.laddr
}

func (pc *PingConn) RemoteAddr() net.Addr {
	return pc.raddr
}

func (pc *PingConn) Close() error {
	_ = pc.SetDeadline(time.Now())
	pc.ep.Close()
	return nil
}

func (pc *PingConn) SetWriteDeadline(t time.Time) error {
	return pc.deadlineTimer.SetWriteDeadline(t)
}

func (pc *PingConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	var na netip.Addr
	switch v := addr.(type) {
	case *PingAddr:
		na = v.addr
	case *net.IPAddr:
		na, _ = netip.AddrFromSlice(v.IP)
	default:
		return 0, fmt.Errorf("ping write: wrong net.Addr type")
	}
	if !((na.Is4() && pc.laddr.addr.Is4()) || (na.Is6() && pc.laddr.addr.Is6())) {
		return 0, fmt.Errorf("ping write: mismatched protocols")
	}

	buf := bytes.NewReader(p)
	rfa, _ := convertToFullAddr(netip.AddrPortFrom(na, 0))
	// won't block, no deadlines
	n64, tcpipErr := pc.ep.Write(buf, tcpip.WriteOptions{
		To: &rfa,
	})
	if tcpipErr != nil {
		return int(n64), fmt.Errorf("ping write: %s", tcpipErr)
	}

	return int(n64), nil
}

func (pc *PingConn) Write(p []byte) (n int, err error) {
	return pc.WriteTo(p, &pc.raddr)
}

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

func (pc *PingConn) Read(p []byte) (n int, err error) {
	n, _, err = pc.ReadFrom(p)
	return
}

func (pc *PingConn) SetDeadline(t time.Time) error {
	return pc.deadlineTimer.SetDeadline(t)
}

func (pc *PingConn) SetReadDeadline(t time.Time) error {
	return pc.deadlineTimer.SetReadDeadline(t)
}

var (
	errNoSuchHost                   = errors.New("no such host")
	errLameReferral                 = errors.New("lame referral")
	errCannotUnmarshalDNSMessage    = errors.New("cannot unmarshal DNS message")
	errCannotMarshalDNSMessage      = errors.New("cannot marshal DNS message")
	errServerMisbehaving            = errors.New("server misbehaving")
	errInvalidDNSResponse           = errors.New("invalid DNS response")
	errNoAnswerFromDNSServer        = errors.New("no answer from DNS server")
	errServerTemporarilyMisbehaving = errors.New("server misbehaving")
	errCanceled                     = errors.New("operation was canceled")
	errTimeout                      = errors.New("i/o timeout")
	errNumericPort                  = errors.New("port must be numeric")
	errNoSuitableAddress            = errors.New("no suitable address found")
	errMissingAddress               = errors.New("missing address")
)

func (net *Net) LookupHost(host string) (addrs []string, err error) {
	return net.LookupContextHost(context.Background(), host)
}

func ipNetworkFor(acceptV4, acceptV6 bool) string {
	switch {
	case acceptV4 && acceptV6:
		return "ip"
	case acceptV4:
		return "ip4"
	default:
		return "ip6"
	}
}

func cloneIP(addr netip.Addr) net.IP {
	return append(net.IP(nil), addr.AsSlice()...)
}

func parsePort(network, service string) (int, error) {
	port, err := strconv.Atoi(service)
	if err == nil {
		if port < 0 || port > 65535 {
			return 0, errNumericPort
		}
		return port, nil
	}

	port, err = net.LookupPort(network, service)
	if err != nil {
		return 0, err
	}
	if port < 0 || port > 65535 {
		return 0, errNumericPort
	}
	return port, nil
}

func (tnet *Net) resolveNetIP(ctx context.Context, network, host string) (netip.Addr, string, error) {
	if ctx == nil {
		panic("nil context")
	}

	name, zone := splitHostZoneInfo(host)
	if ip, err := netip.ParseAddr(name); err == nil {
		switch network {
		case "ip":
			return ip, zone, nil
		case "ip4":
			if ip.Is4() {
				return ip, zone, nil
			}
		case "ip6":
			if ip.Is6() {
				return ip, zone, nil
			}
		default:
			return netip.Addr{}, "", net.UnknownNetworkError(network)
		}
		return netip.Addr{}, "", &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}

	addrs, err := tnet.LookupNetIP(ctx, network, name)
	if err != nil {
		return netip.Addr{}, "", err
	}
	return addrs[0], "", nil
}

// ResolveIPAddr 解析 IP 地址，语义与 net.ResolveIPAddr 对齐。
func (tnet *Net) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	ip, zone, err := tnet.resolveNetIP(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	return &net.IPAddr{IP: cloneIP(ip), Zone: zone}, nil
}

// ResolveTCPAddr 解析 TCP 地址，语义与 net.ResolveTCPAddr 对齐。
func (tnet *Net) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, err
	}
	if proto != "tcp" {
		return nil, net.UnknownNetworkError(network)
	}

	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := parsePort(network, service)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.TCPAddr{Port: port}, nil
	}

	ip, zone, err := tnet.resolveNetIP(context.Background(), ipNetworkFor(acceptV4, acceptV6), host)
	if err != nil {
		return nil, err
	}
	return &net.TCPAddr{IP: cloneIP(ip), Port: port, Zone: zone}, nil
}

// ResolveUDPAddr 解析 UDP 地址，语义与 net.ResolveUDPAddr 对齐。
func (tnet *Net) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, err
	}
	if proto != "udp" {
		return nil, net.UnknownNetworkError(network)
	}

	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := parsePort(network, service)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.UDPAddr{Port: port}, nil
	}

	ip, zone, err := tnet.resolveNetIP(context.Background(), ipNetworkFor(acceptV4, acceptV6), host)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: cloneIP(ip), Port: port, Zone: zone}, nil
}

// ResolvePingAddr 解析 ping 地址，供 DialPing / ListenPing 等接口复用。
func (tnet *Net) ResolvePingAddr(network, address string) (*PingAddr, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, err
	}
	if proto != "ping" {
		return nil, net.UnknownNetworkError(network)
	}
	if address == "" {
		return nil, errMissingAddress
	}

	ip, _, err := tnet.resolveNetIP(context.Background(), ipNetworkFor(acceptV4, acceptV6), address)
	if err != nil {
		return nil, err
	}
	return &PingAddr{addr: ip}, nil
}

// Listen 提供与 net.Listen 对齐的标准库风格入口，目前支持 tcp/tcp4/tcp6。
func (tnet *Net) Listen(network, address string) (net.Listener, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Err: err}
	}
	if proto != "tcp" {
		return nil, &net.OpError{Op: "listen", Err: net.UnknownNetworkError(network)}
	}

	fa, pn, err := parseListenAddr(network, address, acceptV4, acceptV6, tnet.hasV4, tnet.hasV6)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}

	ln, err := gonet.ListenTCP(tnet.stack, fa, pn)
	if err != nil {
		return nil, err
	}
	return ln, nil
}

// ListenPacket 提供与 net.ListenPacket 对齐的标准库风格入口，目前支持 udp/udp4/udp6。
func (tnet *Net) ListenPacket(network, address string) (net.PacketConn, error) {
	proto, acceptV4, acceptV6, err := parseNetwork(network)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Err: err}
	}
	if proto != "udp" {
		return nil, &net.OpError{Op: "listen", Err: net.UnknownNetworkError(network)}
	}

	fa, pn, err := parseListenAddr(network, address, acceptV4, acceptV6, tnet.hasV4, tnet.hasV6)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}

	lfa := fa
	pc, err := gonet.DialUDP(tnet.stack, &lfa, nil, pn)
	if err != nil {
		return nil, err
	}
	return pc, nil
}

func isDomainName(s string) bool {
	l := len(s)
	if l == 0 || l > 254 || l == 254 && s[l-1] != '.' {
		return false
	}
	last := byte('.')
	nonNumeric := false
	partlen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		default:
			return false
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_':
			nonNumeric = true
			partlen++
		case '0' <= c && c <= '9':
			partlen++
		case c == '-':
			if last == '.' {
				return false
			}
			partlen++
			nonNumeric = true
		case c == '.':
			if last == '.' || last == '-' {
				return false
			}
			if partlen > 63 || partlen == 0 {
				return false
			}
			partlen = 0
		}
		last = c
	}
	if last == '-' || partlen > 63 {
		return false
	}
	return nonNumeric
}

func randU16() uint16 {
	var b [2]byte
	_, err := rand.Read(b[:])
	if err != nil {
		panic(err)
	}
	return binary.LittleEndian.Uint16(b[:])
}

func newRequest(q dnsmessage.Question) (id uint16, udpReq, tcpReq []byte, err error) {
	id = randU16()
	b := dnsmessage.NewBuilder(make([]byte, 2, 514), dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return 0, nil, nil, err
	}
	if err := b.Question(q); err != nil {
		return 0, nil, nil, err
	}
	tcpReq, err = b.Finish()
	udpReq = tcpReq[2:]
	l := len(tcpReq) - 2
	tcpReq[0] = byte(l >> 8)
	tcpReq[1] = byte(l)
	return id, udpReq, tcpReq, err
}

func equalASCIIName(x, y dnsmessage.Name) bool {
	if x.Length != y.Length {
		return false
	}
	for i := 0; i < int(x.Length); i++ {
		a := x.Data[i]
		b := y.Data[i]
		if 'A' <= a && a <= 'Z' {
			a += 0x20
		}
		if 'A' <= b && b <= 'Z' {
			b += 0x20
		}
		if a != b {
			return false
		}
	}
	return true
}

func checkResponse(reqID uint16, reqQues dnsmessage.Question, respHdr dnsmessage.Header, respQues dnsmessage.Question) bool {
	if !respHdr.Response {
		return false
	}
	if reqID != respHdr.ID {
		return false
	}
	if reqQues.Type != respQues.Type || reqQues.Class != respQues.Class || !equalASCIIName(reqQues.Name, respQues.Name) {
		return false
	}
	return true
}

func dnsPacketRoundTrip(c net.Conn, id uint16, query dnsmessage.Question, b []byte) (dnsmessage.Parser, dnsmessage.Header, error) {
	if _, err := c.Write(b); err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	b = make([]byte, 512)
	for {
		n, err := c.Read(b)
		if err != nil {
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
		var p dnsmessage.Parser
		h, err := p.Start(b[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil || !checkResponse(id, query, h, q) {
			continue
		}
		return p, h, nil
	}
}

func dnsStreamRoundTrip(c net.Conn, id uint16, query dnsmessage.Question, b []byte) (dnsmessage.Parser, dnsmessage.Header, error) {
	if _, err := c.Write(b); err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	b = make([]byte, 1280)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	l := int(b[0])<<8 | int(b[1])
	if l > len(b) {
		b = make([]byte, l)
	}
	n, err := io.ReadFull(c, b[:l])
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, err
	}
	var p dnsmessage.Parser
	h, err := p.Start(b[:n])
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotUnmarshalDNSMessage
	}
	q, err := p.Question()
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotUnmarshalDNSMessage
	}
	if !checkResponse(id, query, h, q) {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errInvalidDNSResponse
	}
	return p, h, nil
}

func (tnet *Net) exchange(ctx context.Context, server netip.Addr, q dnsmessage.Question, timeout time.Duration) (dnsmessage.Parser, dnsmessage.Header, error) {
	q.Class = dnsmessage.ClassINET
	id, udpReq, tcpReq, err := newRequest(q)
	if err != nil {
		return dnsmessage.Parser{}, dnsmessage.Header{}, errCannotMarshalDNSMessage
	}

	for _, useUDP := range []bool{true, false} {
		ctx, cancel := context.WithDeadline(ctx, time.Now().Add(timeout))
		defer cancel()

		var c net.Conn
		var err error
		if useUDP {
			c, err = tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(server, 53))
		} else {
			c, err = tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(server, 53))
		}

		if err != nil {
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
		if d, ok := ctx.Deadline(); ok && !d.IsZero() {
			err := c.SetDeadline(d)
			if err != nil {
				return dnsmessage.Parser{}, dnsmessage.Header{}, err
			}
		}
		var p dnsmessage.Parser
		var h dnsmessage.Header
		if useUDP {
			p, h, err = dnsPacketRoundTrip(c, id, q, udpReq)
		} else {
			p, h, err = dnsStreamRoundTrip(c, id, q, tcpReq)
		}
		c.Close()
		if err != nil {
			if err == context.Canceled {
				err = errCanceled
			} else if err == context.DeadlineExceeded {
				err = errTimeout
			}
			return dnsmessage.Parser{}, dnsmessage.Header{}, err
		}
		if err := p.SkipQuestion(); err != dnsmessage.ErrSectionDone {
			return dnsmessage.Parser{}, dnsmessage.Header{}, errInvalidDNSResponse
		}
		if h.Truncated {
			continue
		}
		return p, h, nil
	}
	return dnsmessage.Parser{}, dnsmessage.Header{}, errNoAnswerFromDNSServer
}

func checkHeader(p *dnsmessage.Parser, h dnsmessage.Header) error {
	if h.RCode == dnsmessage.RCodeNameError {
		return errNoSuchHost
	}
	_, err := p.AnswerHeader()
	if err != nil && err != dnsmessage.ErrSectionDone {
		return errCannotUnmarshalDNSMessage
	}
	if h.RCode == dnsmessage.RCodeSuccess && !h.Authoritative && !h.RecursionAvailable && err == dnsmessage.ErrSectionDone {
		return errLameReferral
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		if h.RCode == dnsmessage.RCodeServerFailure {
			return errServerTemporarilyMisbehaving
		}
		return errServerMisbehaving
	}
	return nil
}

func skipToAnswer(p *dnsmessage.Parser, qtype dnsmessage.Type) error {
	for {
		h, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			return errNoSuchHost
		}
		if err != nil {
			return errCannotUnmarshalDNSMessage
		}
		if h.Type == qtype {
			return nil
		}
		if err := p.SkipAnswer(); err != nil {
			return errCannotUnmarshalDNSMessage
		}
	}
}

func (tnet *Net) tryOneName(ctx context.Context, name string, qtype dnsmessage.Type) (dnsmessage.Parser, string, error) {
	var lastErr error

	n, err := dnsmessage.NewName(name)
	if err != nil {
		return dnsmessage.Parser{}, "", errCannotMarshalDNSMessage
	}
	q := dnsmessage.Question{
		Name:  n,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}

	for range 2 {
		for _, server := range tnet.dnsServers {
			p, h, err := tnet.exchange(ctx, server, q, time.Second*5)
			if err != nil {
				dnsErr := &net.DNSError{
					Err:    err.Error(),
					Name:   name,
					Server: server.String(),
				}
				if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
					dnsErr.IsTimeout = true
				}
				if _, ok := err.(*net.OpError); ok {
					dnsErr.IsTemporary = true
				}
				lastErr = dnsErr
				continue
			}

			if err := checkHeader(&p, h); err != nil {
				dnsErr := &net.DNSError{
					Err:    err.Error(),
					Name:   name,
					Server: server.String(),
				}
				if err == errServerTemporarilyMisbehaving {
					dnsErr.IsTemporary = true
				}
				if err == errNoSuchHost {
					dnsErr.IsNotFound = true
					return p, server.String(), dnsErr
				}
				lastErr = dnsErr
				continue
			}

			err = skipToAnswer(&p, qtype)
			if err == nil {
				return p, server.String(), nil
			}
			lastErr = &net.DNSError{
				Err:    err.Error(),
				Name:   name,
				Server: server.String(),
			}
			if err == errNoSuchHost {
				lastErr.(*net.DNSError).IsNotFound = true
				return p, server.String(), lastErr
			}
		}
	}
	return dnsmessage.Parser{}, "", lastErr
}

func (tnet *Net) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	if host == "" || (!tnet.hasV6 && !tnet.hasV4) {
		return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}
	zlen := len(host)
	if strings.IndexByte(host, ':') != -1 {
		if zidx := strings.LastIndexByte(host, '%'); zidx != -1 {
			zlen = zidx
		}
	}
	if ip, err := netip.ParseAddr(host[:zlen]); err == nil {
		return []string{ip.String()}, nil
	}

	if !isDomainName(host) {
		return nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}
	}
	type result struct {
		p      dnsmessage.Parser
		server string
		error
	}
	var addrsV4, addrsV6 []netip.Addr
	lanes := 0
	if tnet.hasV4 {
		lanes++
	}
	if tnet.hasV6 {
		lanes++
	}
	lane := make(chan result, lanes)
	var lastErr error
	if tnet.hasV4 {
		go func() {
			p, server, err := tnet.tryOneName(ctx, host+".", dnsmessage.TypeA)
			lane <- result{p, server, err}
		}()
	}
	if tnet.hasV6 {
		go func() {
			p, server, err := tnet.tryOneName(ctx, host+".", dnsmessage.TypeAAAA)
			lane <- result{p, server, err}
		}()
	}
	for l := 0; l < lanes; l++ {
		result := <-lane
		if result.error != nil {
			if lastErr == nil {
				lastErr = result.error
			}
			continue
		}

	loop:
		for {
			h, err := result.p.AnswerHeader()
			if err != nil && err != dnsmessage.ErrSectionDone {
				lastErr = &net.DNSError{
					Err:    errCannotMarshalDNSMessage.Error(),
					Name:   host,
					Server: result.server,
				}
			}
			if err != nil {
				break
			}
			switch h.Type {
			case dnsmessage.TypeA:
				a, err := result.p.AResource()
				if err != nil {
					lastErr = &net.DNSError{
						Err:    errCannotMarshalDNSMessage.Error(),
						Name:   host,
						Server: result.server,
					}
					break loop
				}
				addrsV4 = append(addrsV4, netip.AddrFrom4(a.A))

			case dnsmessage.TypeAAAA:
				aaaa, err := result.p.AAAAResource()
				if err != nil {
					lastErr = &net.DNSError{
						Err:    errCannotMarshalDNSMessage.Error(),
						Name:   host,
						Server: result.server,
					}
					break loop
				}
				addrsV6 = append(addrsV6, netip.AddrFrom16(aaaa.AAAA))

			default:
				if err := result.p.SkipAnswer(); err != nil {
					lastErr = &net.DNSError{
						Err:    errCannotMarshalDNSMessage.Error(),
						Name:   host,
						Server: result.server,
					}
					break loop
				}
				continue
			}
		}
	}
	// We don't do RFC6724. Instead just put V6 addresses first if an IPv6 address is enabled
	var addrs []netip.Addr
	if tnet.hasV6 {
		addrs = append(addrsV6, addrsV4...)
	} else {
		addrs = append(addrsV4, addrsV6...)
	}

	if len(addrs) == 0 && lastErr != nil {
		return nil, lastErr
	}
	saddrs := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		saddrs = append(saddrs, ip.String())
	}
	return saddrs, nil
}

func partialDeadline(now, deadline time.Time, addrsRemaining int) (time.Time, error) {
	if deadline.IsZero() {
		return deadline, nil
	}
	timeRemaining := deadline.Sub(now)
	if timeRemaining <= 0 {
		return time.Time{}, errTimeout
	}
	timeout := timeRemaining / time.Duration(addrsRemaining)
	const saneMinimum = 2 * time.Second
	if timeout < saneMinimum {
		timeout = min(timeRemaining, saneMinimum)
	}
	return now.Add(timeout), nil
}

func partitionAddrPorts(addrs []netip.AddrPort, strategy func(netip.AddrPort) bool) (primaries, fallbacks []netip.AddrPort) {
	var primaryLabel bool
	for i, addr := range addrs {
		label := strategy(addr)
		if i == 0 || label == primaryLabel {
			primaryLabel = label
			primaries = append(primaries, addr)
		} else {
			fallbacks = append(fallbacks, addr)
		}
	}
	return primaries, fallbacks
}

func isIPv4AddrPort(addr netip.AddrPort) bool {
	return addr.IsValid() && addr.Addr().Is4()
}

func partitionDialAddrs(proto string, acceptV4, acceptV6 bool, addrs []netip.AddrPort, dialer *Dialer) (primaries, fallbacks []netip.AddrPort, ok bool) {
	if proto != "tcp" || dialer == nil || !dialer.dualStack() || !acceptV4 || !acceptV6 {
		return nil, nil, false
	}
	primaries, fallbacks = partitionAddrPorts(addrs, isIPv4AddrPort)
	if len(fallbacks) == 0 {
		return nil, nil, false
	}
	return primaries, fallbacks, true
}

var protoSplitter = regexp.MustCompile(`^(tcp|udp|ping)(4|6)?$`)

func (tnet *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return tnet.dialContext(ctx, network, address, nil, nil)
}

func (tnet *Net) dialContext(ctx context.Context, network, address string, localAddr net.Addr, dialer *Dialer) (net.Conn, error) {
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
	allAddr, err := tnet.LookupContextHost(ctx, host)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Err: err}
	}
	var addrs []netip.AddrPort
	for _, addr := range allAddr {
		ip, err := netip.ParseAddr(addr)
		if err == nil && ((ip.Is4() && acceptV4) || (ip.Is6() && acceptV6)) {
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

func (tnet *Net) dialOne(ctx context.Context, network string, localAddr net.Addr, proto string, addr netip.AddrPort) (net.Conn, error) {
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

func (tnet *Net) dialSerial(ctx context.Context, network string, localAddr net.Addr, proto string, addrs []netip.AddrPort) (net.Conn, error) {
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
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			partialDeadline, err := partialDeadline(time.Now(), deadline, len(addrs)-i)
			if err != nil {
				if firstErr == nil {
					firstErr = &net.OpError{Op: "dial", Err: err}
				}
				break
			}
			if partialDeadline.Before(deadline) {
				var cancel context.CancelFunc
				dialCtx, cancel = context.WithDeadline(ctx, partialDeadline)
				defer cancel()
			}
		}

		c, err := tnet.dialOne(dialCtx, network, localAddr, proto, addr)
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

func (tnet *Net) dialParallel(ctx context.Context, network string, localAddr net.Addr, proto string, primaries, fallbacks []netip.AddrPort, dialer *Dialer) (net.Conn, error) {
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

func (tnet *Net) Dial(network, address string) (net.Conn, error) {
	return tnet.DialContext(context.Background(), network, address)
}
