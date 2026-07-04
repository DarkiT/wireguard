/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"github.com/darkit/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type netTun struct {
	ep             *channel.Endpoint
	stack          *stack.Stack
	events         chan tun.Event
	notifyHandle   *channel.NotificationHandle
	incomingPacket chan *buffer.View
	mtu            int
	dnsServers     []netip.AddrPort
	hasV4, hasV6   bool

	closeOnce sync.Once
	closed    chan struct{}
	notifyMu  sync.Mutex
	notifyWG  sync.WaitGroup
}

// Net 表示一套绑定到内存 TUN 设备的 gVisor 网络栈。
type Net netTun

const (
	defaultPacketQueueSize = 1024
	netTunNICID            = tcpip.NICID(1)
)

// CreateNetTUNOptions 定义创建 netstack TUN 设备时的可选参数。
//
// 若 StackOptions 为 nil，则使用包内默认配置；若显式提供，则调用方需要自行确保
// 所需的 network / transport protocols 已完整注册。
type CreateNetTUNOptions struct {
	// LocalAddresses 是创建时绑定到虚拟网卡上的本地地址列表。
	LocalAddresses []netip.Addr
	// DNSServers 是内建解析器使用的 DNS 服务器列表。
	DNSServers []netip.Addr
	// DNSServerAddrPorts 是内建解析器使用的带端口 DNS 服务器列表。
	//
	// 若非空，则优先于 DNSServers；端口为 0 时按 DNS 默认端口 53 处理。
	DNSServerAddrPorts []netip.AddrPort
	// MTU 指定虚拟网卡的最大传输单元，必须大于 0。
	MTU int
	// PacketQueueSize 指定链路层收发队列深度；零值表示使用默认值。
	PacketQueueSize int
	// StackOptions 允许调用方覆盖默认的 gVisor stack 配置。
	StackOptions *stack.Options
	// DisableTCPSACK 控制是否关闭默认开启的 TCP SACK。
	DisableTCPSACK bool
}

func defaultStackOptions() stack.Options {
	return stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol6,
			icmp.NewProtocol4,
		},
		HandleLocal: true,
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
		incomingPacket: make(chan *buffer.View, queueSize),
		closed:         make(chan struct{}),
		dnsServers:     normalizeDNSServers(options),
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
	tcpipErr := dev.stack.CreateNIC(netTunNICID, dev.ep)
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
		tcpipErr := dev.stack.AddProtocolAddress(netTunNICID, protoAddr, stack.AddressProperties{})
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
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: netTunNICID})
	}
	if dev.hasV6 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: netTunNICID})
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

func (tun *netTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, io.ErrShortBuffer
	}
	if offset < 0 || offset > len(bufs[0]) {
		return 0, io.ErrShortBuffer
	}

	select {
	case <-tun.closed:
		return 0, os.ErrClosed
	default:
	}

	select {
	case <-tun.closed:
		return 0, os.ErrClosed
	case view := <-tun.incomingPacket:
		if view == nil {
			return 0, os.ErrClosed
		}
		defer view.Release()

		dst := bufs[0][offset:]
		if view.Size() > len(dst) {
			return 0, io.ErrShortBuffer
		}

		n, err := view.Read(dst)
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

func (tun *netTun) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-tun.closed:
		return 0, os.ErrClosed
	default:
	}

	for i, buf := range bufs {
		select {
		case <-tun.closed:
			return i, os.ErrClosed
		default:
		}
		if offset < 0 || offset > len(buf) {
			return i, io.ErrShortBuffer
		}

		packet := buf[offset:]
		if len(packet) == 0 {
			return i, io.ErrShortBuffer
		}

		var protocol tcpip.NetworkProtocolNumber
		switch packet[0] >> 4 {
		case 4:
			protocol = header.IPv4ProtocolNumber
		case 6:
			protocol = header.IPv6ProtocolNumber
		default:
			return i, syscall.EAFNOSUPPORT
		}

		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		tun.ep.InjectInbound(protocol, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

func (tun *netTun) beginNotify() bool {
	tun.notifyMu.Lock()
	defer tun.notifyMu.Unlock()

	select {
	case <-tun.closed:
		return false
	default:
		tun.notifyWG.Add(1)
		return true
	}
}

func (tun *netTun) enqueueIncoming(view *buffer.View) bool {
	select {
	case <-tun.closed:
		view.Release()
		return false
	case tun.incomingPacket <- view:
		return true
	}
}

func (tun *netTun) WriteNotify() {
	if !tun.beginNotify() {
		return
	}
	defer tun.notifyWG.Done()

	for {
		pkt := tun.ep.Read()
		if pkt == nil {
			return
		}

		view := pkt.ToView()
		pkt.DecRef()

		if !tun.enqueueIncoming(view) {
			return
		}
	}
}

func (tun *netTun) drainIncoming() {
	for {
		select {
		case view := <-tun.incomingPacket:
			if view != nil {
				view.Release()
			}
		default:
			return
		}
	}
}

func (tun *netTun) Close() error {
	tun.closeOnce.Do(func() {
		tun.notifyMu.Lock()
		close(tun.closed)
		tun.notifyMu.Unlock()

		tun.stack.RemoveNIC(netTunNICID)
		tun.stack.Close()
		tun.ep.RemoveNotify(tun.notifyHandle)
		tun.ep.Close()
		tun.notifyWG.Wait()
		tun.drainIncoming()

		close(tun.events)
	})

	return nil
}

func (tun *netTun) MTU() (int, error) {
	return tun.mtu, nil
}

func (tun *netTun) BatchSize() int {
	return 1
}
