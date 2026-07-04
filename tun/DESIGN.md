# tun 模块设计说明

## netstack 职责拆分

`tun/netstack` 提供内存中的 TUN 设备与 gVisor 网络栈适配层。原实现集中在单个 `tun.go` 中，网络设备、拨号、DNS、ping、地址转换与 deadline 逻辑混杂，单文件过长且不利于审查生命周期问题。本次重构按能力拆分：

- `tun.go`：内存 TUN 设备创建、读写、关闭与通知生命周期。
- `addr.go`：地址族选择、标准库地址到 gVisor 地址的转换、IPv6 zone 映射。
- `socket.go`：TCP / UDP 低层连接与监听封装。
- `dialer.go`：标准库风格 Dialer、串行/并行拨号、超时分片。
- `deadline.go`：ping 连接复用的读写 deadline timer。
- `ping.go`：ICMP endpoint 与 `PingConn` / `PingAddr`。
- `resolver.go`、`lookup.go`、`dns.go`：标准库风格解析 API、主机名查询、DNS wire round-trip。
- `errors.go`：包内共享错误语义。

## 生命周期与并发约束

`netTun` 的关闭路径由 `sync.Once` 保护，保证 `Close` 可重复调用。`closed` channel 负责广播关闭事件，`notifyMu` 与 `notifyWG` 负责收敛正在执行的 `WriteNotify`，避免关闭期间向 `incomingPacket` 发送导致 panic。

`incomingPacket` 不由读侧关闭；关闭时先广播 `closed`，再移除通知、关闭 endpoint，并等待通知回调退出。未被读取的 `buffer.View` 会在关闭收尾阶段 drain 并 `Release`，读路径消费后也会 `Release`。

`Write` 中创建的 `stack.PacketBuffer` 在注入 gVisor stack 后立即 `DecRef`，调用方只保留自己持有的一份引用生命周期，避免 PacketBuffer / buffer pool 无法及时释放。

## API 语义修正

- `Read` 会检查空 bufs、空 sizes、非法 offset 和目标缓冲区过小，避免 panic 与静默截断。
- `Write` 会检查关闭状态、非法 offset、空包与未知 IP version；批量写入中途失败时返回已成功处理的包数。
- `PingConn.WriteTo` 在写入前检查写 deadline，保证 `SetWriteDeadline` 生效。
- DNS 未配置服务器时返回明确 `DNSError`，不再落入误导性的 DNS parser 错误。
- DNS UDP 查询携带 EDNS0 OPT 记录，声明 1232 字节 UDP payload；响应仍保留 TC fallback 到 TCP。
- IPv6 zone 会保留在标准库地址转换中，并映射到当前虚拟栈唯一 NIC。

## 验证要求

涉及 `tun/netstack` 生命周期、DNS 或拨号逻辑变更时，至少运行：

```bash
GOFLAGS='-mod=readonly -trimpath' go test ./...
GOFLAGS='-mod=readonly -trimpath' go test -race ./tun/netstack
```

提交前还应运行 security / quality / change 三道检查，确认没有新增高危模式、文件长度退化或设计文档漂移。
