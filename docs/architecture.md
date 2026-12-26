# Architecture

本文描述 `warp-rs` 的组件边界、关键协议行为与不变量。产品面向 Linux，目标是让 WARP 隧道与代理共享一条
QUIC 会话，同时保持最小网络足迹和可预测的资源上限。

## 范围与设计约束

- 仅支持 Linux。
- 用户态不实现 TCP/IP：TUN 的 IP 报文经 MASQUE DATAGRAM 承载，TCP 由本机内核协议栈终结。
- TUN 必须可独立使用，不得擅自修改主路由表、系统 DNS 或全局防火墙。
- 代理出口必须经由 WARP；代理目标域名只能由指定的 DoT 解析，不能进入系统解析器或 WARP 的 DNS。
- 代理不提供认证；安全边界由监听地址和外围防火墙提供。
- 所有队列、缓存和并发任务必须有界，并在会话或连接结束时释放。

## 进程与组件

```text
src/
  main.rs        CLI 入口：register / run，信号与后台任务监督
  api.rs         Cloudflare 注册与 MASQUE 身份登记（唯一使用普通 HTTPS 的控制面）
  config.rs      兼容 usque 的配置读写、原子 0600 保存、endpoint 解析
  crypto.rs      P-256 身份、自签 mTLS、SPKI pin 验证、rustls 配置
  warp.rs        QUIC endpoint、HTTP/3 CONNECT-IP 会话、心跳、关闭
  tunnel.rs      会话监督/重连、TUN ↔ QUIC DATAGRAM 泵、GSO 聚合
  tun.rs         Linux TUN、地址/MTU、私有 fwmark 路由、rp_filter 处理
  dot.rs         持久、流水线的 DNS-over-TLS 客户端
  dns.rs         A/AAAA 解析、ECS 规范化、TTL 缓存与 single-flight
  proxy/
    mod.rs       同端口协议识别、连接准入、共享上下文
    http.rs      HTTP/1.1 CONNECT 与流式普通 HTTP 转发
    socks5.rs    RFC 1928 无认证 SOCKS5（CONNECT / UDP ASSOCIATE）
    relay.rs     Linux splice 双向中继
    upstream.rs  SO_MARK 上游 socket、非阻塞连接、Happy Eyeballs
```

运行时由 Tokio 多线程执行器驱动；每个 TUN 泵、代理连接、UDP 关联和代理任务都是异步任务，
没有每连接的操作系统线程。

## TUN 与路由隔离

`run` 创建一个非持久 TUN（`IFF_TUN | IFF_NO_PI`，默认附加 `IFF_VNET_HDR`），配置 MTU 1400 并设置
WARP 分配的 IPv4 `/32` 与 IPv6 `/128`。除此之外，只有启用 `--mixed` 时才会安装允许代理出站的私有路由：

| 项 | 值 |
|---|---|
| fwmark | `0x57525001` |
| 私有路由表 | `51888` |
| 规则优先级 | 从 `10000` 开始查找可用的 v4/v6 优先级，始终小于 main 的 `32766` |
| 表内容 | 仅 `default dev <tun>` |

原则：

1. 只有 `proxy::upstream` 创建的 TCP/UDP 上游 socket 设置该 mark，并绑定 WARP 源地址。
   其他进程、外层 QUIC UDP socket、DoT TCP 连接都没有 mark，走系统原路由。
2. 规则清理只按 `fwmark + table` 精确匹配，不删除其他程序的规则；启动时也清理同一匹配的残留规则。
3. TUN 结构体字段的析构顺序保证先移除规则/表路由，再关闭 fd；非持久接口由内核在最后一个 fd 关闭时删除。
4. 私有表路由下回程包在主表无路由，宽松 rp_filter 会丢弃它们。程序只对自己创建的接口设置
   `net.ipv4.conf.<if>.rp_filter=0`。某些 systemd/udev 配置会在新接口出现后异步应用 sysctl 默认值，
   因此程序先等待 udev 稳定，再写入并间隔复核，必要时重试。
5. 若主机管理员已有同 mark/表或所有候选优先级被占用，安装会失败并回滚，而不是覆盖现有规则。

仅运行 TUN 时不会创建上述规则或表路由；管理员可自行将需要的流量路由到该接口。

## MASQUE 会话

### 注册与配置

`register` 调用 Cloudflare Client API 创建账号并登记 P-256 MASQUE 身份，保存兼容 usque 的 JSON 配置。
配置包含私钥、访问令牌、endpoint 地址与 SPKI pin；写入使用同目录临时文件和 `0600` 权限。
`run` 不访问注册 API，也不使用访问令牌。

### TLS 与身份

- 客户端证书由登记的 P-256 私钥自签，经 rustls 在 QUIC 握手中作为 mTLS 身份出示。
- 服务端证书的 SubjectPublicKeyInfo 与配置中的 `endpoint_pub_key` 逐字节比较，并调用 rustls 的签名验证
  验证握手签名；验证器从不跳过证书或签名检查。
- ALPN 为 `h3`；默认 TLS SNI/authority 为 `consumer-masque.cloudflareclient.com`，可经 `--sni` 覆盖。

### 会话加固

- **TLS 会话恢复禁用**：`rustls::client::Resumption::disabled()`。每次（重）连接执行完整 TLS 握手，
  不使用 PSK/session ticket 或 QUIC 0-RTT。
- **连接迁移禁用**：`quinn-proto` 的客户端 `TransportConfig` 通过本仓库补丁增加
  `disable_active_migration`，在 QUIC Transport Parameters 中发送 RFC 9000 `0x0c`。
  外层 UDP socket 在会话期间固定本地地址，不调用 Quinn 的 rebind/migrate API。
- 会话状态集中在单个 `WarpConnector`；TLS 上下文与自签证书每进程只构建一次。

### 连接与流量封装

- h3 建立 `CONNECT-IP` 请求（Cloudflare `cf-connect-ip` 扩展协议），收到 `200` 后进入数据面。
- 数据面使用 QUIC DATAGRAM（RFC 9221），不经过 HTTP/3 流：
  `[Quarter Stream ID varint][Context ID=0 varint][IP packet]`。
  接收路径将 IPv4 的 TTL / IPv6 的 Hop Limit 减一，并重算 IPv4 头校验和。
- 发送使用 `send_datagram_wait`：队列满时暂停读 TUN，反压回内核队列，不建立无界用户队列。
- CONNECT-IP 的响应流由独立任务消费；响应流结束、GOAWAY、QUIC 关闭或超时均由 supervisor 转换为重连。
- 应用层心跳是仅含 CONNECT-IP 前缀的 DATAGRAM；同时 QUIC keepalive 保持 NAT 绑定。默认每 10 秒一次，
  QUIC idle timeout 30 秒。外层中断后 supervisor 以指数退避（200ms 起，上限 3s）重连；
  持续连接超过 10 秒会重置退避。`TunnelSupervisor::wait_ready` 通过 watch 向代理发布就绪状态。

## DNS-over-TLS 与 ECS

代理目标域名解析完全独立于系统解析器：

- 启动时 `--dns-tls` 由 IP 字面量解析器解析，不使用 DNS；`--dns-tls-name` 用于 SNI 和 webpki 主机名验证。
  根证书来自 Mozilla 根证书集合（`webpki-roots`）；TLS 1.3 连接支持查询流水线。
- 每条查询有独立消息 ID，由读任务解复用；超时、连接关闭或服务器错误触发有界重试和新连接。
  初始连接建立串行化，避免并发的 A/AAAA 查询各建一条 TLS 连接。
- `DnsResolver` 仅提供代理域名的 A/AAAA 查询（`--no-ipv6` 关闭 AAAA）。结果是按 TTL 过期的不可变地址列表；
  Moka 负责容量限制和 single-flight，失败结果不缓存。
- 未启用 `--no-ipv6` 时地址结果按族交错且 IPv6 优先（首个候选为 IPv6，其后是 IPv4）；启用后只含 IPv4。
  连接层据此进行 Happy Eyeballs。CNAME 链的 TTL 与 answer TTL 取最小值。
- ECS 由本地构造的 EDNS option 发送：
  - 对 IPv4 地址/子网，先掩码到包含该地址的 `/24`，再编码 `/24`；这个不变量与输入前缀无关；
  - IPv6 支持配置前缀长度，默认 `/56`；
  - 未配置 `--ecs` 时不发送 ECS option。
- TUN 上的报文不经过 `DnsResolver`。程序不监听 53 端口，不修改 `/etc/resolv.conf`，也不转发/重写到内置 DNS；
  TUN 收到的 DNS 查询只是普通 IP/UDP 数据，由内核路由和 WARP 会话原样承载。

## 代理

### 协议识别与准入

监听器读取首个字节后再分类：`0x05` 交给 SOCKS5，ASCII 大写字母交给 HTTP/1.x。其他首字节直接关闭。
每个入站 TCP 连接持有 `--max-connections` 的 `OwnedSemaphorePermit`；HTTP CONNECT 升级后的中继任务
通过 `Arc` 持有同一许可，确保已升级隧道也计入上限。

### 快速连接语义

启用快速连接（默认）时：

1. 若目标是域名，先等待 DoT 解析；同时等待 WARP 会话 ready；
2. 立即发起非阻塞上游连接（`connect(2)` 后不等待完成）；
3. 立刻向客户端写入 CONNECT 成功响应；
4. 在后台或后续字节到来时等待上游握手完成，再进入中继。

目标拒绝或握手超时只能以“成功响应后关闭连接”表现，日志会记录警告。`--no-fast-connect` 则先完成上游握手，
失败时返回普通代理错误响应。

### 上游连接

- 目标为 IP 字面量时跳过 DNS，直接按地址族选择 WARP 源地址、绑定并设置 `SO_MARK`。
- 多个解析地址采用 RFC 8305 风格的错峰尝试：首个候选立即发起（未启用 `--no-ipv6` 且存在 AAAA 时为 IPv6），
  此后每 250ms 或在前一候选失败后启动下一个；
  首个成功者生效。快速连接的首个候选在回复成功时已在途，因此无需额外 RTT；备用候选不会在等待首候选时闲置。
- 取消连接 future 会关闭所有在途 socket 和未消费结果，不留下半开连接。

### SOCKS5

- RFC 1928 无认证：方法协商只接受 `0x00`，否则回复 `0x05 0xFF`；未实现 RFC 1929 用户名/密码。
- CONNECT 支持 IPv4、IPv6、域名；未知命令回复 `0x07`，未知 ATYP 回复 `0x08`。
- UDP ASSOCIATE：
  - 绑定与客户端控制连接到达时相同的本地 IP 和临时 UDP 端口，回复其地址；
  - 只接受来自控制连接对端 IP 的数据报（端口由首个有效报文确定并更新）；
  - 校验 RSV=0、FRAG=0、ATYP 与长度；分片报文直接丢弃，不做重组；
  - 回复头使用实际来源的 IP 字面量。每个关联持有独立的 IPv4（可选 IPv6）上游 UDP socket，来自任一族的上行
    报文分别按目标族发送；
  - 主循环同时监视 TCP 控制连接 EOF 和 UDP relay 可读事件；退出时 `AbortTasks` 取消回复任务并释放 socket。
- UDP 每包域名解析命中缓存时无需额外往返；未命中时由 DoT single-flight 完成解析，之后该关联的其他报文可继续。

### HTTP

- `CONNECT host:port` 接受 authority-form URI，端口必填。
- 升级成功后，hyper 已读入升级缓冲的首批字节（例如快速连接下的 TLS ClientHello）先写入上游，其余数据由
  `splice_bidirectional` 传输。如果无法下转型升级句柄，则退回带缓冲的安全复制。
- 普通 HTTP 用 hyper 客户端流式转发请求体和响应体；请求体不整包缓冲。响应状态与常用 end-to-end 头被保留，
  逐跳头与 `Connection` 中列出的字段被移除。非 CONNECT 的 `Upgrade` 返回 501，`Expect: 100-continue` 在本地处理。

### splice 与 TUN GSO

- `relay.rs` 每个方向使用一个 64 KiB pipe，以非阻塞 `splice(2)` 在 socket → pipe → socket 间移动页引用。
  通过 `TcpStream::async_io` 接入 Tokio readiness。源端 EOF 时对目标写端 `shutdown(Write)`，另一方向继续，
  直到双方都完成或出现错误。管道和 socket 在 future 被取消时自动释放。
- 入站 TCP 批量接收（默认）在用户态解析 IPv4/IPv6+TCP 头，将同一流、连续序号、合适载荷长度的数据段合并成
  一个 virtio-net GSO skb，通过一次系统调用交给 TUN。内核 TCP 栈直接消费大于 MTU 的 skb。
  - 仅合并非分片、无 IPv6 扩展头的 TCP 数据段；SYN/FIN/RST/URG、纯 ACK、小载荷走普通路径。
  - 合并头使用最后段的累计 ACK/窗口并合并 PSH/ECE/CWR；不是简单复制首段头。
  - 设置 `NEEDS_CSUM`、GSO 类型和长度；IPv4 头校验和重算，TCP 校验和交由内核 `CHECKSUM_PARTIAL` 路径处理。
  - 程序不调用 `TUNSETOFFLOAD`，因此内核到用户态的报文仍是普通 MTU 大小，带空 virtio 头；
    从 TUN 发往 WARP 方向的报文用 `readv(2)` 把 10 字节 virtio 头读入栈缓冲区，IP 包直接读入最终发送分配，
    无中间拷贝。
  - QUIC 读任务通过有界通道解耦，消费者用 `recv_many` 批量取包；仅当批次包含较大 TCP 数据段时才短暂等待
    更多数据（600us 窗口），纯 ACK、DNS 与小响应不等待。通道满时读取任务反压到 Quinn datagram 队列。
- `--no-tun-gso` 完全关闭该路径；`--no-splice` 使用 `tokio::io::copy_bidirectional`。

## 失败处理与资源生命周期

- 代理 I/O 错误、握手超时、DNS 失败和上游失败只结束对应连接，不终止服务。
- 每个代理连接有独立的错误上下文和控制面超时；数据面没有每包日志。
- DNS 缓存容量由 `--dns-cache-entries` 限制；连接数由 `--max-connections` 限制；
  UDP 回复任务、splice 两侧 future、QUIC 辅助任务均在父作用域结束时取消。
- 收到 SIGINT/SIGTERM 后：停止监听 → 请求关闭 supervisor → supervisor 关闭会话并取消泵任务 →
  删除私有路由 → 释放 TUN → 退出。
- 会话断开时已有 CONNECT 流可能中断；新代理请求的 `wait_ready` 最多等待 `--connect-timeout-secs`。

## 已知限制

- 非 Linux 不支持；`--no-splice`/`--no-tun-gso` 只作为兼容性回退，不代表其他平台实现。
- SOCKS5/HTTP 无认证；不支持用户名/密码、SOCKS5 BIND、UDP 分片重组。
- 普通 HTTP 代理不支持非 CONNECT 的协议升级、HTTP/2 代理协议或 HTTP/3 代理协议。
- 每个 UDP ASSOCIATE 使用独立临时端口；某些客户端期望固定端口时需注意。
- IPv6 GSO 仅合并无扩展头的 TCP 数据段；IPv4/IPv6 分片都原样发送。
- 一条 QUIC 会话的处理受单个进程和单条会话的加密/ACK 成本限制；多核主机不会使单条 QUIC 流线性扩展。
- WARP 上游可能在短时间大量新建 TCP/UDP 流时限流或丢弃；程序以超时/关闭连接应对，不主动放大重试。

## Vendored patches

- `vendor/h3`：增加 Cloudflare `cf-connect-ip` 协议标识；仅用于 CONNECT-IP 请求。
- `vendor/quinn-proto`：在 `TransportConfig` 增加客户端 `disable_active_migration` 开关并将其写入
  Transport Parameters；其余为上游代码与编译警告整理。

补丁范围保持在协议能力与编译器兼容所需的最小集合。升级上游依赖时请先确认这两处补丁已被重新应用或已不再需要。
