# warp-rs

Linux 上的 Cloudflare WARP MASQUE（HTTP/3 CONNECT-IP）客户端，提供隔离的 TUN 接口，
以及共用同一 TCP 端口的 HTTP/SOCKS5 代理。

[![Rust](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## 特性

- **MASQUE / HTTP/3 CONNECT-IP**：基于 Quinn、rustls 和 h3；客户端使用注册时登记的 P-256 身份自签证书，
  服务端证书按 SPKI 固定并验证 TLS 握手签名。
- **会话安全加固**：禁用 TLS 会话恢复与 QUIC 0-RTT；通过客户端 QUIC Transport Parameters 发送
  `disable_active_migration`，外层 UDP socket 固定，不调用迁移 API。
- **隔离的 TUN**：只配置接口自身的 `/32`、`/128` 和 MTU；不添加主表默认路由，不修改系统 DNS。
  开启代理时，仅为进程内带 `SO_MARK` 的上游 socket 安装私有路由表与规则。
- **同端口 HTTP/SOCKS5**：按首字节自动复用同一 TCP 端口。
  - HTTP/1.1：`CONNECT` 隧道与流式普通 HTTP 转发。
  - SOCKS5（RFC 1928）：无认证，`CONNECT` 与 `UDP ASSOCIATE`，支持 IPv4、IPv6 和域名。
- **快速连接（默认开启）**：目标域名解析（DoT）完成且 WARP 就绪后，CONNECT 立即返回成功，不等待上游 TCP 握手。
- **指定 DoT 的代理域名解析**：解析器只连接显式配置的 IP（TLS 证书/主机名校验开启），
  支持 EDNS Client Subnet；IPv4 ECS 始终发送 `/24`，IPv6 前缀可配置。缓存按 TTL 失效，并发查询去重。
- **TUN DNS 原样透传**：不拦截、不重定向、不改写 TUN 上的 DNS 报文；这些报文与普通 IP 流量一样经 WARP 转发。
  只有 HTTP/SOCKS5 的目标域名使用配置的 DoT。
- **Linux 性能路径**：CONNECT 隧道使用 `splice(2)` 零拷贝转发（默认）；TUN 默认启用 virtio-net GSO
  TCP 接收聚合；出站使用 `readv(2)`；QUIC 使用 BBR 与 UDP GSO/GRO；连接候选按 Happy Eyeballs 错峰发起。

更完整的设计说明见 [docs/architecture.md](docs/architecture.md)。

## 架构

```text
  HTTP / SOCKS5 客户端
          │  单一 TCP 端口
          ▼
  ┌─────────────────────────┐
  │ mixed listener          │  SOCKS5 / HTTP 自动识别
  │ CONNECT / plain HTTP    │  快速连接
  │ SOCKS5 / UDP ASSOCIATE  │
  └──────┬───────────┬──────┘
         │ 域名      │ IP 字面量
         ▼           │
  指定 DoT + ECS     │
         │           ▼
         └──► 代理上游 socket（SO_MARK → 私有表 → TUN）
                                 │
  TUN 原始流量（管理员路由） ────┤  DNS 报文不改写
                                 ▼
                        Linux TCP/IP 栈
                                 │  TUN: readv / GSO write
                                 ▼
                        TUN pump（有界反压）
                                 │  QUIC DATAGRAM
                                 │  CONNECT-IP / RFC 9484
                                 ▼
                 WARP MASQUE edge（HTTP/3 over QUIC）
```

### 路由与隔离

`warp-rs` 创建的 TUN 接口默认名为 `warp0`，MTU 为 1400。程序不会写入主路由表、默认路由、系统 DNS
或全局防火墙规则。代理的出口由内核 TCP/IP 协议栈处理：上游 socket 绑定 WARP 内网源地址并设置
`fwmark 0x57525001`，经优先级 10000 起的私有规则查询表 51888，该表只有指向 TUN 的默认路由。
其他进程和未标记的外层 QUIC socket 仍使用系统原有路由。只有启用 `--mixed` 时才安装这张私有表及其规则。

在 systemd/udev 环境中，接口级 `rp_filter` 可能在接口出现后被异步重置。程序仅对本进程创建的 TUN
接口使用宽松 rp_filter，并在设置后复核。正常退出（SIGINT/SIGTERM）时，程序关闭 QUIC 会话、
删除自己的规则和表路由；关闭最后一个 TUN fd 时，内核删除非持久接口。

### 代理行为

- **同端口复用**：同一个监听地址同时接受 HTTP/1.x 与 SOCKS5。SOCKS5 只提供无认证方法 `0x00`。
- **快速连接**：CONNECT 的成功响应不代表上游 TCP 握手已经完成。握手失败发生在成功响应之后，
  客户端会看到连接关闭；日志记录 `failed after ... reply`。需要传统错误语义时使用 `--no-fast-connect`。
- **SOCKS5 UDP**：每个 ASSOCIATE 使用独立的临时 UDP 中继端口（在 `BND.ADDR/BND.PORT` 中返回）。
  支持 IPv4、IPv6、域名的请求与 IP 字面量回复；`FRAG != 0`、`RSV != 0` 和非法报文被丢弃。
  TCP 控制连接关闭后，关联和所有相关任务立即释放。
- **普通 HTTP**：支持流式请求/响应体（不整包缓冲），清理逐跳头；非 CONNECT 的 `Upgrade` 返回 501。
- **多地址建连**：未启用 `--no-ipv6` 时解析结果交错排列 IPv6/IPv4 地址，IPv6 优先；启用后只用 IPv4 解析结果。
  连接按 RFC 8305 风格每 250 ms 启动下一候选，避免对每个 A/AAAA 记录同时发 SYN。
- **中继**：CONNECT 默认使用 `splice(2)` 双向转发并传播半关闭；`--no-splice` 回退到 Tokio 缓冲复制。
- **并发上限**：`--max-connections`（默认 4096）限制同时在册的代理连接，包括已升级的 CONNECT 隧道。

### DNS 与 ECS

- HTTP/SOCKS5 中的目标域名只由配置的 DoT 服务器解析；DoT 服务器地址必须是 IP 字面量，
  证书与主机名验证始终开启，地址不通过系统解析器查询。
- IPv4 ECS 无论输入前缀为何，都会掩码成包含地址的 `/24` 后发送（不含 ECS 时不发送）。
  IPv6 ECS 掩码后按配置前缀发送，默认 `/56`。
- DoT 使用持久 TLS 1.3 连接、查询流水线和消息 ID 复用；连接失败自动重连。解析结果按 TTL 缓存，
  Moka 负责容量限制与 single-flight。
- TUN 上的 DNS 流量不经过上述解析器，也不会被程序改写或劫持。

## 环境要求

- Linux（x86_64、aarch64 等），内核支持 TUN、`splice(2)` 和 `SO_MARK`。
- Rust 1.85 或更新版本；C 编译器与常规构建工具（`aws-lc-sys` 需要）。
- 运行 TUN 和私有策略路由需要 root 或 `CAP_NET_ADMIN`；需要 `iproute2`；使用 udev 的系统建议有 `udevadm`。
- DoT 根证书来自 `webpki-roots`，无 OpenSSL 运行时依赖。

## 构建

```bash
cargo build --release --locked
# 可执行文件：target/release/warp-rs
```

`Cargo.lock` 已提交。仓库内的 `vendor/h3` 与 `vendor/quinn-proto` 是带最小补丁的上游源码，
通过 `Cargo.toml` 的 `[patch.crates-io]` 使用。

### 发布

推送形如 `v0.2.0` 的 tag 会触发 GitHub Actions 自动编译、打包并发布 GitHub Release：

```bash
git tag v0.2.0
git push origin v0.2.0
```

发布版本由 tag 决定（去掉前导 `v`）。工作流在构建前通过 `ci/stamp-version.py` 把版本写入
`Cargo.toml` 与 `Cargo.lock`，只作用于 CI 工作区，无需为发版手动修改或提交仓库中的版本号；
本地构建仍使用 `Cargo.toml` 中的开发版本。四个平台的 Release 附件
`warp-rs-<version>-<platform>.tar.gz` 分别对应：

| 平台标识 | 运行环境 |
| --- | --- |
| `linux-x64-gnu` | x86_64 Linux，glibc |
| `linux-x64-musl` | x86_64 Linux，静态链接 musl |
| `linux-arm64-gnu` | aarch64 Linux，glibc |
| `linux-arm64-musl` | aarch64 Linux，静态链接 musl |

压缩包内包含 `warp-rs` 可执行文件、`README.md`、`LICENSE` 与 `warp-rs.service.example`；
Release 同时附带所有压缩包的 `SHA256SUMS`。标签含预发布后缀（如 `v0.2.0-rc.1`）时发布会标记为
prerelease。构建也支持 Pull Request 和手动 `workflow_dispatch`，但只有 tag 推送才会发布。

## 使用

### 1. 注册 WARP 身份

```bash
./target/release/warp-rs -c config.json register --accept-tos --name my-linux-host
```

注册会向 Cloudflare 登记一个新的 MASQUE 身份，并将包含私钥的配置以 `0600` 权限原子写入。
已有兼容 usque 格式配置的用户可直接使用，无需重新注册。`register` 还支持 `--force`、`--jwt`、
`--model` 和 `--locale`。

### 2. 仅运行 TUN（默认不修改任何路由）

```bash
sudo ./target/release/warp-rs -c config.json run --interface warp0
```

程序创建并配置 `warp0` 后，可将它作为普通 Linux 接口使用；例如管理员自行选择性地添加路由：

```bash
sudo ip route add 1.1.1.1/32 dev warp0
curl -k https://1.1.1.1/cdn-cgi/trace   # warp=on
sudo ip route del 1.1.1.1/32 dev warp0
```

外层 endpoint 默认取配置中的 `endpoint_v4`；`--warp-ipv6` 选择 `endpoint_v6`。
若配置中的字段是 IPv6 字面量，`endpoint_v4` 同样可用。`--warp-port` 可覆盖端口（默认 443），
`--warp-bind` 可固定外层 UDP socket 的本地地址。

### 3. 同时运行 TUN 与混合代理

```bash
sudo ./target/release/warp-rs -c config.json run \
  --interface warp0 \
  --mixed 127.0.0.1:1080 \
  --dns-tls 8.8.8.8:853 --dns-tls-name dns.google \
  --ecs 203.0.113.123/24
```

启用 `--mixed` 时 `--dns-tls` 与 `--dns-tls-name` 必填。`--dns-tls` 接受 `IP`、`IP:PORT` 或带方括号的
IPv6 地址（省略端口时为 853）；`--dns-tls-name` 同时用作 SNI 和证书主机名校验。
上例中的 `--ecs` 使用文档保留地址，实际部署时替换为所需子网；程序会将它规范化为 `203.0.113.0/24`。

```bash
# HTTP CONNECT / 普通 HTTP
curl -x http://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
curl -x http://127.0.0.1:1080 http://example.com/

# SOCKS5（--socks5-hostname 把域名交给代理由 DoT 解析）
curl --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

`curl --socks5` 会先在本地解析域名再把 IP 发给代理；需要走指定 DoT 时请使用 `--socks5-hostname`。

### 常用选项

运行 `warp-rs run --help` 查看完整列表。主要选项：

| 选项 | 默认 | 说明 |
|---|---|---|
| `--interface <name>` | `warp0` | TUN 接口名 |
| `--mtu <bytes>` | `1400` | TUN MTU；受限路径可尝试 1380 或 1280 |
| `--no-tun-gso` | 关闭（即 GSO 开启） | 禁用 `IFF_VNET_HDR`/GSO，兼容性回退 |
| `--warp-ipv6` | 关闭 | 使用配置的 `endpoint_v6` |
| `--warp-port <port>` | `443` | MASQUE 外层 UDP 端口 |
| `--mixed <ip:port>` | 未启用 | 同端口 HTTP/SOCKS5 监听地址 |
| `--dns-tls <ip[:port]>` | 必填（启用 mixed） | DoT 服务器 IP 字面量，默认端口 853 |
| `--dns-tls-name <name>` | 必填（启用 mixed） | DoT TLS SNI 与证书校验名 |
| `--ecs <ip[/prefix]>` | 不发送 | EDNS Client Subnet；IPv4 始终 `/24` |
| `--no-ipv6` | 关闭 | 不使用 AAAA 查询，不优先使用 IPv6 解析结果；IPv6 字面量目标仍可连接 |
| `--no-fast-connect` | 关闭（即快速连接开） | 上游握手完成后才回复 CONNECT 成功 |
| `--no-splice` | 关闭（即 splice 开） | 使用缓冲双向复制代替 splice |
| `--congestion <bbr\|cubic>` | `bbr` | QUIC 拥塞控制算法 |
| `--max-connections <n>` | `4096` | 同时准入的代理连接上限 |
| `--connect-timeout-secs <n>` | `10` | 建连、等待隧道就绪及上游连接超时 |
| `--stats-interval-secs <n>` | `10` | 周期统计日志间隔；0 关闭 |

其他选项包括 `--dns-timeout-secs`（3）、`--dns-cache-entries`（8192）、`--handshake-timeout-secs`（10）、
`--keepalive-secs`（10）、`--initial-mtu`（0，Quinn 默认 1200）、`--warp-bind`、`--sni` 和 `--log-level`。

## 安全与部署注意

- **代理没有认证**：SOCKS5 仅支持无认证方法，HTTP 代理同样不验证客户端。只监听 loopback 或受信网络，
  或使用防火墙限制来源；不要将监听端口暴露到不可信网络。
- **私钥文件**：注册配置包含 P-256 私钥和访问令牌，应保持 `0600`，不要提交到版本库或放入日志。
- **快速连接**：成功响应先于上游 TCP 握手；客户端应容忍随后连接关闭，并按需重试。
  UDP 本身不提供交付保证；上游不可达时表现为 UDP 超时。
- **TUN 与策略路由需要特权**：只应在可信主机上以 root/CAP_NET_ADMIN 运行。程序不提供沙箱隔离；
  需要额外隔离时可使用独立的 network namespace、容器能力集或 systemd 沙箱选项。
- **DoT 与 WARP 的控制面**：唯一使用系统普通 HTTPS 客户端的是显式 `register` 命令。
  数据面不解析 DoT 服务器域名，也不让代理目标域名进入系统解析器或 WARP 的 DNS 服务。
- **平台支持**：仅支持 Linux；非 Linux 平台不提供 TUN、策略路由或 splice 实现。

## 测试

```bash
cargo test --all-targets
cargo fmt --all -- --check
cargo build --release --locked
```

仓库包含三个额外验证入口：

- `cargo run --release --example relay_bench`：本地回环上的 `splice` 对比 Tokio 缓冲复制微基准。
- `scripts/e2e_probe.py`：在运行代理的主机上执行的黑盒冒烟测试，覆盖 SOCKS5 认证方法、UDP、
  HTTP CONNECT/普通 HTTP 和快速连接响应时延。
- `scripts/stress_proxy.py`：并发 HTTP/SOCKS5/UDP/畸形输入探测，附带进程 RSS/fd 快照。
  脚本为验证工具，默认只访问 `127.0.0.1:1080` 和少量公共测试目标；请仅在受控环境使用。

```bash
python3 scripts/e2e_probe.py --proxy 127.0.0.1:1080
python3 scripts/stress_proxy.py --proxy 127.0.0.1:1080 \
  --http 300 --socks 300 --udp 40 --malformed 200 --workers 16
```

参考环境下的吞吐、CPU、内存及并发实测结果见 [docs/performance.md](docs/performance.md)。
压力脚本通过代理向固定测试目标发起真实请求；过快的新连接或 UDP 流速可能触发 WARP 侧限流，
表现为个别上游超时，而不是本地资源泄漏。

## 文档与目录

- [docs/architecture.md](docs/architecture.md)：协议实现、路由隔离、DNS 边界、数据路径与限制。
- [docs/performance.md](docs/performance.md)：参考环境、测量方法、吞吐/CPU/内存数据与解释。
- [CONTRIBUTING.md](CONTRIBUTING.md)：开发、测试与提交补丁的约定。
- [SECURITY.md](SECURITY.md)：安全模型、报告方式与部署建议。
- `src/`：库与 CLI 实现（`warp`、`tunnel`、`tun`、`crypto`、`dot`、`dns`、`proxy/*`、`api`）。
- `vendor/`：带最小补丁的 `h3` 与 `quinn-proto`。
- `scripts/`、`examples/`：验证脚本与微基准。
- `packaging/warp-rs.service.example`：systemd 单元示例（不包含任何私有部署配置）。

## 参考与致谢

- [FireMasterK/usque-rs](https://github.com/FireMasterK/usque-rs)、[Diniboy1123/usque-rs](https://github.com/Diniboy1123/usque-rs)：
  WARP 注册与 MASQUE 交互协议研究。
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)、[SagerNet/sing](https://github.com/SagerNet/sing)：
  mixed 入站、SOCKS5 UDP、DoT/ECS 与快速连接的交互设计参考。
- [quinn](https://github.com/quinn-rs/quinn)、[rustls](https://github.com/rustls/rustls)、
  [h3](https://github.com/hyperium/h3)、[hyper](https://github.com/hyperium/hyper)、
  [hickory-proto](https://github.com/hickory-dns/hickory-dns)、[moka](https://github.com/moka-rs/moka) 等上游项目。

以上参考仅用于协议与交互设计研究；关键路径的实现均为独立完成。

## License

[MIT](LICENSE)
