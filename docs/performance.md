# Performance

本文给出参考环境下的功能性验证、吞吐/CPU、内存与并发观察。WARP 边缘、网络位置与对端负载会影响绝对数值，
因此这些数据用于说明量级与调优取舍，不是性能保证。

## 测量环境与方法

- 参考 VM：Linux 6.12 x86_64，Debian 13，单 vCPU，464 MiB RAM；WARP 外层经 IPv6 路径。
- 默认 release 构建：`--mtu 1400`、TUN GSO 开启、splice 开启、BBR、快速连接开启。
- 经真实的 WARP 注册/握手与出口进行测量；客户端脚本与 `warp-rs` 运行在同一台 VM 上。
- 吞吐由传输工具的 `time_total` 与 `speed_download/speed_upload` 得到；进程 CPU 由 `/proc/<pid>/stat` 的
  `utime + stime`（`CLK_TCK=100`）前后差值得到。虚拟机仅有一个 vCPU，客户端、内核和 `warp-rs` 共享该核。
- 下载目标为 50 MB HTTPS 响应，上传为 20 MiB 随机请求体；目标与 WARP 出口之间还受其自身限速/调度影响。
- 基准中的 `CPU/GB` 仅统计 `warp-rs` 进程及其系统调用内核时间，不含客户端、TLS 客户端处理与内核软中断。

## 功能验证

以下项目在真实 WARP 会话上完成黑盒验证：

| 项目 | 结果 |
|---|---|
| 注册/登记 | 新 P-256 身份登记成功，`run` 建立 CONNECT-IP（HTTP 200）会话 |
| HTTP CONNECT | HTTPS 经 WARP 出口成功，出口检测服务显示 `warp=on` |
| SOCKS5 CONNECT | 域名目标正确解析并从 WARP 出口访问；IPv4、IPv6 域名与 IPv6 字面量目标均成功 |
| 普通 HTTP | `http://` 代理转发返回正确响应体 |
| 无认证 SOCKS5 | 仅提供用户名/密码方法时回复 `0x05 0xFF`；提供 `0x00` 时回复 `0x05 0x00` |
| SOCKS5 UDP | IPv4 域名与 IPv6 字面量目标的 DNS 查询成功；回复使用 IP 字面量头 |
| SOCKS5 边界 | `FRAG != 0` 被丢弃；控制连接关闭后关联不再响应；关联释放后 fd 回到基线 |
| 快速连接 | 对不响应 TCP SYN 的目标，HTTP/SOCKS5 成功响应在约 0.1–0.5 ms 内返回；上游超时在 10 s 后记录 WARN |
| DNS 边界 | 代理解析新域名时，TUN 侧未见 53 端口报文；DoT 的 TCP 853 连接出现在未标记的物理路径上 |
| TUN DNS | 管理员把测试 DNS 地址路由到 TUN 后，原始 DNS 查询经 WARP 返回正确回答，未被改写 |
| TUN + 代理并行 | 原始 TUN 流量与代理请求可同时通过同一条 WARP 会话访问网络 |
| 断开会话 | 临时阻塞外层 UDP 443 后约 30 s 出现 QUIC idle timeout；解除后 supervisor 自动重建 CONNECT-IP 并恢复代理 |
| 会话恢复禁用 | 重连日志仅出现 `No cached session` / `Not resuming`，没有恢复握手路径 |
| 退出清理 | SIGTERM 后 TUN、私有规则/表路由消失，进程正常退出 |

## 吞吐与 CPU

默认设置下同一次会话中的代表性测量（单 vCPU）：

| 路径 | 吞吐 | `warp-rs` CPU / 50 MB | CPU/GB | CPU/Mbit |
|---|---:|---:|---:|---:|
| HTTP CONNECT → 50 MB 下载 | 140.0–160.1 Mbit/s | 1.32–1.33 s | 26.4–26.6 s | 3.30–3.33 ms |
| SOCKS5 CONNECT → 50 MB 下载 | 160.7 Mbit/s | 1.42 s | 28.4 s | 3.55 ms |
| 原始 TUN（管理员路由，无代理） | 150.6–167.7 Mbit/s | 1.25–1.39 s | 25.0–27.8 s | 3.12–3.48 ms |

- 多次运行的总范围约为下载 **140–178 Mbit/s**、`warp-rs` CPU **1.31–1.49 s/50 MB**、**26–30 s CPU/GB**；
  约合单 vCPU 的 50–67%。吞吐和 CPU/GB 随 WARP 对端与路径波动。
- 与原始 TUN 路径相比，代理层增加的 `warp-rs` CPU 成本约 1–2.5 s/GB；代理层不是主要瓶颈。
- 20 MiB 上传（HTTP CONNECT）：约 **81–87 Mbit/s**，`warp-rs` CPU 0.38–0.69 s，约 **18–33 s CPU/GB**。
  上传以小包 ACK 为主，因此单位字节 CPU 高于下载路径。
- 默认配置的周期统计中 `dropped out=0 in=0 bad_dgram=0`，会话保持 `connects=1 disconnects=0`（无故障窗口）。

### 优化机制

| 机制 | 作用 |
|---|---|
| QUIC DATAGRAM 直接承载 TUN IP 包 | 避免 HTTP/3 流封装、分帧与额外缓冲；丢包交给内层 TCP 重传 |
| TUN 入站 GSO 聚合 | 将同流连续 TCP 数据段合并为一个大 skb，一次 `write` 交给内核；100 MB 下载的 TUN RX packets 从数万降至约 5 千 |
| 出站 `readv(2)` | 将 10 字节 virtio 头读入栈缓冲，IP 包直接读入最终发送 buffer，省去一次拷贝 |
| `splice(2)` 中继 | 内核页引用在两个 TCP socket 间经 pipe 移动，避免用户态复制；回环微基准见下 |
| 有界通道与反压 | QUIC 读任务、TUN 写任务之间使用有界 `mpsc`；慢 TUN 反压 Quinn，内存不随突发无限增长 |
| QUIC 层 UDP GSO/GRO 与较大内核 socket 缓冲 | 降低系统调用与丢包，适配高带宽延迟积路径 |
| BBR / 快速连接 / Happy Eyeballs | 分别改善拥塞控制、代理交互时延和多地址目标的首连时间；错峰建连避免 SYN 放大 |

### splice 回环微基准

`cargo run --release --example relay_bench` 在本地回环以相同进程同时充当客户端与回显/读端，测量 256 MB 单向数据：

| 中继方式 | 吞吐 | CPU/GB |
|---|---:|---:|
| Tokio `copy_bidirectional`（用户态缓冲复制） | 约 742–781 MiB/s | 约 1.34–1.68 s/GB |
| `splice_bidirectional` | 约 779–871 MiB/s | 约 0.97–1.19 s/GB |

`splice` 在该微基准中降低约 20–30% 的 CPU/GB。该微基准不含 QUIC/TLS 开销；真实 WARP 路径还包含加密、
ACK、内核 TCP 与虚拟网卡成本。

## 内存与并发

- 空闲 RSS：约 **10–11 MiB**；经过请求后的常规 RSS：约 **13–14.2 MiB**；压力下的高水位 VmHWM 约 **16.5 MiB**。
- 在 1 vCPU 环境中线程数为 **2**（main + 1 个 Tokio worker）；连接、UDP 关联和 QUIC 辅助任务均为异步任务，
  结束或取消即释放。停止后闲态文件描述符为 13（监听/TUN/DoT/唤醒/标准描述符），压力中的 fd 峰值与并发活跃连接数一致，
  结束后回到 13。
- 一次 16-worker 混合轮次（300 普通 HTTP + 300 SOCKS5 CONNECT + 40 次 SOCKS5 UDP ASSOCIATE + 200 个畸形输入）：
  **全部成功**，压力前后 RSS 与 fd 不变，QUIC 无断线或应用层丢包。
- 48-worker 下独立轮次的 700 次普通 HTTP 请求与 700 次 SOCKS5 CONNECT 均成功（耗时约 2.6–2.7 s，含目标
  站点响应）；连接峰值 fd 约 150–250，结束后回到 13。
- 300 条 UDP 关联在 ≤8 worker 时全部成功；高并发一次提交数百条新 UDP 流（或连续多轮高速新建 TCP 连接）时，
  上游 WARP 可能在短时间内不再对部分新流回包/完成握手。表现分别为 UDP 读超时、以及快速连接成功响应后的
  `upstream connect timed out` 警告；此时本地 fd 与线程数不变、没有内存持续增长，稍后恢复。可重试新连接缓解。
- 快速连接将“代理可用”和“目标可达”解耦，压测日志中出现上述上游警告不代表隧道或本地代理失效。

## 复现

在运行 `warp-rs` 的 Linux 主机上（建议先使用 loopback 监听地址启动代理）：

```bash
cargo test --all-targets
cargo run --release --example relay_bench

# 完整协议快测（需要代理监听 127.0.0.1:1080）
python3 scripts/e2e_probe.py --proxy 127.0.0.1:1080

# 并发/资源观测
PID=$(pgrep -n warp-rs)
grep -E 'VmRSS|VmHWM|Threads' /proc/$PID/status
ls /proc/$PID/fd | wc -l
python3 scripts/stress_proxy.py --proxy 127.0.0.1:1080 \
  --http 300 --socks 300 --udp 40 --malformed 200 --workers 16
grep -E 'VmRSS|VmHWM|Threads' /proc/$PID/status
ls /proc/$PID/fd | wc -l

# 50 MB 下载及进程 CPU（ticks 转换为秒：除以 getconf CLK_TCK）
read U0 S0 <<<$(awk '{print $14,$15}' /proc/$PID/stat)
curl -sS --max-time 90 -x http://127.0.0.1:1080 -o /dev/null \
  -w 'http=%{http_code} bytes=%{size_download} time=%{time_total}s speed=%{speed_download}\n' \
  'https://speed.cloudflare.com/__down?bytes=50000000'
read U1 S1 <<<$(awk '{print $14,$15}' /proc/$PID/stat)
echo $((U1-U0)) $((S1-S0))
```

说明：`scripts/stress_proxy.py` 默认目标名称是 `example.com` 与 `one.one.one.one`（用于 DNS 查询），
会向它们发出真实请求；在公共网络或共享出口上应降低并发或使用自己的受控测试目标。不要对无认证监听端口
进行公网暴露；脚本仅用于本地可信环境的验证。
