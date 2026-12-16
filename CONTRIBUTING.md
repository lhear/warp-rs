# Contributing

欢迎提交缺陷报告、改进建议和补丁。参与前请先搜索已有 issue，避免重复；安全相关问题请按
[SECURITY.md](SECURITY.md) 私下报告。

## 开发环境

- Linux，Rust 1.85+，C 编译器与 pkg-config/cmake 等 `aws-lc-sys` 所需工具。
- 需要能够运行 `iproute2`、创建 TUN 的主机用于端到端测试；单元测试不要求 root。

```bash
cargo build --locked
cargo test --locked --all-targets
cargo fmt --all -- --check
```

如果本地工具链缺少 `rustfmt`：`rustup component add rustfmt`。

## 代码约定

- 保持模块边界：控制面（注册）、会话/隧道、TUN、DNS 和代理各自独立；不要把目标域名交给系统解析器或 WARP DNS。
- 不破坏网络隔离不变量：程序自身不写主路由表、系统 DNS 或全局防火墙；代理出口仅通过带 `SO_MARK`
  的私有表路由。改动路由或 TUN 生命周期时需同步更新相关测试与文档。
- 不改变已验证的协议语义：IPv4 ECS 压缩为 `/24`；MASQUE 禁用 TLS 会话恢复/0-RTT 与主动迁移；
  SOCKS5 无认证且不转发 `FRAG != 0`；快速连接在 WARP 就绪后先回复成功。
- 所有用户输入路径、队列和缓存都必须有界；新增长生命周期任务需要有明确的取消/释放路径。
- 性能相关改动请附带前后测量方法与环境，避免仅测理想回环或未验证的吞吐数字。
- 注释解释“为什么”与不变量，保持简短；提交的文档和示例只能使用 RFC 文档地址、TEST-NET/文档域名等公开占位符，
  不得包含真实主机、私有网络、凭据或生产拓扑。

## 修改依赖与 vendor 补丁

- `Cargo.lock` 必须随依赖变更提交；运行 `cargo build --locked` 检查可复现性。
- `vendor/h3` 只保留 Cloudflare `cf-connect-ip` 扩展协议最小补丁；`vendor/quinn-proto` 只保留客户端
  `disable_active_migration` 等必要补丁。升级 vendor 代码时请记录上游版本与补丁位置，并在此目录说明变更。
- 不要为测试或临时排查引入大规模 vendoring；优先提交小型、可审查的补丁。

## 测试与示例

- 单元测试：`cargo test --locked --all-targets`。
- 协议冒烟：`python3 scripts/e2e_probe.py --proxy 127.0.0.1:1080`（Python 标准库，需先启动代理）。
- 并发/资源观测：`python3 scripts/stress_proxy.py --proxy 127.0.0.1:1080 --http 300 --socks 300 --udp 40 --malformed 200 --workers 16`。
  仅在可信环境运行；不要据此向第三方测试目标发送高于正常水平的流量。
- 微基准：`cargo run --release --example relay_bench`。

## 提交补丁

- 一个 pull request 聚焦一个主题，附问题背景、行为变化和验证结果。
- 涉及 CLI、配置或网络行为的改动需更新 `README.md` 或 `docs/architecture.md`。
- 不提交 `target/`、`dist/`、构建日志、注册配置或私钥文件。
- 使用项目已有的 Rust 风格和英文标识符；注释与文档使用清晰、简洁的中文或英文即可，同一文件保持一致。
