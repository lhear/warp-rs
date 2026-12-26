#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use warp_rs::api::{RegisterOptions, register_and_save};
use warp_rs::config::WarpConfig;
use warp_rs::dns::{DnsResolver, EcsSubnet};
use warp_rs::dot::{DotClient, parse_dot_server};
use warp_rs::proxy::{ProxyContext, Upstream, run_mixed};
use warp_rs::tun::{POLICY_MARK, TunDevice};
use warp_rs::tunnel::{Stats, StatsSnapshot, TunnelState, TunnelSupervisor};
use warp_rs::warp::{CongestionControl, DEFAULT_SNI, WarpConnectOptions, WarpConnector};

#[derive(Parser)]
#[command(
    name = "warp-rs",
    version,
    about = "Cloudflare WARP MASQUE tunnel + isolated TUN + mixed HTTP/SOCKS5 proxy"
)]
struct Cli {
    /// Path to the private WARP registration JSON
    #[arg(short = 'c', long, default_value = "config.json", global = true)]
    config: PathBuf,

    /// Log filter: error, warn, info, debug, trace (RUST_LOG overrides)
    #[arg(long, default_value = "info", global = true)]
    log_level: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a new WARP account and enroll a MASQUE identity
    Register(RegisterArgs),
    /// Run the WARP TUN (and optionally the mixed HTTP/SOCKS5 proxy)
    Run(RunArgs),
}

#[derive(Args, Debug, Clone)]
struct RegisterArgs {
    /// Accept Cloudflare's Terms of Service (required)
    #[arg(long)]
    accept_tos: bool,
    /// Overwrite an existing config file
    #[arg(long)]
    force: bool,
    /// Optional device name
    #[arg(long)]
    name: Option<String>,
    /// Optional Zero Trust JWT assertion
    #[arg(long)]
    jwt: Option<String>,
    /// Cloudflare client model string
    #[arg(long, default_value = "PC")]
    model: String,
    /// Cloudflare locale
    #[arg(long, default_value = "en_US")]
    locale: String,
}

#[derive(Args, Debug, Clone)]
struct RunArgs {
    /// TUN interface name (choose a different name if warp0 already exists)
    #[arg(long, default_value = "warp0")]
    interface: String,
    /// TUN MTU. 1400 fits WARP DATAGRAMs; lower if the outer path MTU is constrained
    #[arg(long, default_value_t = 1400)]
    mtu: usize,
    /// Disable IFF_VNET_HDR and GSO TCP receive batching (compatibility fallback)
    #[arg(long)]
    no_tun_gso: bool,
    /// Use endpoint_v6 instead of endpoint_v4 from the config
    #[arg(long)]
    warp_ipv6: bool,
    /// WARP MASQUE UDP port
    #[arg(long, default_value_t = 443)]
    warp_port: u16,
    /// TLS SNI / certificate hostname for the MASQUE edge
    #[arg(long, default_value = DEFAULT_SNI)]
    sni: String,
    /// Local IP for the outer QUIC UDP socket (must match endpoint family)
    #[arg(long)]
    warp_bind: Option<std::net::IpAddr>,
    /// Initial QUIC path MTU (0 = library default 1200)
    #[arg(long, default_value_t = 0)]
    initial_mtu: u16,
    /// QUIC congestion controller
    #[arg(long, value_enum, default_value_t = CongestionArg::Bbr)]
    congestion: CongestionArg,
    /// Application heartbeat and QUIC keepalive interval in seconds
    #[arg(long, default_value_t = 10)]
    keepalive_secs: u64,
    /// Timeout for WARP connect and proxy tunnel readiness in seconds
    #[arg(long, default_value_t = 10)]
    connect_timeout_secs: u64,
    /// Header/SOCKS5 handshake timeout in seconds
    #[arg(long, default_value_t = 10)]
    handshake_timeout_secs: u64,

    /// Enable the mixed HTTP + SOCKS5 proxy on this TCP address, e.g. 127.0.0.1:1080
    #[arg(long, value_name = "IP:PORT")]
    mixed: Option<SocketAddr>,
    /// DoT resolver IP literal with optional port (default port 853), e.g. 8.8.8.8:853
    #[arg(long, requires = "mixed")]
    dns_tls: Option<String>,
    /// DNS name used for DoT TLS SNI and certificate verification, e.g. dns.google
    #[arg(long, requires = "mixed")]
    dns_tls_name: Option<String>,
    /// EDNS Client Subnet in [IP or CIDR] form; IPv4 is always masked/sent as /24
    #[arg(long)]
    ecs: Option<String>,
    /// Disable AAAA queries, IPv6 preference and IPv6 domain resolution
    /// (IPv6 literal targets can still be dialed)
    #[arg(long)]
    no_ipv6: bool,
    /// Wait for the destination TCP handshake before reporting CONNECT success
    #[arg(long)]
    no_fast_connect: bool,
    /// Relay CONNECT tunnels with buffered read/write copies instead of splice(2)
    #[arg(long)]
    no_splice: bool,
    /// DoT query timeout in seconds
    #[arg(long, default_value_t = 3)]
    dns_timeout_secs: u64,
    /// Maximum cached DNS hostname entries
    #[arg(long, default_value_t = 8192)]
    dns_cache_entries: u64,
    /// Maximum simultaneously admitted HTTP/SOCKS5 connections
    #[arg(long, default_value_t = 4096)]
    max_connections: usize,
    /// Periodic statistics log interval in seconds (0 disables)
    #[arg(long, default_value_t = 10)]
    stats_interval_secs: u64,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CongestionArg {
    Bbr,
    Cubic,
}

fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("warp_rs={level},{level}")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .try_init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(&cli.log_level);
    match cli.command {
        Command::Register(args) => cmd_register(args, cli.config).await,
        Command::Run(args) => cmd_run(args, cli.config).await,
    }
}

async fn cmd_register(args: RegisterArgs, config_path: PathBuf) -> Result<()> {
    let options = RegisterOptions {
        model: args.model,
        locale: args.locale,
        jwt: args.jwt,
        name: args.name,
        accept_tos: args.accept_tos,
        force: args.force,
    };
    let cfg = register_and_save(&options, &config_path).await?;
    println!(
        "WARP device registered and saved to {} (IPv4 {}, IPv6 {})",
        config_path.display(),
        cfg.ipv4,
        cfg.ipv6
    );
    Ok(())
}

async fn cmd_run(args: RunArgs, config_path: PathBuf) -> Result<()> {
    let config = WarpConfig::load(&config_path)?;

    let connect_timeout = Duration::from_secs(args.connect_timeout_secs.max(1));
    let handshake_timeout = Duration::from_secs(args.handshake_timeout_secs.max(1));
    let warp_options = WarpConnectOptions {
        prefer_endpoint_v6: args.warp_ipv6,
        port: args.warp_port,
        sni: args.sni.clone(),
        bind_ip: args.warp_bind,
        connect_timeout,
        keepalive: Duration::from_secs(args.keepalive_secs.max(1)),
        initial_mtu: args.initial_mtu,
        congestion: match args.congestion {
            CongestionArg::Bbr => CongestionControl::Bbr,
            CongestionArg::Cubic => CongestionControl::Cubic,
        },
        datagram_buffer_bytes: 8 * 1024 * 1024,
    };
    let connector = Arc::new(WarpConnector::new(&config, warp_options)?);
    info!(
        "WARP endpoint {} (TUN {})",
        connector.endpoint_addr(),
        args.interface
    );

    // Validate and build everything for the proxy before touching kernel
    // networking, so a bad flag cannot leave a half-configured TUN behind.
    let proxy_plan = if let Some(listen) = args.mixed {
        let dns_raw = args
            .dns_tls
            .as_deref()
            .context("--mixed requires --dns-tls <IP[:PORT]>")?;
        let dns_name = args
            .dns_tls_name
            .as_deref()
            .context("--mixed requires --dns-tls-name <TLS-NAME>")?;
        let server = parse_dot_server(dns_raw)?;
        let dns_timeout = Duration::from_secs(args.dns_timeout_secs.max(1));
        let dot = DotClient::public(server, dns_name, dns_timeout)
            .context("failed to initialize DNS-over-TLS client")?;
        let ecs = args
            .ecs
            .as_deref()
            .map(EcsSubnet::parse)
            .transpose()
            .context("invalid --ecs subnet")?;
        if let Some(subnet) = ecs {
            info!("ECS subnet normalized: {subnet}");
        }
        let resolver = DnsResolver::new(dot, ecs, !args.no_ipv6, args.dns_cache_entries);
        info!(
            "DoT resolver {} as {} (AAAA queries {}, ECS {})",
            server,
            dns_name,
            if args.no_ipv6 { "off" } else { "on" },
            ecs.map(|e| e.to_string())
                .unwrap_or_else(|| "disabled".into())
        );
        Some((listen, resolver))
    } else {
        if args.ecs.is_some() || args.dns_tls.is_some() || args.dns_tls_name.is_some() {
            warn!("DNS/ECS options are only used together with --mixed; ignoring them");
        }
        None
    };

    let tun = Arc::new(TunDevice::create(
        &args.interface,
        args.mtu,
        config.ipv4,
        config.ipv6,
        proxy_plan.is_some(),
        !args.no_tun_gso,
    )?);
    info!(
        "TUN {} up with mtu {} (virtio GSO writes {}) and WARP addresses {}/32, {}/128; no default route or DNS changed{}",
        tun.name(),
        tun.mtu(),
        if args.no_tun_gso {
            "disabled"
        } else {
            "enabled"
        },
        config.ipv4,
        config.ipv6,
        if proxy_plan.is_some() {
            " (private fwmark table installed for proxy sockets only)"
        } else {
            ""
        }
    );

    let stats = Stats::new();
    let tunnel_state = TunnelState::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();

    let supervisor = TunnelSupervisor::new(
        Arc::clone(&connector),
        Arc::clone(&tun),
        Arc::clone(&tunnel_state),
        Arc::clone(&stats),
    );
    tasks.spawn(supervisor.run(shutdown_rx.clone()));

    if let Some((listen, resolver)) = proxy_plan {
        let upstream = Upstream {
            mark: POLICY_MARK,
            ipv4: config.ipv4,
            ipv6: config.ipv6,
        };
        let ctx = ProxyContext::new(
            listen,
            Arc::clone(&tunnel_state),
            resolver,
            upstream,
            !args.no_fast_connect,
            connect_timeout,
            handshake_timeout,
            !args.no_splice,
            args.max_connections,
        );
        info!(
            "mixed proxy enabled: fast_connect={}, connect_timeout={:?}, max_connections={}",
            !args.no_fast_connect, connect_timeout, args.max_connections
        );
        let proxy_shutdown = shutdown_rx.clone();
        tasks.spawn(async move {
            if let Err(err) = run_mixed(ctx, proxy_shutdown).await {
                error!("mixed proxy stopped: {err:#}");
            }
        });
    }

    if args.stats_interval_secs > 0 {
        let stats = Arc::clone(&stats);
        let mut stats_shutdown = shutdown_rx.clone();
        let interval_secs = args.stats_interval_secs.max(1);
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            let mut previous = stats.snapshot();
            let mut previous_at = Instant::now();
            let mut previous_cpu = read_proc_cpu_time();
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now = stats.snapshot();
                        let current_cpu = read_proc_cpu_time();
                        let (user_ticks, sys_ticks) = match (previous_cpu, current_cpu) {
                            (Some((pu, ps)), Some((cu, cs))) => (
                                cu.saturating_sub(pu),
                                cs.saturating_sub(ps),
                            ),
                            _ => (0, 0),
                        };
                        log_stats(&now, &previous, previous_at.elapsed(), user_ticks, sys_ticks);
                        previous = now;
                        previous_at = Instant::now();
                        previous_cpu = current_cpu;
                    }
                    _ = stats_shutdown.changed() => break,
                }
            }
        });
    }

    let reason = tokio::select! {
        signal = shutdown_signal() => signal?,
        finished = tasks.join_next() => {
            match finished {
                Some(Ok(())) => "background task exited".to_owned(),
                Some(Err(err)) => format!("background task failed: {err}"),
                None => "no background tasks".to_owned(),
            }
        }
    };
    warn!("shutting down ({reason})");
    shutdown_tx.send_replace(true);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while !tasks.is_empty() {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(Ok(()))) => {}
            Ok(Some(Err(err))) if err.is_cancelled() => {}
            Ok(Some(Err(err))) => warn!("task join error during shutdown: {err}"),
            Ok(None) => break,
            Err(_) => {
                warn!("shutdown deadline reached; aborting remaining tasks");
                tasks.abort_all();
                break;
            }
        }
    }
    // Explicitly drop all TUN users before process exit: PolicyRoutes removes
    // only its own rules/table, then closing the fd deletes the TUN interface.
    drop(tunnel_state);
    drop(connector);
    drop(tun);
    info!("clean shutdown complete");
    Ok(())
}

fn read_proc_cpu_time() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // After comm/state, utime and stime are original fields 14 and 15, i.e.
    // indices 11 and 12 once state is at index 0.
    let utime = fields.get(11)?.parse().ok()?;
    let stime = fields.get(12)?.parse().ok()?;
    Some((utime, stime))
}

fn log_stats(
    now: &StatsSnapshot,
    previous: &StatsSnapshot,
    elapsed: Duration,
    user_ticks: u64,
    sys_ticks: u64,
) {
    let dt = elapsed.as_secs_f64().max(0.001);
    let tx_p = now.tx_packets.saturating_sub(previous.tx_packets) as f64 / dt;
    let rx_p = now.rx_packets.saturating_sub(previous.rx_packets) as f64 / dt;
    let tx_mbit = now.tx_bytes.saturating_sub(previous.tx_bytes) as f64 * 8.0 / dt / 1_000_000.0;
    let rx_mbit = now.rx_bytes.saturating_sub(previous.rx_bytes) as f64 * 8.0 / dt / 1_000_000.0;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let user_s = user_ticks as f64 / hz;
    let sys_s = sys_ticks as f64 / hz;
    let cpu_total_pct = (user_s + sys_s) / dt * 100.0;
    let total_mbit = (tx_mbit + rx_mbit).max(0.001);
    let cpu_ms_per_mbps = (user_s + sys_s) * 1000.0 / (total_mbit * dt);
    info!(
        target: "stats",
        "tx {:.1} Mbit/s ({:.0} pkt/s) | rx {:.1} Mbit/s ({:.0} pkt/s) | tx_total {} B rx_total {} B | cpu {:.1}% (user {:.1}%, sys {:.1}%, {:.2} ms/Mbps) | dropped out={} in={} bad_dgram={} | connects={} disconnects={}",
        tx_mbit, tx_p, rx_mbit, rx_p, now.tx_bytes, now.rx_bytes,
        cpu_total_pct, user_s / dt * 100.0, sys_s / dt * 100.0, cpu_ms_per_mbps,
        now.dropped_out, now.dropped_in, now.bad_datagrams, now.connects, now.disconnects
    );
}

async fn shutdown_signal() -> Result<String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
        let mut sigint = signal(SignalKind::interrupt()).context("install SIGINT handler")?;
        tokio::select! {
            _ = sigterm.recv() => Ok("SIGTERM".to_owned()),
            _ = sigint.recv() => Ok("SIGINT".to_owned()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.context("wait for Ctrl-C")?;
        Ok("Ctrl-C".to_owned())
    }
}
