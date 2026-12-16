//! Mixed HTTP/SOCKS5 proxy sharing one TCP listener and one WARP tunnel.
//!
//! Protocol selection is done by peeking the first byte:
//! * `0x05` -> SOCKS5 (RFC 1928/1929, no authentication, CONNECT + UDP ASSOCIATE)
//! * ASCII uppercase -> HTTP/1.x proxy (CONNECT, plain HTTP streaming)
//!
//! Destination hostnames are resolved only by [`DnsResolver`] (DoT + ECS) and
//! never sent to WARP. Egress uses the kernel TCP/IP stack via marked sockets
//! routed to the WARP TUN, avoiding a userspace TCP stack and its copies.

pub mod http;
pub mod relay;
mod socks5;
mod upstream;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tracing::{debug, info, warn};

use crate::dns::{DnsError, DnsResolver, parse_host_ip};
use crate::tunnel::TunnelState;
pub use upstream::Upstream;

pub struct ProxyContext {
    pub listen: SocketAddr,
    pub tunnel: Arc<TunnelState>,
    pub resolver: DnsResolver,
    pub upstream: Upstream,
    pub fast_connect: bool,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub use_splice: bool,
    pub connections: Arc<Semaphore>,
}

impl ProxyContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listen: SocketAddr,
        tunnel: Arc<TunnelState>,
        resolver: DnsResolver,
        upstream: Upstream,
        fast_connect: bool,
        connect_timeout: Duration,
        handshake_timeout: Duration,
        use_splice: bool,
        max_connections: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            listen,
            tunnel,
            resolver,
            upstream,
            fast_connect,
            connect_timeout,
            handshake_timeout,
            use_splice,
            connections: Arc::new(Semaphore::new(max_connections.max(1))),
        })
    }
}

#[derive(Debug)]
pub(crate) enum ProxyFailure {
    Dns(DnsError),
    Tunnel(String),
}

impl std::fmt::Display for ProxyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyFailure::Dns(err) => write!(f, "{err}"),
            ProxyFailure::Tunnel(err) => write!(f, "WARP tunnel unavailable: {err}"),
        }
    }
}

/// Resolve a target host through configured DoT while concurrently ensuring
/// the WARP tunnel (or its reconnecting supervisor) is ready. IP literals
/// bypass DNS but still require a ready tunnel.
pub(crate) async fn resolve_target_addrs(
    ctx: &ProxyContext,
    host: &str,
) -> Result<Vec<IpAddr>, ProxyFailure> {
    let ready = ctx.tunnel.wait_ready(ctx.connect_timeout);
    let resolved = async {
        if let Some(ip) = parse_host_ip(host) {
            Ok(vec![ip])
        } else {
            ctx.resolver
                .resolve(host)
                .await
                .map(|answer| answer.addresses.clone())
                .map_err(ProxyFailure::Dns)
        }
    };
    let (ready_result, resolved_result) = tokio::join!(ready, resolved);
    let addresses = resolved_result?;
    ready_result.map_err(|err| ProxyFailure::Tunnel(format!("{err:#}")))?;
    if addresses.is_empty() {
        return Err(ProxyFailure::Dns(DnsError::NoRecords(host.to_owned())));
    }
    Ok(addresses)
}

/// Convert an IPv4-mapped IPv6 address (as returned for a dual-stack listener)
/// to its canonical IPv4 form for bind/reply and client-IP comparisons.
pub(crate) fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

enum DetectedProtocol {
    Socks5,
    Http,
}

async fn detect_protocol(
    stream: &TcpStream,
    timeout: Duration,
) -> io::Result<Option<DetectedProtocol>> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(timeout, stream.peek(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy protocol sniff timed out"))??;
    if n == 0 {
        return Ok(None);
    }
    Ok(match first[0] {
        0x05 => Some(DetectedProtocol::Socks5),
        byte if byte.is_ascii_uppercase() => Some(DetectedProtocol::Http),
        _ => None,
    })
}

/// Bind the single mixed listener and serve until shutdown. HTTP and SOCKS5
/// share this exact port; per-association SOCKS5 UDP relays use ephemeral
/// ports advertised in the standard UDP ASSOCIATE reply.
pub async fn run_mixed(ctx: Arc<ProxyContext>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let listener = TcpListener::bind(ctx.listen)
        .await
        .with_context(|| format!("failed to bind mixed proxy listener on {}", ctx.listen))?;
    let local = listener.local_addr()?;
    info!("HTTP + SOCKS5 mixed proxy listening on {local}");

    loop {
        let permit = tokio::select! {
            permit = Arc::clone(&ctx.connections).acquire_owned() => {
                permit.context("proxy connection semaphore closed")?
            }
            _ = shutdown.changed() => break,
        };

        let accepted = tokio::select! {
            result = listener.accept() => result,
            _ = shutdown.changed() => break,
        };
        match accepted {
            Ok((stream, peer)) => {
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let peer = canonical_addr(peer);
                    if let Err(err) = serve_connection(stream, peer, Arc::clone(&ctx), permit).await
                    {
                        debug!("proxy connection from {peer} ended: {err:#}");
                    }
                });
            }
            Err(err) => {
                drop(permit);
                warn!("mixed proxy accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    info!("mixed proxy listener stopped");
    Ok(())
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<ProxyContext>,
    permit: OwnedSemaphorePermit,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let protocol = detect_protocol(&stream, ctx.handshake_timeout)
        .await
        .context("failed to read proxy protocol prefix")?;
    let Some(protocol) = protocol else {
        return Ok(());
    };
    match protocol {
        DetectedProtocol::Socks5 => socks5::serve(stream, peer, ctx, permit).await,
        DetectedProtocol::Http => http::serve(stream, peer, ctx, permit).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ipv4_mapped_addresses_are_canonicalized() {
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:8080".parse().unwrap();
        assert_eq!(
            canonical_addr(mapped),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );
        let v6: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        assert_eq!(canonical_addr(v6), v6);
        let v4: SocketAddr = "192.0.2.1:99".parse().unwrap();
        assert_eq!(canonical_addr(v4), v4);
        let _ = Ipv6Addr::LOCALHOST;
    }
}
