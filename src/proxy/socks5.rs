//! SOCKS5 server (RFC 1928) supporting only the no-authentication method
//! (RFC 1929 username/password is not implemented) and UDP ASSOCIATE.
//!
//! CONNECT uses "fast connect" by default: once DNS (DoT) and WARP readiness
//! are established, success is written before waiting for the upstream TCP
//! handshake. UDP ASSOCIATE returns a per-association relay socket; the
//! association ends when the TCP control connection closes, datagrams with a
//! nonzero FRAG field are dropped, and replies use an IP-literal header.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use super::upstream::{FastConnect, bind_marked_udp, connect_any};
use super::{ProxyContext, ProxyFailure, canonical_addr, resolve_target_addrs};

const VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_BIND: u8 = 0x02;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCESS: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl SocksTarget {
    fn port(&self) -> u16 {
        match self {
            SocksTarget::Ip(addr) => addr.port(),
            SocksTarget::Domain(_, port) => *port,
        }
    }
}

/// Serve one already-classified SOCKS5 TCP connection.
pub async fn serve(
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<ProxyContext>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let handshake_timeout = ctx.handshake_timeout;
    let request = tokio::time::timeout(handshake_timeout, async {
        let negotiated = negotiate(&mut stream).await?;
        if !negotiated {
            return Ok::<Option<(u8, SocksTarget)>, anyhow::Error>(None);
        }
        read_request_and_reject(&mut stream).await.map(Some)
    })
    .await;

    let request = match request {
        Err(_) => {
            debug!("SOCKS5 handshake from {peer} timed out");
            return Ok(());
        }
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(err)) => return Err(err),
    };
    let (command, target) = request;
    match command {
        CMD_CONNECT => serve_connect(stream, target, ctx).await,
        CMD_UDP_ASSOCIATE => serve_udp_associate(stream, peer, ctx).await,
        CMD_BIND => {
            let _ = write_reply(&mut stream, REP_COMMAND_NOT_SUPPORTED, None).await;
            Ok(())
        }
        _ => {
            let _ = write_reply(&mut stream, REP_COMMAND_NOT_SUPPORTED, None).await;
            Ok(())
        }
    }
}

/// Method negotiation. Returns `true` if no-auth was selected.
async fn negotiate(stream: &mut TcpStream) -> Result<bool> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .context("reading SOCKS5 greeting")?;
    if head[0] != VERSION {
        return Ok(false);
    }
    let count = head[1] as usize;
    if count == 0 {
        stream.write_all(&[VERSION, AUTH_NO_ACCEPTABLE]).await?;
        return Ok(false);
    }
    let mut methods = vec![0u8; count];
    stream
        .read_exact(&mut methods)
        .await
        .context("reading SOCKS5 methods")?;
    if methods.contains(&AUTH_NONE) {
        stream.write_all(&[VERSION, AUTH_NONE]).await?;
        Ok(true)
    } else {
        // Only AUTH_NONE is implemented; username/password (RFC 1929) is not.
        stream.write_all(&[VERSION, AUTH_NO_ACCEPTABLE]).await?;
        Ok(false)
    }
}

async fn read_request_and_reject(stream: &mut TcpStream) -> Result<(u8, SocksTarget)> {
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("reading SOCKS5 request header")?;
    let [version, command, reserved, atyp] = head;
    if version != VERSION || reserved != 0 {
        let _ = write_reply(stream, REP_GENERAL_FAILURE, None).await;
        anyhow::bail!("invalid SOCKS5 request header (version {version}, reserved {reserved})");
    }
    let target = match read_target(stream, atyp).await? {
        Some(target) => target,
        None => {
            let _ = write_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED, None).await;
            anyhow::bail!("unsupported SOCKS5 address type {atyp}");
        }
    };
    Ok((command, target))
}

async fn read_target(stream: &mut TcpStream, atyp: u8) -> io::Result<Option<SocksTarget>> {
    let target = match atyp {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            let port = read_port(stream).await?;
            SocksTarget::Ip(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(addr),
                port,
            )))
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            let port = read_port(stream).await?;
            SocksTarget::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr),
                port,
                0,
                0,
            )))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty SOCKS5 domain",
                ));
            }
            let mut raw = vec![0u8; len[0] as usize];
            stream.read_exact(&mut raw).await?;
            let host = String::from_utf8(raw).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 domain is not UTF-8/IDNA",
                )
            })?;
            let port = read_port(stream).await?;
            SocksTarget::Domain(host, port)
        }
        _ => return Ok(None),
    };
    Ok(Some(target))
}

async fn read_port(stream: &mut TcpStream) -> io::Result<u16> {
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(u16::from_be_bytes(port))
}

async fn write_reply(
    stream: &mut TcpStream,
    reply: u8,
    bind: Option<SocketAddr>,
) -> io::Result<()> {
    let mut buf = [0u8; 22];
    let bind = bind.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let used = match bind {
        SocketAddr::V4(v4) => {
            buf[..4].copy_from_slice(&[VERSION, reply, 0, ATYP_IPV4]);
            buf[4..8].copy_from_slice(&v4.ip().octets());
            buf[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        SocketAddr::V6(v6) => {
            buf[..4].copy_from_slice(&[VERSION, reply, 0, ATYP_IPV6]);
            buf[4..20].copy_from_slice(&v6.ip().octets());
            buf[20..22].copy_from_slice(&v6.port().to_be_bytes());
            22
        }
    };
    stream.write_all(&buf[..used]).await?;
    stream.flush().await
}

async fn serve_connect(
    mut stream: TcpStream,
    target: SocksTarget,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let port = target.port();
    let host = match &target {
        SocksTarget::Ip(addr) => addr.ip().to_string(),
        SocksTarget::Domain(host, _) => host.clone(),
    };
    let addresses = match resolve_target_addrs(&ctx, &host).await {
        Ok(addresses) => addresses,
        Err(err) => {
            debug!("SOCKS5 CONNECT {target:?} rejected: {err}");
            let _ = write_reply(&mut stream, reply_for_failure(&err), None).await;
            return Ok(());
        }
    };

    if ctx.fast_connect {
        // Start the SYN immediately, then write success without waiting for the
        // upstream handshake. Client bytes queue in the TCP receive buffer
        // while the destination/server completes its handshake.
        let pending = FastConnect::start(&ctx.upstream, &addresses, port);
        let bind = pending.local_addr();
        write_reply(&mut stream, REP_SUCCESS, bind).await?;
        let upstream = match pending.finish(ctx.connect_timeout).await {
            Ok(upstream) => upstream,
            Err(err) => {
                warn!("SOCKS5 fast CONNECT {host}:{port} failed after success reply: {err}");
                return Ok(());
            }
        };
        relay(stream, upstream, ctx.use_splice).await
    } else {
        let upstream = match connect_any(&ctx.upstream, &addresses, port, ctx.connect_timeout).await
        {
            Ok(upstream) => upstream,
            Err(err) => {
                debug!("SOCKS5 CONNECT {host}:{port} failed: {err}");
                let _ = write_reply(&mut stream, reply_for_connect_error(&err), None).await;
                return Ok(());
            }
        };
        let bind = upstream.local_addr().ok();
        write_reply(&mut stream, REP_SUCCESS, bind).await?;
        relay(stream, upstream, ctx.use_splice).await
    }
}

async fn relay(mut client: TcpStream, upstream: TcpStream, use_splice: bool) -> Result<()> {
    let _ = upstream.set_nodelay(true);
    if use_splice {
        super::relay::splice_bidirectional(&client, &upstream)
            .await
            .context("SOCKS5 splice relay failed")?;
    } else {
        let mut upstream = upstream;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
    Ok(())
}

fn reply_for_failure(err: &ProxyFailure) -> u8 {
    match err {
        ProxyFailure::Dns(_) => REP_HOST_UNREACHABLE,
        ProxyFailure::Tunnel(_) => REP_NETWORK_UNREACHABLE,
    }
}

fn reply_for_connect_error(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        io::ErrorKind::PermissionDenied => 0x02,
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::AddrNotAvailable => {
            REP_NETWORK_UNREACHABLE
        }
        io::ErrorKind::TimedOut => REP_HOST_UNREACHABLE,
        _ => match err.raw_os_error() {
            Some(libc::ECONNREFUSED) => REP_CONNECTION_REFUSED,
            Some(libc::ENETUNREACH) => REP_NETWORK_UNREACHABLE,
            Some(libc::EHOSTUNREACH | libc::ETIMEDOUT) => REP_HOST_UNREACHABLE,
            Some(libc::EACCES | libc::EPERM) => 0x02,
            _ => REP_GENERAL_FAILURE,
        },
    }
}

struct AbortTasks(Vec<JoinHandle<()>>);
impl Drop for AbortTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn serve_udp_associate(
    mut control: TcpStream,
    peer: SocketAddr,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let local = canonical_addr(control.local_addr().context("SOCKS5 local address")?);
    // Bind to the same local IP the TCP client reached us on and use the
    // standard per-association ephemeral port in the BND fields.
    let relay = match UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await {
        Ok(socket) => Arc::new(socket),
        Err(err) => {
            warn!("failed to bind SOCKS5 UDP relay: {err}");
            let _ = write_reply(&mut control, REP_GENERAL_FAILURE, None).await;
            return Ok(());
        }
    };
    let upstream4 = match bind_marked_udp(&ctx.upstream, false) {
        Ok(socket) => Arc::new(socket),
        Err(err) => {
            warn!("failed to bind IPv4 upstream UDP socket: {err}");
            let _ = write_reply(&mut control, REP_GENERAL_FAILURE, None).await;
            return Ok(());
        }
    };
    let upstream6 = match bind_marked_udp(&ctx.upstream, true) {
        Ok(socket) => Some(Arc::new(socket)),
        Err(err) => {
            warn!("IPv6 upstream UDP socket unavailable: {err}");
            None
        }
    };
    // Fast availability: do not report success until the WARP session is usable
    // and all egress sockets needed for this association have been allocated.
    if let Err(err) = ctx.tunnel.wait_ready(ctx.connect_timeout).await {
        debug!("UDP ASSOCIATE rejected (tunnel unavailable): {err:#}");
        let _ = write_reply(&mut control, REP_NETWORK_UNREACHABLE, None).await;
        return Ok(());
    }
    let relay_addr = canonical_addr(relay.local_addr()?);
    write_reply(&mut control, REP_SUCCESS, Some(relay_addr)).await?;

    let client_udp: Arc<RwLock<Option<SocketAddr>>> = Arc::new(RwLock::new(None));
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(udp_reply_loop(
        Arc::clone(&upstream4),
        Arc::clone(&relay),
        Arc::clone(&client_udp),
    )));
    if let Some(upstream6) = &upstream6 {
        tasks.push(tokio::spawn(udp_reply_loop(
            Arc::clone(upstream6),
            Arc::clone(&relay),
            Arc::clone(&client_udp),
        )));
    }
    let _abort_guard = AbortTasks(tasks);

    let mut control_buf = [0u8; 1024];
    let mut recv_buf = vec![0u8; 65_535];
    loop {
        tokio::select! {
            read = control.read(&mut control_buf) => {
                match read {
                    Ok(0) => {
                        debug!("SOCKS5 UDP ASSOCIATE control connection from {peer} closed");
                        break;
                    }
                    Ok(_) => {
                        // RFC 1928: data on the TCP control connection is discarded.
                    }
                    Err(err) => {
                        debug!("SOCKS5 UDP control read error: {err}");
                        break;
                    }
                }
            }
            recv = relay.recv_from(&mut recv_buf) => {
                let (n, source) = match recv {
                    Ok(v) => v,
                    Err(err) => {
                        debug!("SOCKS5 UDP relay receive error: {err}");
                        break;
                    }
                };
                if canonical_addr(source).ip() != peer.ip() {
                    continue;
                }
                let Some((target, data_offset)) = parse_udp_request(&recv_buf[..n]) else {
                    debug!("SOCKS5 UDP relay from {source}: dropped malformed/FRAG!=0 datagram");
                    continue;
                };
                debug!("SOCKS5 UDP relay from {source}: valid request {target:?}");
                let Some(destination) = resolve_udp_target(&ctx, target).await else {
                    continue;
                };
                let payload = &recv_buf[data_offset..n];
                let socket = if destination.is_ipv4() {
                    &upstream4
                } else if let Some(socket6) = &upstream6 {
                    socket6
                } else {
                    debug!("dropping IPv6 UDP datagram: no IPv6 upstream socket");
                    continue;
                };
                // The association has now been confirmed by a valid datagram.
                *client_udp.write().unwrap_or_else(|e| e.into_inner()) = Some(source);
                match socket.send_to(payload, destination).await {
                    Ok(sent) => {
                        debug!("SOCKS5 UDP upstream sent {sent} bytes to {destination} for client {source}")
                    }
                    Err(err) => {
                        debug!("SOCKS5 UDP upstream send to {destination} failed: {err}");
                    }
                }
            }
        }
    }
    Ok(())
}

/// SOCKS5 UDP request header parser returning a borrowed hostname (no per-packet
/// allocation) and the payload offset. Returns `None` for malformed packets or
/// any nonzero FRAG value, which RFC 1928 requires dropping when fragmentation
/// is not supported.
fn parse_udp_request(datagram: &[u8]) -> Option<(UdpTarget<'_>, usize)> {
    if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 {
        return None;
    }
    if datagram[2] != 0 {
        // FRAG != 0: drop rather than trying to reassemble.
        return None;
    }
    let atyp = datagram[3];
    let data = &datagram[4..];
    match atyp {
        ATYP_IPV4 => {
            if data.len() < 6 {
                return None;
            }
            let ip = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
            let port = u16::from_be_bytes([data[4], data[5]]);
            Some((
                UdpTarget::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                10,
            ))
        }
        ATYP_IPV6 => {
            if data.len() < 18 {
                return None;
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&data[..16]);
            let port = u16::from_be_bytes([data[16], data[17]]);
            Some((
                UdpTarget::Ip(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(raw),
                    port,
                    0,
                    0,
                ))),
                22,
            ))
        }
        ATYP_DOMAIN => {
            if data.is_empty() {
                return None;
            }
            let len = data[0] as usize;
            if len == 0 || data.len() < 1 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&data[1..1 + len]).ok()?;
            let port = u16::from_be_bytes([data[1 + len], data[2 + len]]);
            Some((UdpTarget::Domain(host, port), 4 + 1 + len + 2))
        }
        _ => None,
    }
}

#[derive(Debug)]
enum UdpTarget<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

async fn resolve_udp_target(ctx: &ProxyContext, target: UdpTarget<'_>) -> Option<SocketAddr> {
    match target {
        UdpTarget::Ip(addr) => Some(addr),
        UdpTarget::Domain(host, port) => match ctx.resolver.resolve(host).await {
            Ok(answer) => answer
                .addresses
                .first()
                .copied()
                .map(|ip| SocketAddr::new(ip, port)),
            Err(err) => {
                debug!("SOCKS5 UDP destination {host}:{port} did not resolve: {err}");
                None
            }
        },
    }
}

async fn udp_reply_loop(
    upstream: Arc<UdpSocket>,
    relay: Arc<UdpSocket>,
    client_udp: Arc<RwLock<Option<SocketAddr>>>,
) {
    // Header room: max SOCKS5 UDP reply header is 3 + 1 + 16 + 2 = 22 bytes.
    let mut buf = vec![0u8; 22 + 65_535];
    loop {
        let (n, source) = match upstream.recv_from(&mut buf[22..]).await {
            Ok(v) => v,
            Err(err) => {
                debug!("SOCKS5 UDP upstream receive error: {err}");
                break;
            }
        };
        let Some(dst) = *client_udp.read().unwrap_or_else(|e| e.into_inner()) else {
            debug!("SOCKS5 UDP reply from {source} ({n} bytes) has no client endpoint yet");
            continue;
        };
        let (header, header_len) = encode_udp_reply_header(source);
        let start = 22 - header_len;
        buf[start..22].copy_from_slice(&header[..header_len]);
        debug!("SOCKS5 UDP reply from {source} ({n} bytes) -> client UDP {dst}");
        if let Err(err) = relay.send_to(&buf[start..22 + n], dst).await {
            debug!("SOCKS5 UDP reply to {dst} failed: {err}");
        }
    }
}

fn encode_udp_reply_header(source: SocketAddr) -> ([u8; 22], usize) {
    let mut header = [0u8; 22];
    match source {
        SocketAddr::V4(v4) => {
            header[..4].copy_from_slice(&[0, 0, 0, ATYP_IPV4]);
            header[4..8].copy_from_slice(&v4.ip().octets());
            header[8..10].copy_from_slice(&v4.port().to_be_bytes());
            (header, 10)
        }
        SocketAddr::V6(v6) => {
            header[..4].copy_from_slice(&[0, 0, 0, ATYP_IPV6]);
            header[4..20].copy_from_slice(&v6.ip().octets());
            header[20..22].copy_from_slice(&v6.port().to_be_bytes());
            (header, 22)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_encodes_both_families() {
        let v4: SocketAddr = "1.2.3.4:53".parse().unwrap();
        let (buf, len) = encode_udp_reply_header(v4);
        assert_eq!(len, 10);
        assert_eq!(&buf[..10], &[0, 0, 0, 1, 1, 2, 3, 4, 0, 53]);
        let v6: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
        let (buf, len) = encode_udp_reply_header(v6);
        assert_eq!(len, 22);
        assert_eq!(&buf[..4], &[0, 0, 0, 4]);
        assert_eq!(&buf[20..22], &5353u16.to_be_bytes());
    }

    #[test]
    fn udp_parser_handles_domains_and_ip() {
        let mut p = vec![0, 0, 0, 3, 11];
        p.extend_from_slice(b"example.com");
        p.extend_from_slice(&443u16.to_be_bytes());
        p.extend_from_slice(b"hello");
        let (target, offset) = parse_udp_request(&p).unwrap();
        assert!(matches!(target, UdpTarget::Domain("example.com", 443)));
        assert_eq!(&p[offset..], b"hello");

        let p4 = [0, 0, 0, 1, 93, 184, 216, 34, 0, 80, 1, 2, 3];
        let (target, offset) = parse_udp_request(&p4).unwrap();
        assert!(
            matches!(target, UdpTarget::Ip(addr) if addr == "93.184.216.34:80".parse().unwrap())
        );
        assert_eq!(&p4[offset..], &[1, 2, 3]);
    }

    #[test]
    fn nonzero_frag_and_bad_rsv_are_dropped() {
        let base = [0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 9];
        assert!(parse_udp_request(&base).is_some());
        let mut frag = base;
        frag[2] = 1;
        assert!(parse_udp_request(&frag).is_none());
        let mut rsv = base;
        rsv[0] = 1;
        assert!(parse_udp_request(&rsv).is_none());
        assert!(parse_udp_request(&[0, 0, 0, 4, 1]).is_none());
    }

    #[test]
    fn connect_errors_map_to_rfc_reply_codes() {
        assert_eq!(
            reply_for_connect_error(&io::Error::new(io::ErrorKind::ConnectionRefused, "")),
            REP_CONNECTION_REFUSED
        );
        assert_eq!(
            reply_for_connect_error(&io::Error::new(io::ErrorKind::TimedOut, "")),
            REP_HOST_UNREACHABLE
        );
        assert_eq!(
            reply_for_connect_error(&io::Error::from_raw_os_error(libc::ENETUNREACH)),
            REP_NETWORK_UNREACHABLE
        );
    }
}
