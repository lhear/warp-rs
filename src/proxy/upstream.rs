//! Sockets that egress through the WARP TUN using this process's SO_MARK.
//!
//! No route in the main table is changed. Each socket is bound to the WARP
//! interface's own assigned source address and marked so Linux consults the
//! dedicated fwmark table installed by `tun.rs`.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};

/// Immutable upstream identity used to create egress sockets.
#[derive(Debug, Clone, Copy)]
pub struct Upstream {
    pub mark: u32,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

impl Upstream {
    fn source_addr(&self, target: &SocketAddr) -> SocketAddr {
        match target {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(self.ipv4), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(self.ipv6), 0),
        }
    }
}

/// A non-blocking connect already in flight.
pub struct PendingTcp {
    stream: TcpStream,
    local_addr: Option<SocketAddr>,
}

impl PendingTcp {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Wait for the handshake started by [`start_connect`] to finish.
    pub async fn finish(self, timeout: Duration) -> io::Result<TcpStream> {
        tokio::time::timeout(timeout, self.stream.writable())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out"))??;
        if let Some(err) = self.stream.take_error()? {
            return Err(err);
        }
        Ok(self.stream)
    }
}

/// Create a TCP socket, apply SO_MARK, bind the WARP source address, and call
/// non-blocking connect. The TCP handshake begins immediately; callers may
/// respond to the proxy client before awaiting [`PendingTcp::finish`].
pub fn start_connect(upstream: &Upstream, target: SocketAddr) -> io::Result<PendingTcp> {
    let domain = if target.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_mark(upstream.mark)?;
    socket.set_nonblocking(true)?;
    let source = upstream.source_addr(&target);
    socket.bind(&source.into())?;
    match socket.connect(&target.into()) {
        Ok(()) => {}
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(err) => return Err(err),
    }
    let local_addr = socket.local_addr().ok().and_then(|a| a.as_socket());
    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;
    Ok(PendingTcp { stream, local_addr })
}

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

async fn attempt(upstream: Upstream, ip: IpAddr, port: u16) -> io::Result<TcpStream> {
    let pending = start_connect(&upstream, SocketAddr::new(ip, port))?;
    pending.finish(Duration::from_secs(3600)).await
}

/// RFC 8305-style staggered connection attempts. The first attempt has already
/// been started (if any); additional address families/records are launched one
/// at a time every 250 ms, or immediately when the current attempt fails.
/// This preserves Happy Eyeballs latency without emitting a SYN to every
/// resolved address at once (which would amplify load through WARP).
async fn race_connections(
    upstream: Upstream,
    first: Option<PendingTcp>,
    remaining: Vec<IpAddr>,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    if first.is_none() && remaining.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no destination addresses",
        ));
    }
    let race = async move {
        let mut tasks: FuturesUnordered<ConnectFuture> = FuturesUnordered::new();
        if let Some(first) = first {
            tasks.push(Box::pin(async move {
                first.finish(Duration::from_secs(3600)).await
            }));
        }
        let mut next_index = 0usize;
        let mut last_error = None;
        let mut next_launch = if remaining.is_empty() {
            None
        } else if tasks.is_empty() {
            Some(tokio::time::Instant::now())
        } else {
            Some(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY)
        };
        loop {
            if tasks.is_empty() && next_index >= remaining.len() {
                return Err(last_error
                    .unwrap_or_else(|| io::Error::other("all destination addresses failed")));
            }
            let launch_now = next_launch;
            let launch_timer = async {
                match launch_now {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(launch_timer);
            tokio::select! {
                result = tasks.next(), if !tasks.is_empty() => {
                    match result {
                        Some(Ok(stream)) => return Ok(stream),
                        Some(Err(err)) => {
                            last_error = Some(err);
                            if tasks.is_empty() && next_index < remaining.len() {
                                next_launch = Some(tokio::time::Instant::now());
                            }
                        }
                        None => {}
                    }
                }
                _ = &mut launch_timer, if next_launch.is_some() && next_index < remaining.len() => {
                    let ip = remaining[next_index];
                    next_index += 1;
                    tasks.push(Box::pin(attempt(upstream, ip, port)));
                    next_launch = if next_index < remaining.len() {
                        Some(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY)
                    } else {
                        None
                    };
                }
            }
        }
    };
    tokio::time::timeout(timeout, race)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out"))?
}

/// Dial candidate addresses using staggered Happy Eyeballs attempts and take
/// the first success. Dropping this future closes all in-flight sockets.
pub async fn connect_any(
    upstream: &Upstream,
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no destination addresses",
        ));
    }
    let first = start_connect(upstream, SocketAddr::new(addresses[0], port)).ok();
    let remaining = if addresses.len() > 1 {
        addresses[1..].to_vec()
    } else {
        Vec::new()
    };
    race_connections(*upstream, first, remaining, port, timeout).await
}

/// A connect started before replying to a proxy "fast connect" request.
pub struct FastConnect {
    first: Option<PendingTcp>,
    remaining: Vec<IpAddr>,
    port: u16,
    upstream: Upstream,
}

impl FastConnect {
    pub fn start(upstream: &Upstream, addresses: &[IpAddr], port: u16) -> Self {
        let mut first = None;
        let mut remaining = Vec::new();
        for (index, ip) in addresses.iter().copied().enumerate() {
            if first.is_none() {
                match start_connect(upstream, SocketAddr::new(ip, port)) {
                    Ok(pending) => first = Some(pending),
                    Err(_) => remaining.push(ip),
                }
            } else {
                remaining.push(ip);
            }
            let _ = index;
        }
        Self {
            first,
            remaining,
            port,
            upstream: *upstream,
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.first.as_ref().and_then(PendingTcp::local_addr)
    }

    /// Finish the handshake in the background (or before a non-fast response)
    /// and apply Happy Eyeballs to the remaining addresses while the first
    /// attempt is still in flight.
    pub async fn finish(self, timeout: Duration) -> io::Result<TcpStream> {
        race_connections(
            self.upstream,
            self.first,
            self.remaining,
            self.port,
            timeout,
        )
        .await
    }
}

/// Create a UDP socket bound to the WARP inner address and marked for the
/// private TUN table. Used for SOCKS5 UDP ASSOCIATE egress.
pub fn bind_marked_udp(upstream: &Upstream, ipv6: bool) -> io::Result<UdpSocket> {
    let (domain, source) = if ipv6 {
        (Domain::IPV6, SocketAddr::new(IpAddr::V6(upstream.ipv6), 0))
    } else {
        (Domain::IPV4, SocketAddr::new(IpAddr::V4(upstream.ipv4), 0))
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_mark(upstream.mark)?;
    socket.set_nonblocking(true)?;
    socket.bind(&source.into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_address_is_family_specific() {
        let up = Upstream {
            mark: 1,
            ipv4: Ipv4Addr::new(172, 16, 0, 2),
            ipv6: "2606:4700::1".parse().unwrap(),
        };
        assert_eq!(
            up.source_addr(&"1.1.1.1:443".parse().unwrap()),
            "172.16.0.2:0".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            up.source_addr(&"[2606:4700::2]:443".parse().unwrap()),
            "[2606:4700::1]:0".parse::<SocketAddr>().unwrap()
        );
    }
}
