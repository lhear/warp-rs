//! Cloudflare WARP MASQUE (HTTP/3 CONNECT-IP, RFC 9484) session setup.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::future;
use h3::ext::Protocol;
use http::{Method, Request, Uri};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, EndpointConfig, IdleTimeout, TokioRuntime, TransportConfig};
use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::WarpConfig;
use crate::crypto::{build_warp_tls_config, init_crypto};

/// HTTP/3 authority expected by Cloudflare's MASQUE edge.
pub const CONNECT_URI: &str = "https://cloudflareaccess.com";
/// TLS SNI used by official WARP mobile clients for MASQUE.
pub const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const DEFAULT_CONNECT_PORT: u16 = 443;

/// Runtime transport tunables (kept separate from the durable config file).
#[derive(Debug, Clone)]
pub struct WarpConnectOptions {
    pub prefer_endpoint_v6: bool,
    pub port: u16,
    pub sni: String,
    /// Bind the outer QUIC UDP socket to this local IP (same family as the
    /// endpoint). `None` uses the wildcard address of the endpoint's family.
    pub bind_ip: Option<IpAddr>,
    pub connect_timeout: Duration,
    pub keepalive: Duration,
    /// 0 keeps Quinn's default (1200); otherwise used as initial path MTU.
    pub initial_mtu: u16,
    pub congestion: CongestionControl,
    pub datagram_buffer_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionControl {
    Bbr,
    Cubic,
}

impl Default for WarpConnectOptions {
    fn default() -> Self {
        Self {
            prefer_endpoint_v6: false,
            port: DEFAULT_CONNECT_PORT,
            sni: DEFAULT_SNI.to_owned(),
            bind_ip: None,
            connect_timeout: Duration::from_secs(10),
            keepalive: Duration::from_secs(10),
            initial_mtu: 0,
            congestion: CongestionControl::Bbr,
            datagram_buffer_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Reusable connection factory. Builds the relatively expensive client
/// certificate and pinned TLS context only once per process.
pub struct WarpConnector {
    endpoint_addr: SocketAddr,
    sni: String,
    tls: Arc<rustls::ClientConfig>,
    options: WarpConnectOptions,
}

impl WarpConnector {
    pub fn new(config: &WarpConfig, options: WarpConnectOptions) -> Result<Self> {
        init_crypto();
        let endpoint_addr = config.endpoint(options.prefer_endpoint_v6, options.port)?;
        if let Some(bind) = options.bind_ip {
            let family_matches = matches!(
                (bind, endpoint_addr),
                (IpAddr::V4(_), SocketAddr::V4(_)) | (IpAddr::V6(_), SocketAddr::V6(_))
            );
            if !family_matches {
                bail!(
                    "--warp-bind {bind} and WARP endpoint {endpoint_addr} use different IP families"
                );
            }
        }
        let tls = build_warp_tls_config(&config.private_key, &config.endpoint_pub_key)?;
        Ok(Self {
            endpoint_addr,
            sni: options.sni.clone(),
            tls,
            options,
        })
    }

    pub fn endpoint_addr(&self) -> SocketAddr {
        self.endpoint_addr
    }

    pub fn keepalive(&self) -> Duration {
        self.options.keepalive
    }

    fn transport_config(&self) -> Result<TransportConfig> {
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(self.options.keepalive));
        // Advertise RFC 9000 disable_active_migration (0x0c). Together with the
        // fixed client UDP socket and no quinn rebind/migration calls, the
        // MASQUE path is pinned and the peer must not initiate migration.
        transport.disable_active_migration(true);
        // Keep idle sessions alive while still detecting dead paths. The
        // application heartbeat also runs at each keepalive interval.
        transport.max_idle_timeout(Some(
            IdleTimeout::try_from(Duration::from_secs(30))
                .map_err(|_| anyhow::anyhow!("invalid QUIC idle timeout"))?,
        ));
        transport.datagram_send_buffer_size(self.options.datagram_buffer_bytes.max(64 * 1024));
        transport
            .datagram_receive_buffer_size(Some(self.options.datagram_buffer_bytes.max(64 * 1024)));
        if self.options.initial_mtu > 0 {
            transport.initial_mtu(self.options.initial_mtu);
        }
        match self.options.congestion {
            CongestionControl::Bbr => {
                transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
            CongestionControl::Cubic => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::CubicConfig::default(),
                ));
            }
        }
        Ok(transport)
    }

    /// Open one authenticated QUIC + HTTP/3 CONNECT-IP session.
    pub async fn connect(&self) -> Result<WarpSession> {
        let bind_ip = self.options.bind_ip.unwrap_or(match self.endpoint_addr {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        });
        let bind_addr = SocketAddr::new(bind_ip, 0);
        // Use a dedicated UDP socket so the outer QUIC path can use larger
        // kernel send/receive buffers than the distro default (often 208 KiB).
        // Larger buffers avoid drops on high-BDP/high-rate WARP paths; the
        // socket stays on the unmarked system route and never migrates.
        let udp = {
            let socket = Socket::new(
                if bind_addr.is_ipv4() {
                    Domain::IPV4
                } else {
                    Domain::IPV6
                },
                Type::DGRAM,
                Some(SocketProtocol::UDP),
            )
            .context("failed to create QUIC UDP socket")?;
            let wanted = self.options.datagram_buffer_bytes.max(256 * 1024);
            if let Err(err) = socket.set_recv_buffer_size(wanted) {
                debug!("could not enlarge QUIC UDP receive buffer: {err}");
            }
            if let Err(err) = socket.set_send_buffer_size(wanted) {
                debug!("could not enlarge QUIC UDP send buffer: {err}");
            }
            socket
                .set_nonblocking(true)
                .context("failed to make QUIC UDP socket nonblocking")?;
            socket
                .bind(&bind_addr.into())
                .with_context(|| format!("failed to bind QUIC UDP socket to {bind_addr}"))?;
            let std_socket: std::net::UdpSocket = socket.into();
            Endpoint::new(
                EndpointConfig::default(),
                None,
                std_socket,
                Arc::new(TokioRuntime),
            )
            .context("failed to create QUIC client endpoint")?
        };
        let mut endpoint = udp;
        let quic_crypto = QuicClientConfig::try_from(Arc::clone(&self.tls))
            .map_err(|e| anyhow::anyhow!("failed to build QUIC TLS config: {e}"))?;
        let mut client_config = ClientConfig::new(Arc::new(quic_crypto));
        client_config.transport_config(Arc::new(self.transport_config()?));
        endpoint.set_default_client_config(client_config);

        debug!(
            "dialing WARP MASQUE endpoint {} (SNI {}, local {})",
            self.endpoint_addr, self.sni, bind_addr
        );
        let connecting = endpoint
            .connect(self.endpoint_addr, &self.sni)
            .context("failed to start QUIC handshake")?;
        let conn = tokio::time::timeout(self.options.connect_timeout, connecting)
            .await
            .map_err(|_| anyhow::anyhow!("timed out during QUIC/TLS handshake"))?
            .context("QUIC/TLS handshake failed")?;
        debug!(
            "QUIC established: rtt={:?}, max_datagram_size={:?}",
            conn.rtt(),
            conn.max_datagram_size()
        );

        // Keep direct access to raw QUIC DATAGRAMs: HTTP/3 DATAGRAMs are just
        // another unreliable framing and this avoids an extra copy through
        // h3-quinn's datagram adapter. h3 still drives control/QPACK streams.
        let h3_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, mut send_request) = h3::client::builder()
            .enable_datagram(true)
            .enable_extended_connect(true)
            .build::<_, _, Bytes>(h3_conn)
            .await
            .map_err(|e| anyhow::anyhow!("failed to establish HTTP/3: {e}"))?;

        let uri: Uri = CONNECT_URI.parse().context("invalid CONNECT URI")?;
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("capsule-protocol", "?1")
            .header("user-agent", "")
            .extension(Protocol::CF_CONNECT_IP)
            .body(())
            .context("failed to build CONNECT-IP request")?;
        let mut request_stream = send_request
            .send_request(request)
            .await
            .map_err(|e| anyhow::anyhow!("failed to send CONNECT-IP request: {e}"))?;
        let response = request_stream
            .recv_response()
            .await
            .map_err(|e| anyhow::anyhow!("failed to receive CONNECT-IP response: {e}"))?;
        let status = response.status().as_u16();
        if status != 200 {
            if status == 403 {
                bail!(
                    "CONNECT-IP rejected with 403: identity is not enrolled for MASQUE or pin/clock mismatch"
                );
            }
            bail!("CONNECT-IP request rejected with HTTP status {status}");
        }
        let stream_id = request_stream.id();
        let quarter_stream_id = stream_id.into_inner() / 4;
        debug!("CONNECT-IP established on stream {stream_id}");

        let mut header_buf = BytesMut::with_capacity(12);
        put_varint(&mut header_buf, quarter_stream_id);
        put_varint(&mut header_buf, 0); // CONNECT-IP context ID
        let header = header_buf.freeze();

        let (stream_closed_tx, _stream_closed_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(2);

        // Drive H3/QPACK control streams. This future resolves only when the
        // HTTP/3 connection is fully closed.
        tasks.push(tokio::spawn(async move {
            let err = future::poll_fn(|cx| driver.poll_close(cx)).await;
            debug!("HTTP/3 driver finished: {err}");
        }));

        // Drain the CONNECT-IP response stream. Dropping `send_request` here
        // would close the HTTP/3 connection, so it lives in this task too.
        // A graceful end of the request stream or an H3 GOAWAY/cancel is
        // surfaced to the tunnel supervisor for fast reconnection.
        let stream_closed_signal = stream_closed_tx.clone();
        tasks.push(tokio::spawn(async move {
            let _send_request_guard = send_request;
            let mut total = 0usize;
            loop {
                match request_stream.recv_data().await {
                    Ok(Some(mut data)) => {
                        use bytes::Buf;
                        let n = data.remaining();
                        total += n;
                        // Control capsules are small; read and discard the body
                        // to keep stream flow control open. The data plane uses
                        // QUIC DATAGRAMs, never this stream.
                        while data.has_remaining() {
                            let _ = data.chunk();
                            let n = data.chunk().len();
                            data.advance(n);
                        }
                        debug!("CONNECT-IP response stream data: {n} bytes (total {total})");
                    }
                    Ok(None) => {
                        debug!("CONNECT-IP response stream ended by server; reconnecting");
                        break;
                    }
                    Err(err) => {
                        warn!("CONNECT-IP response stream terminated: {err}");
                        break;
                    }
                }
            }
            let _ = stream_closed_signal.send(true);
        }));

        info!("WARP MASQUE session established (CONNECT-IP 200)");
        Ok(WarpSession {
            conn,
            endpoint,
            header,
            stream_closed: stream_closed_tx,
            tasks,
        })
    }
}

/// An established CONNECT-IP session.
pub struct WarpSession {
    conn: quinn::Connection,
    // Must outlive the connection: dropping Endpoint would tear down QUIC.
    endpoint: Endpoint,
    header: Bytes,
    stream_closed: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for WarpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarpSession")
            .field("max_datagram_size", &self.conn.max_datagram_size())
            .finish()
    }
}

impl WarpSession {
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Pre-encoded Quarter Stream ID + CONNECT-IP Context ID (zero).
    pub fn header(&self) -> &Bytes {
        &self.header
    }

    pub fn header_bytes(&self) -> Bytes {
        self.header.clone()
    }

    pub fn stream_closed(&self) -> watch::Receiver<bool> {
        self.stream_closed.subscribe()
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"warp-rs closing");
    }
}

impl Drop for WarpSession {
    fn drop(&mut self) {
        // Send CONNECTION_CLOSE immediately rather than waiting for the peer's
        // idle reaper; otherwise a reconnect can briefly overlap a stale edge
        // session. Then abort the H3 helper tasks.
        if self.conn.close_reason().is_none() {
            self.conn.close(0u32.into(), b"warp-rs session dropped");
        }
        for task in &self.tasks {
            task.abort();
        }
        // Keep the endpoint alive until after the other fields above have been
        // used; its own Drop closes any remaining QUIC state.
        let _ = &self.endpoint;
    }
}

/// RFC 9000 variable-length integer encoder.
pub fn put_varint(out: &mut BytesMut, value: u64) {
    if value < 64 {
        out.put_u8(value as u8);
    } else if value < 16_384 {
        out.put_u8(0x40 | (value >> 8) as u8);
        out.put_u8(value as u8);
    } else if value < 1_073_741_824 {
        out.put_u8(0x80 | (value >> 24) as u8);
        out.put_u8((value >> 16) as u8);
        out.put_u8((value >> 8) as u8);
        out.put_u8(value as u8);
    } else {
        out.put_u8(0xC0 | (value >> 56) as u8);
        out.put_u8((value >> 48) as u8);
        out.put_u8((value >> 40) as u8);
        out.put_u8((value >> 32) as u8);
        out.put_u8((value >> 24) as u8);
        out.put_u8((value >> 16) as u8);
        out.put_u8((value >> 8) as u8);
        out.put_u8(value as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_boundaries() {
        for (value, expected) in [
            (0u64, vec![0u8]),
            (63, vec![63]),
            (64, vec![0x40, 0x40]),
            (16_383, vec![0x7f, 0xff]),
            (16_384, vec![0x80, 0x00, 0x40, 0x00]),
            (1_073_741_823, vec![0xbf, 0xff, 0xff, 0xff]),
            (1_073_741_824, vec![0xc0, 0, 0, 0, 0x40, 0, 0, 0]),
        ] {
            let mut buf = BytesMut::new();
            put_varint(&mut buf, value);
            assert_eq!(buf.as_ref(), expected, "value {value}");
        }
    }
}
