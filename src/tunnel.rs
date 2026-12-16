//! WARP session supervisor and the TUN <-> MASQUE DATAGRAM pumps.
//!
//! One TUN reader feeds the authenticated QUIC session and one QUIC reader
//! feeds the TUN. Backpressure comes from `send_datagram_wait`, so overload
//! slows the kernel's transmit queue instead of growing unbounded user queues.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use quinn::{ConnectionError, SendDatagramError};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use crate::tun::{TunDevice, VNET_HDR_LEN};
use crate::warp::{WarpConnector, WarpSession};

#[repr(align(64))]
#[derive(Default)]
struct TxGroup {
    packets: AtomicU64,
    bytes: AtomicU64,
}

#[repr(align(64))]
#[derive(Default)]
struct RxGroup {
    packets: AtomicU64,
    bytes: AtomicU64,
}

#[repr(align(64))]
#[derive(Default)]
struct MiscGroup {
    dropped_out: AtomicU64,
    dropped_in: AtomicU64,
    bad_datagrams: AtomicU64,
    connects: AtomicU64,
    disconnects: AtomicU64,
}

/// Lock-free counters for the tunnel data plane and control-plane transitions.
#[derive(Default)]
pub struct Stats {
    tx: TxGroup,
    rx: RxGroup,
    misc: MiscGroup,
    create_time: std::sync::OnceLock<Instant>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StatsSnapshot {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub dropped_out: u64,
    pub dropped_in: u64,
    pub bad_datagrams: u64,
    pub connects: u64,
    pub disconnects: u64,
    pub uptime: Duration,
}

impl Stats {
    pub fn new() -> Arc<Self> {
        let stats = Arc::new(Self::default());
        let _ = stats.create_time.set(Instant::now());
        stats
    }

    fn record_tx(&self, bytes: usize) {
        self.tx.packets.fetch_add(1, Ordering::Relaxed);
        self.tx.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn record_rx(&self, bytes: usize) {
        self.rx.packets.fetch_add(1, Ordering::Relaxed);
        self.rx.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn record_rx_batch(&self, packets: u64, bytes: usize) {
        self.rx.packets.fetch_add(packets, Ordering::Relaxed);
        self.rx.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn record_drop_out(&self) {
        self.misc.dropped_out.fetch_add(1, Ordering::Relaxed);
    }

    fn record_drop_in(&self) {
        self.misc.dropped_in.fetch_add(1, Ordering::Relaxed);
    }

    fn record_bad_datagram(&self) {
        self.misc.bad_datagrams.fetch_add(1, Ordering::Relaxed);
    }

    fn record_connect(&self) {
        self.misc.connects.fetch_add(1, Ordering::Relaxed);
    }

    fn record_disconnect(&self) {
        self.misc.disconnects.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            tx_packets: self.tx.packets.load(Ordering::Relaxed),
            tx_bytes: self.tx.bytes.load(Ordering::Relaxed),
            rx_packets: self.rx.packets.load(Ordering::Relaxed),
            rx_bytes: self.rx.bytes.load(Ordering::Relaxed),
            dropped_out: self.misc.dropped_out.load(Ordering::Relaxed),
            dropped_in: self.misc.dropped_in.load(Ordering::Relaxed),
            bad_datagrams: self.misc.bad_datagrams.load(Ordering::Relaxed),
            connects: self.misc.connects.load(Ordering::Relaxed),
            disconnects: self.misc.disconnects.load(Ordering::Relaxed),
            uptime: self
                .create_time
                .get()
                .map(|t| t.elapsed())
                .unwrap_or_default(),
        }
    }
}

/// Watch-style readiness generation. Zero means no usable WARP session.
pub struct TunnelState {
    sender: watch::Sender<u64>,
    next_generation: AtomicU64,
}

impl TunnelState {
    pub fn new() -> Arc<Self> {
        let (sender, _rx) = watch::channel(0);
        Arc::new(Self {
            sender,
            next_generation: AtomicU64::new(0),
        })
    }

    fn mark_ready(&self) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.sender.send_replace(generation);
        generation
    }

    fn mark_down(&self) {
        self.sender.send_replace(0);
    }

    pub fn is_ready(&self) -> bool {
        *self.sender.borrow() != 0
    }

    pub fn generation(&self) -> u64 {
        *self.sender.borrow()
    }

    /// Wait until a CONNECT-IP session is usable. This is the only gate used
    /// by "fast connect": once the tunnel itself is up, proxy handshakes reply
    /// before dialing the destination.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<u64> {
        let wait = async {
            let mut rx = self.sender.subscribe();
            loop {
                let value = *rx.borrow_and_update();
                if value != 0 {
                    return Ok(value);
                }
                rx.changed()
                    .await
                    .map_err(|_| anyhow::anyhow!("WARP tunnel supervisor stopped"))?;
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for WARP tunnel to become ready"))?
    }
}

pub struct TunnelSupervisor {
    connector: Arc<WarpConnector>,
    tun: Arc<TunDevice>,
    state: Arc<TunnelState>,
    stats: Arc<Stats>,
}

impl TunnelSupervisor {
    pub fn new(
        connector: Arc<WarpConnector>,
        tun: Arc<TunDevice>,
        state: Arc<TunnelState>,
        stats: Arc<Stats>,
    ) -> Self {
        Self {
            connector,
            tun,
            state,
            stats,
        }
    }

    /// Maintain the WARP session until `shutdown` becomes true. Always sends
    /// CONNECTION_CLOSE and marks the state down on exit.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let keepalive = self.connector.keepalive().max(Duration::from_millis(500));
        let reconnect_min = Duration::from_millis(200);
        let reconnect_max = Duration::from_secs(3);
        let mut backoff = reconnect_min;

        loop {
            if *shutdown.borrow() {
                break;
            }

            info!("connecting WARP MASQUE session");
            let connect_future = self.connector.connect();
            let session = tokio::select! {
                result = connect_future => result,
                _ = shutdown.changed() => break,
            };
            let session = match session {
                Ok(session) => session,
                Err(err) => {
                    warn!("WARP session setup failed: {err:#}");
                    if sleep_or_shutdown(backoff, &mut shutdown).await {
                        break;
                    }
                    backoff = (backoff * 2).min(reconnect_max);
                    continue;
                }
            };

            let connected_at = Instant::now();
            self.stats.record_connect();
            self.state.mark_ready();
            info!("WARP tunnel ready");

            let result = tokio::select! {
                result = run_pumps(Arc::clone(&self.tun), &session, Arc::clone(&self.stats), keepalive) => result,
                _ = shutdown.changed() => {
                    info!("shutdown requested; closing WARP session");
                    Ok(())
                }
            };

            self.state.mark_down();
            session.close();
            drop(session);
            self.stats.record_disconnect();
            if *shutdown.borrow() {
                break;
            }
            match result {
                Ok(()) => debug!("WARP data pumps ended"),
                Err(err) => warn!("WARP session ended: {err:#}"),
            }
            if connected_at.elapsed() >= Duration::from_secs(10) {
                backoff = reconnect_min;
            }
            if sleep_or_shutdown(backoff, &mut shutdown).await {
                break;
            }
            backoff = (backoff * 2).min(reconnect_max);
        }

        self.state.mark_down();
        info!("WARP tunnel supervisor stopped");
    }
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
        _ = shutdown.changed() => true,
    }
}

async fn run_pumps(
    tun: Arc<TunDevice>,
    session: &WarpSession,
    stats: Arc<Stats>,
    keepalive: Duration,
) -> Result<()> {
    let conn = session.connection().clone();
    let header = session.header_bytes();
    let (expected_qsid, header_len) =
        decode_varint(&header).context("internal error: empty MASQUE datagram header")?;
    if header_len >= header.len() {
        bail!("internal error: MASQUE header has no context ID");
    }
    let outbound = pump_outbound(&tun, &conn, &header, stats.clone());
    let inbound = pump_inbound(&tun, &conn, &header, expected_qsid, stats.clone());
    let heartbeat = pump_heartbeat(&conn, header.clone(), keepalive);
    let mut stream_closed = session.stream_closed();
    let stream_end = async move {
        while !*stream_closed.borrow() {
            if stream_closed.changed().await.is_err() {
                break;
            }
        }
        bail!("CONNECT-IP request stream ended");
    };
    let closed = async {
        let err = conn.closed().await;
        if matches!(err, ConnectionError::LocallyClosed) {
            bail!("QUIC connection closed locally");
        }
        bail!("QUIC connection closed: {err}");
    };

    tokio::select! {
        result = outbound => result,
        result = inbound => result,
        result = heartbeat => result,
        result = stream_end => result,
        result = closed => result,
    }
}

async fn pump_outbound(
    tun: &TunDevice,
    conn: &quinn::Connection,
    header: &Bytes,
    stats: Arc<Stats>,
) -> Result<()> {
    let prefix_len = header.len();
    loop {
        let mut datagram = BytesMut::with_capacity(prefix_len + tun.mtu() + 64);
        datagram.extend_from_slice(header);
        let packet_len = tun
            .read_packet_into(&mut datagram)
            .await
            .context("failed to read packet from TUN")?;
        if let Err(reason) = decrement_ttl(&mut datagram[prefix_len..]) {
            stats.record_drop_out();
            debug!("dropping invalid outbound IP packet: {reason}");
            continue;
        }

        if let Some(max) = conn.max_datagram_size() {
            if datagram.len() > max && !wait_for_datagram_capacity(conn, datagram.len()).await {
                stats.record_drop_out();
                debug!("dropping {packet_len}-byte IP packet: path MTU cannot carry it yet");
                continue;
            }
        }

        let data = datagram.freeze();
        match conn.send_datagram_wait(data).await {
            Ok(()) => stats.record_tx(packet_len),
            Err(SendDatagramError::TooLarge) => {
                stats.record_drop_out();
                debug!("QUIC datagram too large for current path MTU; dropping packet");
            }
            Err(SendDatagramError::ConnectionLost(err)) => {
                bail!("QUIC connection lost while sending datagram: {err}");
            }
            Err(err) => bail!("failed to send QUIC datagram: {err}"),
        }
    }
}

async fn wait_for_datagram_capacity(conn: &quinn::Connection, wanted: usize) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if conn.max_datagram_size().is_some_and(|max| max >= wanted) {
            return true;
        }
        if conn.close_reason().is_some() || tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn pump_inbound(
    tun: &TunDevice,
    conn: &quinn::Connection,
    header: &Bytes,
    expected_qsid: u64,
    stats: Arc<Stats>,
) -> Result<()> {
    if tun.vnet_header() {
        return pump_inbound_gso(tun, conn, expected_qsid, stats).await;
    }
    let _ = header;
    loop {
        let datagram = conn
            .read_datagram()
            .await
            .context("failed to receive QUIC datagram")?;
        let Some(packet) = decode_h3_datagram(datagram, expected_qsid) else {
            stats.record_bad_datagram();
            debug!("discarding non-CONNECT-IP or malformed QUIC datagram");
            continue;
        };
        let len = packet.len();
        if len > tun.mtu() {
            stats.record_drop_in();
            debug!(
                "dropping {len}-byte inbound IP packet above TUN MTU {}",
                tun.mtu()
            );
            continue;
        }
        match tun.write_packet(&packet).await {
            Ok(()) => stats.record_rx(len),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                stats.record_drop_in();
                debug!("dropping inbound IP packet rejected by TUN: {err}");
            }
            Err(err) => {
                stats.record_drop_in();
                return Err(anyhow::Error::new(err).context("failed to write packet to TUN"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Linux TUN virtio-net GSO receive batching (enabled by default; disabled by
// `--no-tun-gso`). Consecutive TCP segments of one flow with contiguous
// sequence numbers are coalesced into a GSO skb and injected with a single
// write(2). The kernel TCP stack consumes the merged skb directly.
//
// NEEDS_CSUM marks CHECKSUM_PARTIAL, which the local TCP receive path accepts
// as already verified. TUNSETOFFLOAD is not enabled, so packets from the
// kernel remain ordinary MTU-sized IP packets with an empty virtio header.
// ---------------------------------------------------------------------------

const GSO_MAX_BYTES: usize = 60 * 1024;
const GSO_MAX_SEGMENTS: usize = 64;
const GSO_MIN_SEGMENT_BYTES: usize = 512;
const GSO_DRAIN_BATCH: usize = 96;
const GSO_TARGET_BATCH_BYTES: usize = 48 * 1024;
const GSO_ACCUMULATE_LINGER_US: u64 = 600;
const VNET_F_NEEDS_CSUM: u8 = 1;
const VNET_GSO_TCPV4: u8 = 1;
const VNET_GSO_TCPV6: u8 = 4;
const VNET_GSO_ECN: u8 = 0x80;

struct AbortTaskOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct TcpFlow {
    version: u8,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    ip_hdr_len: u8,
    tcp_hdr_len: u8,
}

#[derive(Clone, Debug)]
struct TcpSegment {
    flow: TcpFlow,
    seq: u32,
    flags: u8,
    ack: u32,
    window: u16,
    payload_len: usize,
    ecn: bool,
}

impl TcpSegment {
    /// Parse only the fields needed for safe GSO coalescing. Returns `None`
    /// for non-TCP, non-initial fragments, extension-header packets, empty
    /// payloads, or control segments (SYN/FIN/RST/URG), all of which are sent
    /// as ordinary packets by the caller.
    fn parse(packet: &[u8]) -> Option<Self> {
        let first = *packet.first()?;
        let version = first >> 4;
        let (ip_hdr_len, src, dst, ecn) = match version {
            4 => {
                if packet.len() < 20 {
                    return None;
                }
                let ihl = ((first & 0x0f) as usize) * 4;
                if ihl < 20 || ihl + 20 > packet.len() {
                    return None;
                }
                if u16::from_be_bytes([packet[2], packet[3]]) as usize != packet.len() {
                    return None;
                }
                // MF flag or non-zero fragment offset: never coalesce fragments.
                if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                    return None;
                }
                if packet[9] != 6 {
                    return None;
                }
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src[..4].copy_from_slice(&packet[12..16]);
                dst[..4].copy_from_slice(&packet[16..20]);
                (ihl, src, dst, packet[1] & 0x03 != 0)
            }
            6 => {
                if packet.len() < 60 {
                    return None;
                }
                if packet[6] != 6 {
                    return None;
                }
                if 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize != packet.len() {
                    return None;
                }
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src.copy_from_slice(&packet[8..24]);
                dst.copy_from_slice(&packet[24..40]);
                // Low two bits of the IPv6 traffic class are the ECN field.
                (40, src, dst, ((packet[1] >> 4) & 0x03) != 0)
            }
            _ => return None,
        };

        let tcp = &packet[ip_hdr_len..];
        if tcp.len() < 20 {
            return None;
        }
        let tcp_hdr_len = ((tcp[12] >> 4) as usize) * 4;
        if tcp_hdr_len < 20 || ip_hdr_len + tcp_hdr_len > packet.len() {
            return None;
        }
        let flags = tcp[13];
        if flags & 0x27 != 0 {
            // FIN(0x01), SYN(0x02), RST(0x04), URG(0x20)
            return None;
        }
        let payload_len = packet.len() - ip_hdr_len - tcp_hdr_len;
        if payload_len == 0 {
            return None;
        }
        let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
        let window = u16::from_be_bytes([tcp[14], tcp[15]]);
        let flow = TcpFlow {
            version,
            src,
            dst,
            sport,
            dport,
            ip_hdr_len: ip_hdr_len as u8,
            tcp_hdr_len: tcp_hdr_len as u8,
        };
        Some(Self {
            flow,
            seq,
            flags,
            ack,
            window,
            payload_len,
            ecn: ecn || flags & 0xc0 != 0,
        })
    }
}

#[derive(Clone, Debug)]
struct GsoMeta {
    flow: TcpFlow,
    mss: usize,
    next_seq: u32,
    flags: u8,
    ack: u32,
    window: u16,
    ecn: bool,
    segments: usize,
}

struct GsoBatch {
    /// `[virtio_net_hdr (10)][merged IP+TCP headers][payloads...]`
    frame: Vec<u8>,
    meta: Option<GsoMeta>,
}

impl GsoBatch {
    fn new() -> Self {
        Self {
            frame: Vec::with_capacity(VNET_HDR_LEN + GSO_MAX_BYTES + 2048),
            meta: None,
        }
    }

    fn active(&self) -> bool {
        self.meta.is_some()
    }

    fn start(&mut self, packet: &[u8], segment: &TcpSegment) {
        debug_assert!(self.meta.is_none());
        self.frame.clear();
        self.frame.resize(VNET_HDR_LEN, 0);
        let header_len = segment.flow.ip_hdr_len as usize + segment.flow.tcp_hdr_len as usize;
        self.frame.extend_from_slice(&packet[..header_len]);
        self.frame.extend_from_slice(&packet[header_len..]);
        self.meta = Some(GsoMeta {
            flow: segment.flow.clone(),
            mss: segment.payload_len,
            next_seq: segment.seq.wrapping_add(segment.payload_len as u32),
            flags: segment.flags,
            ack: segment.ack,
            window: segment.window,
            ecn: segment.ecn,
            segments: 1,
        });
    }

    fn can_append(&self, segment: &TcpSegment) -> bool {
        let Some(meta) = &self.meta else {
            return false;
        };
        segment.flow == meta.flow
            && segment.seq == meta.next_seq
            // Non-final GSO segments must be exactly MSS; a short segment can
            // only be the final segment. A larger one is not appendable.
            && segment.payload_len <= meta.mss
            && self.frame.len() - VNET_HDR_LEN + segment.payload_len <= GSO_MAX_BYTES
    }

    /// Append one matching segment. Returns true when the batch must be
    /// flushed before another segment is added (short final segment or size
    /// limit reached).
    fn append(&mut self, packet: &[u8], segment: &TcpSegment) -> bool {
        let meta = self.meta.as_mut().expect("append requires active batch");
        let header_len = meta.flow.ip_hdr_len as usize + meta.flow.tcp_hdr_len as usize;
        self.frame.extend_from_slice(&packet[header_len..]);
        meta.next_seq = meta.next_seq.wrapping_add(segment.payload_len as u32);
        meta.flags |= segment.flags;
        // ACK is cumulative and the window is the latest receiver state.
        // Using the last segment's values in the merged header acknowledges
        // all coalesced bytes and never shrinks the advertised receive window
        // compared with delivering that final segment separately.
        meta.ack = segment.ack;
        meta.window = segment.window;
        meta.ecn |= segment.ecn;
        meta.segments += 1;
        segment.payload_len < meta.mss
            || meta.segments >= GSO_MAX_SEGMENTS
            || self.frame.len() - VNET_HDR_LEN >= GSO_MAX_BYTES
    }

    fn take_meta(&mut self) -> Option<GsoMeta> {
        self.meta.take()
    }

    fn reset(&mut self) {
        self.frame.clear();
        self.meta = None;
    }
}

fn finalize_gso_frame(frame: &mut [u8], meta: &GsoMeta) {
    let ip_off = VNET_HDR_LEN;
    let ip_header_len = meta.flow.ip_hdr_len as usize;
    let tcp_header_len = meta.flow.tcp_hdr_len as usize;
    let total_ip_len = frame.len() - ip_off;

    if meta.flow.version == 4 {
        frame[ip_off + 2..ip_off + 4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
        frame[ip_off + 10] = 0;
        frame[ip_off + 11] = 0;
        let mut sum: u32 = 0;
        for chunk in frame[ip_off..ip_off + ip_header_len].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        frame[ip_off + 10..ip_off + 12].copy_from_slice(&checksum.to_be_bytes());
    } else {
        let payload_len = total_ip_len - 40;
        frame[ip_off + 4..ip_off + 6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    }

    // The merged TCP header carries the latest cumulative ACK/window and the
    // OR of flags (PSH/ECE/CWR may appear only on some coalesced segments).
    let tcp_off = ip_off + ip_header_len;
    frame[tcp_off + 8..tcp_off + 12].copy_from_slice(&meta.ack.to_be_bytes());
    frame[tcp_off + 13] = meta.flags;
    frame[tcp_off + 14..tcp_off + 16].copy_from_slice(&meta.window.to_be_bytes());

    let vnet = &mut frame[..VNET_HDR_LEN];
    vnet.fill(0);
    vnet[0] = VNET_F_NEEDS_CSUM;
    vnet[1] = (if meta.flow.version == 4 {
        VNET_GSO_TCPV4
    } else {
        VNET_GSO_TCPV6
    }) | if meta.ecn { VNET_GSO_ECN } else { 0 };
    let hdr_len = (ip_header_len + tcp_header_len) as u16;
    vnet[2..4].copy_from_slice(&hdr_len.to_le_bytes());
    vnet[4..6].copy_from_slice(&(meta.mss as u16).to_le_bytes());
    vnet[6..8].copy_from_slice(&(ip_header_len as u16).to_le_bytes());
    vnet[8..10].copy_from_slice(&16u16.to_le_bytes());
}

async fn flush_gso_batch(tun: &TunDevice, batch: &mut GsoBatch, stats: &Stats) -> Result<()> {
    let Some(meta) = batch.take_meta() else {
        batch.reset();
        return Ok(());
    };
    let ip_bytes = batch.frame.len() - VNET_HDR_LEN;
    if meta.segments == 1 {
        // The original header is unchanged for a one-segment frame; write it
        // through the ordinary path (which adds a zero virtio header).
        match tun.write_packet(&batch.frame[VNET_HDR_LEN..]).await {
            Ok(()) => stats.record_rx(ip_bytes),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                stats.record_drop_in();
                debug!("dropping inbound IP packet rejected by TUN: {err}");
            }
            Err(err) => {
                stats.record_drop_in();
                return Err(
                    anyhow::Error::new(err).context("failed to write inbound packet to TUN")
                );
            }
        }
    } else {
        finalize_gso_frame(&mut batch.frame, &meta);
        match tun.write_gso_frame(&batch.frame).await {
            Ok(()) => stats.record_rx_batch(meta.segments as u64, ip_bytes),
            Err(err) => {
                stats.record_drop_in();
                return Err(
                    anyhow::Error::new(err).context("failed to write GSO TCP aggregate to TUN")
                );
            }
        }
    }
    batch.reset();
    Ok(())
}

async fn pump_inbound_gso(
    tun: &TunDevice,
    conn: &quinn::Connection,
    expected_qsid: u64,
    stats: Arc<Stats>,
) -> Result<()> {
    // Decouple QUIC reads from TUN writes. The reader task continuously drains
    // quinn's datagram queue into a bounded channel, allowing the consumer to
    // use `recv_many` and always coalesce a substantial burst. The channel is
    // bounded, so a slow TUN backpressures QUIC instead of growing memory.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, ConnectionError>>(512);
    let reader_conn = conn.clone();
    let _reader_guard = AbortTaskOnDrop(tokio::spawn(async move {
        loop {
            match reader_conn.read_datagram().await {
                Ok(datagram) => {
                    if tx.send(Ok(datagram)).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
    }));

    let result: Result<()> = async {
        let mut packets: Vec<Result<Bytes, ConnectionError>> = Vec::with_capacity(GSO_DRAIN_BATCH);
        let mut batch = GsoBatch::new();
        loop {
            packets.clear();
            let received = rx.recv_many(&mut packets, GSO_DRAIN_BATCH).await;
            if received == 0 {
                bail!("QUIC datagram reader stopped");
            }
            // `recv_many` returns as soon as at least one datagram is ready.
            // Yield briefly to let the reader task drain an in-progress QUIC
            // burst into the channel, so a GSO skb can carry 20-40 segments.
            // 600 us is negligible against a WAN RTT and is only spent when a
            // batch is underfilled; idle/ACK traffic does not wait for it.
            let mut accumulated: usize = packets
                .iter()
                .filter_map(|item| item.as_ref().ok().map(Bytes::len))
                .sum();
            // Only yield for more data when this burst actually contains a
            // bulk TCP payload; tiny ACK/heartbeat/short-response traffic is
            // delivered immediately without paying the linger latency.
            let has_bulk_candidate = packets
                .iter()
                .filter_map(|item| item.as_ref().ok())
                .any(|datagram| datagram.len() >= 600);
            if has_bulk_candidate
                && packets.len() < GSO_DRAIN_BATCH
                && accumulated < GSO_TARGET_BATCH_BYTES
            {
                let deadline =
                    tokio::time::Instant::now() + Duration::from_micros(GSO_ACCUMULATE_LINGER_US);
                while packets.len() < GSO_DRAIN_BATCH {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let room = GSO_DRAIN_BATCH - packets.len();
                    match tokio::time::timeout(remaining, rx.recv_many(&mut packets, room)).await {
                        Ok(0) => break,
                        Ok(count) => {
                            accumulated += packets[packets.len() - count..]
                                .iter()
                                .filter_map(|item| item.as_ref().ok().map(Bytes::len))
                                .sum::<usize>();
                            if accumulated >= GSO_TARGET_BATCH_BYTES {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            for datagram in packets.drain(..) {
                let datagram = datagram.context("failed to receive QUIC datagram")?;
                let Some(packet) = decode_h3_datagram(datagram, expected_qsid) else {
                    stats.record_bad_datagram();
                    debug!("discarding non-CONNECT-IP or malformed QUIC datagram");
                    continue;
                };
                let len = packet.len();
                if len > tun.mtu() {
                    stats.record_drop_in();
                    debug!(
                        "dropping {len}-byte inbound IP packet above TUN MTU {}",
                        tun.mtu()
                    );
                    continue;
                }
                let segment = TcpSegment::parse(&packet);
                if batch.active() {
                    if let Some(seg) = &segment {
                        if batch.can_append(seg) {
                            if batch.append(&packet, seg) {
                                flush_gso_batch(tun, &mut batch, &stats).await?;
                            }
                            continue;
                        }
                    }
                    flush_gso_batch(tun, &mut batch, &stats).await?;
                }

                if let Some(seg) = segment {
                    if seg.payload_len >= GSO_MIN_SEGMENT_BYTES {
                        batch.start(&packet, &seg);
                        continue;
                    }
                }
                match tun.write_packet(&packet).await {
                    Ok(()) => stats.record_rx(len),
                    Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                        stats.record_drop_in();
                        debug!("dropping inbound IP packet rejected by TUN: {err}");
                    }
                    Err(err) => {
                        stats.record_drop_in();
                        return Err(
                            anyhow::Error::new(err).context("failed to write packet to TUN")
                        );
                    }
                }
            }
            if batch.active() {
                flush_gso_batch(tun, &mut batch, &stats).await?;
            }
        }
    }
    .await;
    result
}

async fn pump_heartbeat(
    conn: &quinn::Connection,
    header: Bytes,
    keepalive: Duration,
) -> Result<()> {
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + keepalive, keepalive);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        // Cloudflare accepts a CONNECT-IP datagram containing only the
        // quarter-stream-id and context-id header as an application heartbeat.
        match conn.send_datagram_wait(header.clone()).await {
            Ok(()) => debug!("CONNECT-IP heartbeat sent"),
            Err(SendDatagramError::ConnectionLost(err)) => {
                bail!("QUIC connection lost while sending heartbeat: {err}");
            }
            Err(err) => bail!("failed to send CONNECT-IP heartbeat: {err}"),
        }
    }
}

/// Validate and decrement an IPv4 TTL or IPv6 hop limit in place. IPv4's
/// header checksum is recomputed over the header only (no dependency on
/// etherparse in the hot path).
pub fn decrement_ttl(packet: &mut [u8]) -> Result<(), &'static str> {
    let Some(&first) = packet.first() else {
        return Err("empty IP packet");
    };
    match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return Err("IPv4 packet shorter than a header");
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > packet.len() {
                return Err("invalid IPv4 header length");
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total != packet.len() {
                return Err("IPv4 total length does not match TUN packet length");
            }
            if packet[8] <= 1 {
                return Err("IPv4 TTL expired");
            }
            packet[8] -= 1;
            packet[10] = 0;
            packet[11] = 0;
            let mut sum: u32 = 0;
            for chunk in packet[..ihl].chunks_exact(2) {
                sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let checksum = !(sum as u16);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            Ok(())
        }
        6 => {
            if packet.len() < 40 {
                return Err("IPv6 packet shorter than a header");
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if payload_len == 0 || 40 + payload_len != packet.len() {
                // Payload length 0 means a jumbogram whose real length comes
                // from a hop-by-hop option; not used by TUN with MTU <= 65k.
                return Err("IPv6 payload length does not match TUN packet length");
            }
            if packet[7] <= 1 {
                return Err("IPv6 hop limit expired");
            }
            packet[7] -= 1;
            Ok(())
        }
        version => Err(match version {
            0 => "invalid IP version 0",
            5 => "IP version 5 is not supported",
            _ => "unsupported IP version",
        }),
    }
}

/// Decode the first QUIC varint from a MASQUE/H3 datagram prefix.
fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &data[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, len))
}

/// Extract the IP packet from a raw QUIC DATAGRAM carrying HTTP/3 Datagram
/// payload `[quarter_stream_id][context_id=0][IP packet]`. Returns a Bytes
/// slice aliasing the QUIC receive buffer (no packet copy).
pub fn decode_h3_datagram(datagram: Bytes, expected_qsid: u64) -> Option<Bytes> {
    let (qsid, n1) = decode_varint(&datagram)?;
    if qsid != expected_qsid {
        return None;
    }
    let (context, n2) = decode_varint(datagram.get(n1..)?)?;
    if context != 0 {
        return None;
    }
    let offset = n1 + n2;
    if offset >= datagram.len() {
        return None;
    }
    let packet = datagram.slice(offset..);
    if !is_complete_ip_packet(&packet) {
        return None;
    }
    Some(packet)
}

fn is_complete_ip_packet(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return false;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            ihl >= 20
                && ihl <= packet.len()
                && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len()
        }
        6 => {
            packet.len() >= 40
                && 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize == packet.len()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BufMut;

    fn ipv4_packet(ttl: u8) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&20u16.to_be_bytes());
        p[8] = ttl;
        p[9] = 6;
        p[12..16].copy_from_slice(&[172, 16, 0, 2]);
        p[16..20].copy_from_slice(&[93, 184, 216, 34]);
        p
    }

    fn tcp_ipv4_packet(seq: u32, payload: &[u8], flags: u8) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[172, 16, 0, 2]);
        p[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let tcp = &mut p[20..];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&777u32.to_be_bytes());
        tcp[12] = 0x50; // data offset 5
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        p
    }

    #[test]
    fn ipv4_ttl_decrement_updates_checksum_correctly() {
        let mut p = ipv4_packet(64);
        decrement_ttl(&mut p).unwrap();
        assert_eq!(p[8], 63);
        // Verify header checksum over the resulting header sums to 0xffff.
        let mut sum: u32 = 0;
        for c in p.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
    }

    #[test]
    fn ttl_one_and_truncated_packets_are_rejected() {
        let mut p = ipv4_packet(1);
        assert!(decrement_ttl(&mut p).is_err());
        assert!(decrement_ttl(&mut []).is_err());
        assert!(decrement_ttl(&mut vec![0u8; 19]).is_err());
    }

    #[test]
    fn ipv6_hop_limit_is_decremented() {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[7] = 64;
        decrement_ttl(&mut p).unwrap();
        assert_eq!(p[7], 63);
        p[7] = 1;
        assert!(decrement_ttl(&mut p).is_err());
    }

    #[test]
    fn h3_datagram_decode_is_zero_copy_and_strict() {
        let mut wire = BytesMut::new();
        wire.put_u8(0); // quarter stream ID
        wire.put_u8(0); // context ID
        wire.extend_from_slice(&ipv4_packet(64));
        let wire = wire.freeze();
        let decoded = decode_h3_datagram(wire.clone(), 0).unwrap();
        assert_eq!(decoded.as_ptr(), unsafe { wire.as_ptr().add(2) });

        assert!(decode_h3_datagram(wire.clone(), 1).is_none());
        assert!(decode_h3_datagram(Bytes::from_static(&[0, 1, 0x45]), 0).is_none());
        assert!(decode_h3_datagram(Bytes::from_static(&[0, 0]), 0).is_none());
    }

    #[test]
    fn h3_datagram_qsid_varint_can_be_multibyte() {
        let mut wire = BytesMut::new();
        super::super::warp::put_varint(&mut wire, 16_384);
        wire.put_u8(0);
        wire.extend_from_slice(&ipv4_packet(64));
        assert!(decode_h3_datagram(wire.freeze(), 16_384).is_some());
    }

    #[test]
    fn stats_snapshot_reflects_counters() {
        let stats = Stats::new();
        stats.record_tx(100);
        stats.record_rx(200);
        stats.record_drop_out();
        stats.record_connect();
        let snap = stats.snapshot();
        assert_eq!(snap.tx_bytes, 100);
        assert_eq!(snap.rx_packets, 1);
        assert_eq!(snap.rx_bytes, 200);
        assert_eq!(snap.dropped_out, 1);
        assert_eq!(snap.connects, 1);
    }

    #[test]
    fn tcp_segment_parser_extracts_gso_fields() {
        let p = tcp_ipv4_packet(1000, &vec![1u8; 1200], 0x18);
        let seg = TcpSegment::parse(&p).unwrap();
        assert_eq!(seg.seq, 1000);
        assert_eq!(seg.payload_len, 1200);
        assert_eq!(seg.flow.version, 4);
        assert_eq!(seg.flow.ip_hdr_len, 20);
        assert_eq!(seg.flow.tcp_hdr_len, 20);
        assert_eq!(seg.flow.sport, 40000);
        assert_eq!(seg.flow.dport, 443);
        // Control segments and pure ACKs are never GSO candidates.
        assert!(TcpSegment::parse(&tcp_ipv4_packet(0, &[1u8; 10], 0x02)).is_none());
        assert!(TcpSegment::parse(&tcp_ipv4_packet(0, &[], 0x10)).is_none());
    }

    #[test]
    fn gso_batch_merges_and_finalizes_headers() {
        let a = tcp_ipv4_packet(1000, &vec![0x41u8; 1200], 0x10);
        let mut b = tcp_ipv4_packet(2200, &vec![0x42u8; 600], 0x18);
        // Later segments may advance the cumulative ACK/window and set PSH.
        b[20 + 8..20 + 12].copy_from_slice(&888u32.to_be_bytes());
        b[20 + 14..20 + 16].copy_from_slice(&1234u16.to_be_bytes());
        let sa = TcpSegment::parse(&a).unwrap();
        let sb = TcpSegment::parse(&b).unwrap();
        let mut batch = GsoBatch::new();
        batch.start(&a, &sa);
        assert!(batch.can_append(&sb));
        assert!(batch.append(&b, &sb));
        let meta = batch.take_meta().unwrap();
        assert_eq!(meta.segments, 2);
        assert_eq!(meta.flags, 0x18);
        finalize_gso_frame(&mut batch.frame, &meta);

        assert_eq!(batch.frame[0], 1); // NEEDS_CSUM
        assert_eq!(batch.frame[1] & 0x7f, 1); // GSO_TCPV4
        assert_eq!(u16::from_le_bytes([batch.frame[4], batch.frame[5]]), 1200);
        assert_eq!(u16::from_le_bytes([batch.frame[6], batch.frame[7]]), 20);
        assert_eq!(u16::from_le_bytes([batch.frame[8], batch.frame[9]]), 16);
        let ip = &batch.frame[10..];
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]) as usize, ip.len());
        assert_eq!(&ip[20 + 20..20 + 20 + 1200], &vec![0x41u8; 1200][..]);
        assert_eq!(&ip[20 + 20 + 1200..], &vec![0x42u8; 600][..]);
        assert_eq!(ip[20 + 13], 0x18);
        assert_eq!(
            u32::from_be_bytes(ip[20 + 8..20 + 12].try_into().unwrap()),
            888
        );
        assert_eq!(
            u16::from_be_bytes(ip[20 + 14..20 + 16].try_into().unwrap()),
            1234
        );
        // Recompute and verify the merged IPv4 header checksum.
        let mut sum: u32 = 0;
        for c in ip[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
    }

    #[test]
    fn gso_batch_rejects_non_contiguous_or_different_flow() {
        let a = tcp_ipv4_packet(1000, &vec![1u8; 1200], 0x10);
        let gap = tcp_ipv4_packet(2300, &vec![2u8; 1200], 0x10);
        let mut batch = GsoBatch::new();
        batch.start(&a, &TcpSegment::parse(&a).unwrap());
        assert!(!batch.can_append(&TcpSegment::parse(&gap).unwrap()));
        // A different port means a different flow even with contiguous seq.
        let mut other = tcp_ipv4_packet(2200, &vec![3u8; 1200], 0x10);
        other[20 + 2] ^= 1;
        assert!(!batch.can_append(&TcpSegment::parse(&other).unwrap()));
    }

    fn tcp_ipv6_packet(seq: u32, payload: &[u8], flags: u8) -> Vec<u8> {
        let total = 40 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(
            &"2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        p[24..40].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let tcp = &mut p[40..];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&777u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        p
    }

    #[test]
    fn gso_batch_supports_ipv6_tcpv6() {
        let a = tcp_ipv6_packet(9000, &vec![0x51u8; 1200], 0x10);
        let b = tcp_ipv6_packet(10200, &vec![0x52u8; 500], 0x18);
        let sa = TcpSegment::parse(&a).unwrap();
        let sb = TcpSegment::parse(&b).unwrap();
        assert_eq!(sa.flow.version, 6);
        assert_eq!(sa.payload_len, 1200);
        let mut batch = GsoBatch::new();
        batch.start(&a, &sa);
        assert!(batch.can_append(&sb));
        assert!(batch.append(&b, &sb));
        let meta = batch.take_meta().unwrap();
        finalize_gso_frame(&mut batch.frame, &meta);
        assert_eq!(batch.frame[0], 1);
        assert_eq!(batch.frame[1] & 0x7f, VNET_GSO_TCPV6);
        let ip = &batch.frame[10..];
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]) as usize, ip.len() - 40);
        assert_eq!(&ip[60..60 + 1200], &vec![0x51u8; 1200][..]);
        assert_eq!(&ip[60 + 1200..], &vec![0x52u8; 500][..]);
    }
}
