//! A small, persistent, pipelined DNS-over-TLS client.
//!
//! Every DNS query goes through a TLS 1.3 connection to the explicitly
//! configured IP address, with SNI/certificate verification against the
//! configured DNS name. The server address is never resolved through the OS.
//! Multiple queries share one connection and are matched by DNS message ID.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::Message;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::crypto::{build_dot_tls_config, init_crypto};

#[derive(Debug, Clone, Error)]
pub enum DotError {
    #[error("DNS-over-TLS query timed out")]
    Timeout,
    #[error("DNS-over-TLS connection closed: {0}")]
    Closed(String),
    #[error("DNS-over-TLS protocol error: {0}")]
    Protocol(String),
}

impl DotError {
    fn retryable(&self) -> bool {
        match self {
            DotError::Timeout | DotError::Closed(_) => true,
            DotError::Protocol(_) => false,
        }
    }
}

#[async_trait]
pub trait DnsTransport: Send + Sync {
    async fn query(&self, message: Message) -> Result<Message, DotError>;
}

#[derive(Clone)]
pub struct DotConfig {
    pub server: SocketAddr,
    pub tls_name: ServerName<'static>,
    pub tls_config: Arc<ClientConfig>,
    pub connect_timeout: Duration,
    pub query_timeout: Duration,
}

pub struct DotClient {
    cfg: Arc<DotConfig>,
    conns: std::sync::Mutex<Vec<Arc<DotConn>>>,
    rr: std::sync::atomic::AtomicUsize,
    create_gate: Semaphore,
    next_id: AtomicU64,
}

impl DotClient {
    pub fn public(
        server: SocketAddr,
        tls_name: impl AsRef<str>,
        timeout: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        init_crypto();
        let name = ServerName::try_from(tls_name.as_ref().to_owned())
            .map_err(|e| anyhow::anyhow!("invalid --dns-tls-name: {e}"))?;
        let cfg = DotConfig {
            server,
            tls_name: name,
            tls_config: build_dot_tls_config(),
            connect_timeout: timeout.min(Duration::from_secs(10)),
            query_timeout: timeout,
        };
        Ok(Arc::new(Self::with_config(cfg)))
    }

    pub fn with_config(cfg: DotConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            conns: std::sync::Mutex::new(Vec::new()),
            rr: std::sync::atomic::AtomicUsize::new(0),
            // Serialize initial connection creation: concurrent first A/AAAA
            // lookups then reuse one pipelined TLS connection instead of
            // performing two handshakes and discarding one.
            create_gate: Semaphore::new(1),
            next_id: AtomicU64::new(1),
        }
    }

    fn pick_live(&self) -> Option<Arc<DotConn>> {
        let conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if conns.is_empty() {
            return None;
        }
        let start = self.rr.fetch_add(1, Ordering::Relaxed);
        for offset in 0..conns.len() {
            let conn = &conns[(start + offset) % conns.len()];
            if !conn.closed() {
                return Some(Arc::clone(conn));
            }
        }
        None
    }

    async fn connect_new(&self) -> Result<Arc<DotConn>, DotError> {
        let _permit = self
            .create_gate
            .acquire()
            .await
            .map_err(|_| DotError::Closed("connect gate closed".into()))?;
        if let Some(existing) = self.pick_live() {
            return Ok(existing);
        }
        // Purge dead handles before adding a replacement.
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| !c.closed());
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let conn = DotConn::connect(Arc::clone(&self.cfg), id).await?;
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = conns.iter().find(|c| !c.closed()) {
            return Ok(Arc::clone(existing));
        }
        conns.push(Arc::clone(&conn));
        Ok(conn)
    }

    async fn drop_conn(&self, failed: &Arc<DotConn>) {
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| !Arc::ptr_eq(c, failed));
        failed.fail(DotError::Closed("connection retired".into()));
    }

    async fn query_once(&self, message: Message) -> Result<Message, DotError> {
        let conn = match self.pick_live() {
            Some(conn) => conn,
            None => self.connect_new().await?,
        };
        match conn.query(message, self.cfg.query_timeout).await {
            Ok(response) => Ok(response),
            Err(err) => {
                if err.retryable() {
                    self.drop_conn(&conn).await;
                }
                Err(err)
            }
        }
    }
}

#[async_trait]
impl DnsTransport for DotClient {
    async fn query(&self, message: Message) -> Result<Message, DotError> {
        let attempts = 2;
        let mut last = None;
        for attempt in 0..attempts {
            match self.query_once(message.clone()).await {
                Ok(response) => return Ok(response),
                Err(err) => {
                    debug!("DoT attempt {} failed: {}", attempt + 1, err);
                    let retry = err.retryable();
                    last = Some(err);
                    if !retry {
                        break;
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| DotError::Closed("no DoT attempt was made".into())))
    }
}

impl Drop for DotClient {
    fn drop(&mut self) {
        let conns = std::mem::take(&mut *self.conns.lock().unwrap_or_else(|e| e.into_inner()));
        for conn in conns {
            conn.fail(DotError::Closed("client dropped".into()));
        }
    }
}

struct PendingState {
    pending: std::sync::Mutex<HashMap<u16, oneshot::Sender<Result<Message, DotError>>>>,
    next_id: std::sync::atomic::AtomicU16,
    closed: AtomicBool,
}

impl PendingState {
    fn fail_all(&self, error: DotError) {
        self.closed.store(true, Ordering::Release);
        let pending = std::mem::take(
            &mut *self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for (_, tx) in pending {
            let _ = tx.send(Err(error.clone()));
        }
    }
}

struct DotConn {
    state: Arc<PendingState>,
    tx: mpsc::Sender<Vec<u8>>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
    id: u64,
}

impl DotConn {
    fn closed(&self) -> bool {
        self.state.closed.load(Ordering::Acquire)
    }

    async fn connect(cfg: Arc<DotConfig>, id: u64) -> Result<Arc<Self>, DotError> {
        let tcp = tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(cfg.server))
            .await
            .map_err(|_| DotError::Timeout)?
            .map_err(|e| DotError::Closed(format!("TCP connect to {} failed: {e}", cfg.server)))?;
        let _ = tcp.set_nodelay(true);
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&cfg.tls_config));
        let tls = tokio::time::timeout(
            cfg.connect_timeout,
            connector.connect(cfg.tls_name.clone(), tcp),
        )
        .await
        .map_err(|_| DotError::Timeout)?
        .map_err(|e| DotError::Closed(format!("TLS handshake with {} failed: {e}", cfg.server)))?;
        debug!("DoT connection #{} established to {}", id, cfg.server);

        let (mut reader, mut writer) = tokio::io::split(tls);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
        let state = Arc::new(PendingState {
            pending: std::sync::Mutex::new(HashMap::new()),
            next_id: std::sync::atomic::AtomicU16::new(1),
            closed: AtomicBool::new(false),
        });

        let write_state = Arc::clone(&state);
        let write_task = tokio::spawn(async move {
            while let Some(wire) = rx.recv().await {
                if wire.len() > u16::MAX as usize {
                    write_state
                        .fail_all(DotError::Protocol("DNS message exceeds 65535 bytes".into()));
                    break;
                }
                let len = (wire.len() as u16).to_be_bytes();
                if let Err(err) = async {
                    writer.write_all(&len).await?;
                    writer.write_all(&wire).await?;
                    writer.flush().await
                }
                .await
                {
                    write_state.fail_all(DotError::Closed(format!("DoT write failed: {err}")));
                    break;
                }
            }
            write_state.fail_all(DotError::Closed("DoT writer stopped".into()));
        });

        let read_state = Arc::clone(&state);
        let read_task = tokio::spawn(async move {
            loop {
                let mut len_buf = [0u8; 2];
                if let Err(err) = reader.read_exact(&mut len_buf).await {
                    read_state.fail_all(DotError::Closed(format!("DoT read failed: {err}")));
                    break;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                if len < 12 {
                    read_state.fail_all(DotError::Protocol(format!(
                        "DoT peer sent impossible DNS message length {len}"
                    )));
                    break;
                }
                let mut body = vec![0u8; len];
                if let Err(err) = reader.read_exact(&mut body).await {
                    read_state.fail_all(DotError::Closed(format!("DoT read failed: {err}")));
                    break;
                }
                let message = match Message::from_vec(&body) {
                    Ok(message) => message,
                    Err(err) => {
                        read_state.fail_all(DotError::Protocol(format!(
                            "malformed DNS-over-TLS message: {err}"
                        )));
                        break;
                    }
                };
                let mut guard = read_state
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(sender) = guard.remove(&message.id()) {
                    let _ = sender.send(Ok(message));
                }
            }
            read_state.closed.store(true, Ordering::Release);
        });

        Ok(Arc::new(Self {
            state,
            tx,
            tasks: std::sync::Mutex::new(vec![write_task, read_task]),
            id,
        }))
    }

    async fn query(&self, mut message: Message, timeout: Duration) -> Result<Message, DotError> {
        let (id, tx_response) = {
            let mut pending = self
                .state
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.state.closed.load(Ordering::Acquire) {
                return Err(DotError::Closed("connection is closed".into()));
            }
            let mut id = self.state.next_id.fetch_add(1, Ordering::Relaxed);
            let mut tries = 0;
            while pending.contains_key(&id) {
                id = self.state.next_id.fetch_add(1, Ordering::Relaxed);
                tries += 1;
                if tries > 512 {
                    return Err(DotError::Closed("too many in-flight DNS queries".into()));
                }
            }
            let (tx_response, rx_response) = oneshot::channel();
            pending.insert(id, tx_response);
            (id, rx_response)
        };
        message.set_id(id);
        let wire = match message.to_vec() {
            Ok(wire) => wire,
            Err(err) => {
                self.state
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .remove(&id);
                return Err(DotError::Protocol(format!(
                    "failed to encode DNS query: {err}"
                )));
            }
        };
        if self.tx.send(wire).await.is_err() {
            self.state
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
            return Err(DotError::Closed("DoT writer unavailable".into()));
        }
        match tokio::time::timeout(timeout, tx_response).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(DotError::Closed("DNS response waiter dropped".into())),
            Err(_) => {
                self.state
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .remove(&id);
                Err(DotError::Timeout)
            }
        }
    }

    fn fail(&self, error: DotError) {
        self.state.fail_all(error);
    }
}

impl Drop for DotConn {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        if let Ok(tasks) = self.tasks.lock() {
            for task in tasks.iter() {
                task.abort();
            }
        }
        debug!("DoT connection #{} closed", self.id);
    }
}

/// Parse the CLI's `--dns-tls` value: an IP literal with optional port.
pub fn parse_dot_server(raw: &str) -> anyhow::Result<SocketAddr> {
    let raw = raw.trim();
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, 853));
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<std::net::Ipv6Addr>() {
            return Ok(SocketAddr::new(std::net::IpAddr::V6(ip), 853));
        }
    }
    anyhow::bail!(
        "--dns-tls must be an IP literal with optional port, e.g. 8.8.8.8:853 or [2001:4860:4860::8888]:853"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_parser_requires_ip_literal() {
        assert_eq!(
            parse_dot_server("8.8.8.8").unwrap(),
            "8.8.8.8:853".parse().unwrap()
        );
        assert_eq!(
            parse_dot_server("8.8.8.8:8853").unwrap(),
            "8.8.8.8:8853".parse().unwrap()
        );
        assert_eq!(
            parse_dot_server("[2001:4860:4860::8888]").unwrap(),
            "[2001:4860:4860::8888]:853".parse().unwrap()
        );
        assert!(parse_dot_server("dns.google").is_err());
    }
}
