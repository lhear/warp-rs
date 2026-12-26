//! Proxy hostname resolution over the configured DNS-over-TLS transport.
//!
//! Only A/AAAA lookups for proxy destinations are served here. Queries carry an
//! optional RFC 7871 EDNS Client Subnet option. Any IPv4 subnet is normalized
//! and encoded as exactly `/24`, regardless of the prefix length supplied by
//! the operator; IPv6 prefixes are masked and configurable.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{Name, RData, RecordType};
use moka::future::Cache;
use thiserror::Error;
use tracing::debug;

use crate::dot::{DnsTransport, DotError};

#[derive(Debug, Clone, Error)]
pub enum DnsError {
    #[error("invalid hostname: {0}")]
    InvalidName(String),
    #[error("DNS lookup failed: {0}")]
    Transport(String),
    #[error("DNS name does not exist: {0}")]
    NoSuchName(String),
    #[error("DNS name has no usable addresses: {0}")]
    NoRecords(String),
    #[error("DNS resolver error for {name}: {detail}")]
    ServerFailure { name: String, detail: String },
}

impl From<DotError> for DnsError {
    fn from(err: DotError) -> Self {
        DnsError::Transport(err.to_string())
    }
}

/// One EDNS Client Subnet value, already normalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcsSubnet {
    address: IpAddr,
    prefix: u8,
}

impl EcsSubnet {
    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Parse an IPv4 or IPv6 address/CIDR. IPv4 always becomes the containing
    /// `/24`, even if the input had another prefix (or no prefix at all).
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        let mut pieces = trimmed.split('/');
        let ip_part = pieces.next().unwrap_or_default();
        let prefix_part = pieces.next();
        if pieces.next().is_some() {
            anyhow::bail!("invalid ECS subnet {raw:?}");
        }
        if ip_part.is_empty() {
            anyhow::bail!("empty ECS subnet");
        }
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid ECS address {ip_part:?}"))?;
        let supplied_prefix = match prefix_part {
            Some(p) => Some(
                p.parse::<u8>()
                    .map_err(|_| anyhow::anyhow!("invalid ECS prefix length {p:?}"))?,
            ),
            None => None,
        };
        match ip {
            IpAddr::V4(v4) => {
                if let Some(prefix) = supplied_prefix {
                    if prefix > 32 {
                        anyhow::bail!("IPv4 ECS prefix must be between 0 and 32");
                    }
                }
                // RFC 7871 operators routinely select a /24 for IPv4. Keep the
                // invariant unconditionally: the address and mask sent are /24.
                let masked = Ipv4Addr::from(u32::from(v4) & 0xffff_ff00);
                Ok(Self {
                    address: IpAddr::V4(masked),
                    prefix: 24,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = supplied_prefix.unwrap_or(56);
                if prefix > 128 {
                    anyhow::bail!("IPv6 ECS prefix must be between 0 and 128");
                }
                let masked = if prefix == 0 {
                    0u128
                } else {
                    u128::from(v6) & (u128::MAX << (128 - prefix))
                };
                Ok(Self {
                    address: IpAddr::V6(Ipv6Addr::from(masked)),
                    prefix,
                })
            }
        }
    }
}

impl std::fmt::Display for EcsSubnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// A cached, immutable resolution result.
#[derive(Debug)]
pub struct Resolved {
    pub addresses: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct DnsResolver {
    transport: Arc<dyn DnsTransport>,
    ecs: Option<EcsSubnet>,
    query_ipv6: bool,
    cache: Cache<Name, Arc<Resolved>>,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("ecs", &self.ecs)
            .field("query_ipv6", &self.query_ipv6)
            .field("cache_entries", &self.cache.entry_count())
            .finish()
    }
}

impl DnsResolver {
    pub fn new(
        transport: Arc<dyn DnsTransport>,
        ecs: Option<EcsSubnet>,
        query_ipv6: bool,
        cache_capacity: u64,
    ) -> Self {
        let cache = Cache::builder().max_capacity(cache_capacity.max(1)).build();
        Self {
            transport,
            ecs,
            query_ipv6,
            cache,
        }
    }

    pub fn ecs(&self) -> Option<EcsSubnet> {
        self.ecs
    }

    /// Resolve a proxy target host through DoT, using the TTL-aware,
    /// single-flight cache. IP literals should be handled by the caller and
    /// are intentionally not recognized here.
    pub async fn resolve(&self, host: &str) -> Result<Arc<Resolved>, DnsError> {
        let name = normalize_name(host)?;
        if let Some(hit) = self.cache.get(&name).await {
            if hit.expires_at > Instant::now() {
                return Ok(hit);
            }
            self.cache.invalidate(&name).await;
        }

        let transport = Arc::clone(&self.transport);
        let ecs = self.ecs;
        let query_ipv6 = self.query_ipv6;
        let lookup_name = name.clone();
        let key = name;
        self.cache
            .try_get_with(key, async move {
                let v4 = query_family(
                    Arc::clone(&transport),
                    ecs,
                    lookup_name.clone(),
                    RecordType::A,
                );
                let (v4, v6) = if query_ipv6 {
                    let v6 = query_family(
                        Arc::clone(&transport),
                        ecs,
                        lookup_name.clone(),
                        RecordType::AAAA,
                    );
                    tokio::join!(v4, v6)
                } else {
                    (v4.await, Err(DnsError::NoRecords(lookup_name.to_string())))
                };

                let (mut addresses, ttl_seconds) = combine_families(v4, v6)?;
                addresses.dedup();
                if addresses.is_empty() {
                    return Err(DnsError::NoRecords(lookup_name.to_string()));
                }
                let ttl = Duration::from_secs(u64::from(ttl_seconds.clamp(1, 3600)));
                Ok(Arc::new(Resolved {
                    addresses,
                    expires_at: Instant::now() + ttl,
                }))
            })
            .await
            .map_err(|err| (*err).clone())
    }
}

fn normalize_name(host: &str) -> Result<Name, DnsError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(DnsError::InvalidName("empty hostname".into()));
    }
    if host.len() > 253 {
        return Err(DnsError::InvalidName(format!(
            "hostname is {} bytes",
            host.len()
        )));
    }
    let fqdn = if host.ends_with('.') {
        host.to_owned()
    } else {
        format!("{host}.")
    };
    Name::from_utf8(&fqdn)
        .map(|name| name.to_lowercase())
        .map_err(|e| DnsError::InvalidName(format!("{host}: {e}")))
}

fn make_query(name: &Name, record_type: RecordType, ecs: Option<EcsSubnet>) -> Message {
    let mut message = Message::new();
    message
        .set_id(0)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    message.add_query(Query::query(name.clone(), record_type));
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    if let Some(subnet) = ecs {
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                subnet.address(),
                subnet.prefix(),
                0,
            )));
    }
    message.set_edns(edns);
    message
}

/// Query one RR type, retrying only transient server-side failures. Returns
/// the addresses in wire order and the smallest relevant TTL in seconds.
async fn query_family(
    transport: Arc<dyn DnsTransport>,
    ecs: Option<EcsSubnet>,
    name: Name,
    record_type: RecordType,
) -> Result<(Vec<IpAddr>, u32), DnsError> {
    let query = make_query(&name, record_type, ecs);
    let mut last_failure = None;
    for attempt in 0..2 {
        let response = transport.query(query.clone()).await?;
        validate_response(&query, &response, &name)?;

        match response.response_code() {
            ResponseCode::NoError => {
                let (addresses, ttl) = extract_addresses(&response, record_type);
                if addresses.is_empty() {
                    return Err(DnsError::NoRecords(name.to_string()));
                }
                return Ok((addresses, ttl));
            }
            ResponseCode::NXDomain => return Err(DnsError::NoSuchName(name.to_string())),
            code @ (ResponseCode::ServFail | ResponseCode::Refused) => {
                debug!(
                    "DoT resolver returned {:?} for {} {:?} (attempt {})",
                    code,
                    name,
                    record_type,
                    attempt + 1
                );
                last_failure = Some(DnsError::ServerFailure {
                    name: name.to_string(),
                    detail: format!("{code:?}"),
                });
            }
            other => {
                return Err(DnsError::ServerFailure {
                    name: name.to_string(),
                    detail: format!("{other:?}"),
                });
            }
        }
    }
    Err(last_failure.unwrap_or_else(|| DnsError::NoRecords(name.to_string())))
}

fn validate_response(query: &Message, response: &Message, name: &Name) -> Result<(), DnsError> {
    // DotClient assigns the wire ID per in-flight query and matches the reply
    // against it, so the original template's ID (usually zero) is irrelevant
    // here. Verify header shape and the echoed question instead.
    let question_matches = match (query.queries().first(), response.queries().first()) {
        (Some(expected), Some(actual)) => {
            expected.name() == actual.name() && expected.query_type() == actual.query_type()
        }
        // Some resolvers omit the question in error answers; the header and
        // message-ID demux remain authoritative.
        _ => true,
    };
    if response.message_type() != MessageType::Response
        || response.op_code() != OpCode::Query
        || !question_matches
    {
        return Err(DnsError::ServerFailure {
            name: name.to_string(),
            detail: "response header does not match query".into(),
        });
    }
    if response.truncated() {
        // DNS over TLS uses a stream transport; truncation is nonsensical and
        // retrying on the same channel helps only if an intermediary is buggy.
        return Err(DnsError::ServerFailure {
            name: name.to_string(),
            detail: "truncated DNS response over TLS".into(),
        });
    }
    Ok(())
}

fn extract_addresses(response: &Message, record_type: RecordType) -> (Vec<IpAddr>, u32) {
    let mut addresses = Vec::new();
    let mut ttl = u32::MAX;
    let mut saw_relevant = false;
    for record in response.answers() {
        match (record_type, record.data()) {
            (RecordType::A, RData::A(a)) => {
                saw_relevant = true;
                ttl = ttl.min(record.ttl());
                push_unique(&mut addresses, IpAddr::V4(a.0));
            }
            (RecordType::AAAA, RData::AAAA(aaaa)) => {
                saw_relevant = true;
                ttl = ttl.min(record.ttl());
                push_unique(&mut addresses, IpAddr::V6(aaaa.0));
            }
            (_, RData::CNAME(_)) => {
                // TTL of the alias chain bounds cache freshness as well.
                ttl = ttl.min(record.ttl());
            }
            _ => {}
        }
    }
    if !saw_relevant || ttl == u32::MAX {
        ttl = 0;
    }
    (addresses, ttl)
}

fn push_unique(out: &mut Vec<IpAddr>, ip: IpAddr) {
    if !out.contains(&ip) {
        out.push(ip);
    }
}

fn combine_families(
    v4: Result<(Vec<IpAddr>, u32), DnsError>,
    v6: Result<(Vec<IpAddr>, u32), DnsError>,
) -> Result<(Vec<IpAddr>, u32), DnsError> {
    match (v4, v6) {
        (Ok((a, ta)), Ok((b, tb))) => {
            // RFC 8305-style interleaving with IPv6 first. --no-ipv6 skips the
            // AAAA query (v6 is Err here), so an IPv6 candidate is present only
            // when the operator allows IPv6; the first connect attempt should
            // use it, with the best IPv4 candidate staggered right behind as
            // the fallback instead of exhausting all IPv6 SYNs first.
            let mut interleaved = Vec::with_capacity(a.len() + b.len());
            let mut v6 = b.into_iter();
            let mut v4 = a.into_iter();
            loop {
                match (v6.next(), v4.next()) {
                    (Some(ip6), Some(ip4)) => {
                        push_unique(&mut interleaved, ip6);
                        push_unique(&mut interleaved, ip4);
                    }
                    (Some(ip6), None) => push_unique(&mut interleaved, ip6),
                    (None, Some(ip4)) => push_unique(&mut interleaved, ip4),
                    (None, None) => break,
                }
            }
            Ok((interleaved, ta.min(tb)))
        }
        (Ok((a, t)), Err(_)) => Ok((a, t)),
        (Err(e4), Ok((b, tb))) => {
            // A missing AAAA record is normal on IPv4-only targets; A's
            // NXDOMAIN dominates. If A failed transiently but AAAA worked,
            // still return the available family.
            if matches!(e4, DnsError::NoSuchName(_)) && b.is_empty() {
                Err(e4)
            } else {
                Ok((b, tb))
            }
        }
        (Err(e4), Err(e6)) => {
            // Prefer a definitive negative answer over a secondary family's
            // NODATA (which is also negative); otherwise surface IPv4's error.
            match (&e4, &e6) {
                (DnsError::NoSuchName(_), _) => Err(e4),
                (_, DnsError::NoSuchName(_)) => Err(e6),
                _ => Err(e4),
            }
        }
    }
}

/// Utility for code that already has an `IpAddr` textual representation.
pub fn parse_host_ip(host: &str) -> Option<IpAddr> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    IpAddr::from_str(h).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::opt::EdnsCode;
    use hickory_proto::rr::rdata::{A, AAAA};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Mutex;

    struct MockTransport {
        seen: Mutex<Vec<Message>>,
        mode: MockMode,
        calls: AtomicUsize,
    }

    enum MockMode {
        Static,
        NxDomain,
        DelayedSingleFlight,
    }

    #[async_trait]
    impl DnsTransport for MockTransport {
        async fn query(&self, message: Message) -> Result<Message, DotError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            {
                let mut seen = self.seen.lock().await;
                seen.push(message.clone());
            }
            if let MockMode::DelayedSingleFlight = self.mode {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            if let MockMode::NxDomain = self.mode {
                let mut out = Message::new();
                out.set_id(message.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(OpCode::Query)
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::NXDomain);
                return Ok(out);
            }
            let q = message.query().unwrap();
            let mut out = Message::new();
            out.set_id(message.id())
                .set_message_type(MessageType::Response)
                .set_op_code(OpCode::Query)
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError);
            if q.query_type() == RecordType::A {
                out.add_answer(Record::from_rdata(
                    q.name().clone(),
                    120,
                    RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                ));
            } else if q.query_type() == RecordType::AAAA {
                out.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::AAAA(AAAA("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())),
                ));
            }
            let _ = n;
            Ok(out)
        }
    }

    fn mock(mode: MockMode) -> Arc<MockTransport> {
        Arc::new(MockTransport {
            seen: Mutex::new(Vec::new()),
            mode,
            calls: AtomicUsize::new(0),
        })
    }

    #[test]
    fn ecs_ipv4_always_normalizes_to_24() {
        let a = EcsSubnet::parse("203.0.113.123/32").unwrap();
        assert_eq!(a.address().to_string(), "203.0.113.0");
        assert_eq!(a.prefix(), 24);
        let b = EcsSubnet::parse("203.0.113.77/16").unwrap();
        assert_eq!(b.address(), a.address());
        assert_eq!(b.prefix(), 24);
        let c = EcsSubnet::parse("203.0.113.77").unwrap();
        assert_eq!(c, a);
        assert_eq!(a.to_string(), "203.0.113.0/24");
        assert!(EcsSubnet::parse("203.0.113.77/33").is_err());
        assert!(EcsSubnet::parse("203.0.113.77/24/extra").is_err());
        assert!(EcsSubnet::parse("203.0.113.77/abc").is_err());
    }

    #[test]
    fn ecs_ipv6_is_masked_and_configurable() {
        let a = EcsSubnet::parse("2001:db8:abcd:ef12::1/48").unwrap();
        assert_eq!(a.address().to_string(), "2001:db8:abcd::");
        assert_eq!(a.prefix(), 48);
        assert_eq!(EcsSubnet::parse("2001:db8::1").unwrap().prefix(), 56);
        assert!(EcsSubnet::parse("2001:db8::1/129").is_err());
        assert!(EcsSubnet::parse("not-an-ip").is_err());
    }

    #[test]
    fn query_wire_carries_ecs_only_slash_24() {
        let ecs = EcsSubnet::parse("203.0.113.200/24").unwrap();
        let name = normalize_name("Example.COM").unwrap();
        let msg = make_query(&name, RecordType::A, Some(ecs));
        let wire = msg.to_vec().unwrap();
        let parsed = Message::from_vec(&wire).unwrap();
        let edns = parsed.extensions().as_ref().expect("EDNS0 OPT present");
        match edns.options().get(EdnsCode::Subnet) {
            Some(EdnsOption::Subnet(subnet)) => {
                assert_eq!(subnet.addr().to_string(), "203.0.113.0");
                assert_eq!(subnet.source_prefix(), 24);
            }
            other => panic!("missing ECS option: {other:?}"),
        }
        assert_eq!(parsed.queries()[0].name().to_string(), "example.com.");
    }

    #[tokio::test]
    async fn resolver_queries_dot_with_ecs_and_returns_addresses() {
        let transport = mock(MockMode::Static);
        let ecs = EcsSubnet::parse("192.0.2.123/24").unwrap();
        let resolver = DnsResolver::new(transport.clone(), Some(ecs), false, 64);
        let answer = resolver.resolve("example.org").await.unwrap();
        assert_eq!(
            answer.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
        let seen = transport.seen.lock().await;
        let edns = seen[0].extensions().as_ref().unwrap();
        assert!(matches!(
            edns.options().get(EdnsCode::Subnet),
            Some(EdnsOption::Subnet(subnet)) if subnet.source_prefix() == 24 && subnet.addr().to_string() == "192.0.2.0"
        ));
        assert_eq!(seen[0].query().unwrap().name().to_string(), "example.org.");
    }

    #[tokio::test]
    async fn cache_prevents_duplicate_queries() {
        let transport = mock(MockMode::Static);
        let resolver = DnsResolver::new(transport.clone(), None, false, 64);
        let _ = resolver.resolve("cache.example").await.unwrap();
        let _ = resolver.resolve("CACHE.example.").await.unwrap();
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_same_name_is_single_flight() {
        let transport = mock(MockMode::DelayedSingleFlight);
        let resolver = DnsResolver::new(transport.clone(), None, false, 64);
        let (a, b, c) = tokio::join!(
            resolver.resolve("flight.example"),
            resolver.resolve("flight.example"),
            resolver.resolve("flight.example")
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ipv6_resolution_is_opt_in_and_preferred_when_available() {
        let transport = mock(MockMode::Static);
        let resolver = DnsResolver::new(transport.clone(), None, false, 32);
        let only_v4 = resolver.resolve("both.example").await.unwrap();
        assert!(only_v4.addresses.iter().all(IpAddr::is_ipv4));
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);

        let transport = mock(MockMode::Static);
        let resolver = DnsResolver::new(transport.clone(), None, true, 32);
        let both = resolver.resolve("both.example").await.unwrap();
        assert_eq!(both.addresses.len(), 2);
        assert!(both.addresses[0].is_ipv6());
        assert!(both.addresses[1].is_ipv4());
        assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn nxdomain_is_reported_not_cached_as_empty() {
        let transport = mock(MockMode::NxDomain);
        let resolver = DnsResolver::new(transport.clone(), None, false, 32);
        let err = resolver.resolve("missing.example").await.unwrap_err();
        assert!(matches!(err, DnsError::NoSuchName(_)));
        let _ = resolver.resolve("missing.example").await;
        assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn combined_families_interleave_ipv6_first_and_use_smallest_ttl() {
        let v4a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v4b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let v6a: IpAddr = "2001:db8::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8::2".parse().unwrap();
        let (out, ttl) =
            combine_families(Ok((vec![v4a, v4b], 300)), Ok((vec![v6a, v6b], 60))).unwrap();
        assert_eq!(out, vec![v6a, v4a, v6b, v4b]);
        assert_eq!(ttl, 60);
    }

    #[test]
    fn combined_families_use_available_family_only() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let no_records = || DnsError::NoRecords("example.".into());
        let (out, ttl) = combine_families(Ok((vec![v4], 300)), Err(no_records())).unwrap();
        assert_eq!(out, vec![v4]);
        assert_eq!(ttl, 300);
        let (out, ttl) = combine_families(Err(no_records()), Ok((vec![v6], 60))).unwrap();
        assert_eq!(out, vec![v6]);
        assert_eq!(ttl, 60);
    }
}
