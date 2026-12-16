//! HTTP/1.x forward proxy on the same port as SOCKS5.
//!
//! * `CONNECT host:port` tunnels arbitrary TCP (including TLS). In fast-connect
//!   mode the 200 response is emitted after DNS + WARP readiness, without
//!   waiting for the destination's TCP handshake.
//! * Plain `http://` requests are forwarded with streaming request and response
//!   bodies (never buffered wholesale), via marked kernel sockets routed into TUN.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_TYPE, HOST, HeaderMap, HeaderName, TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::{debug, warn};

use super::upstream::{FastConnect, connect_any};
use super::{ProxyContext, ProxyFailure, resolve_target_addrs};
use crate::proxy::relay::splice_bidirectional;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

pub async fn serve(
    stream: TcpStream,
    _peer: SocketAddr,
    ctx: Arc<ProxyContext>,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let handshake_timeout = ctx.handshake_timeout;
    let service_ctx = Arc::clone(&ctx);
    let permit = Arc::new(permit);
    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&service_ctx);
        let permit = Arc::clone(&permit);
        async move { Ok::<Response<ProxyBody>, Infallible>(handle_request(req, ctx, permit).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(handshake_timeout)
        .max_buf_size(256 * 1024)
        .preserve_header_case(true);
    builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
        .context("HTTP proxy connection failed")?;
    Ok(())
}

async fn handle_request(
    req: Request<Incoming>,
    ctx: Arc<ProxyContext>,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Response<ProxyBody> {
    if req.method() == Method::CONNECT {
        handle_connect(req, ctx, permit).await
    } else {
        handle_plain_http(req, ctx, permit).await
    }
}

fn empty_body() -> ProxyBody {
    Full::new(Bytes::new())
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync()
}

fn incoming_body(body: Incoming) -> ProxyBody {
    body.map_err(|err| -> BoxError { Box::new(err) })
        .boxed_unsync()
}

fn text_response(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::copy_from_slice(message.as_bytes()))
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(CONNECTION, http::HeaderValue::from_static("close"));
    resp
}

fn failure_response(err: &ProxyFailure) -> Response<ProxyBody> {
    match err {
        ProxyFailure::Dns(dns) => text_response(
            StatusCode::BAD_GATEWAY,
            &format!("proxy DNS resolution failed: {dns}\n"),
        ),
        ProxyFailure::Tunnel(tunnel) => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("WARP tunnel unavailable: {tunnel}\n"),
        ),
    }
}

fn connect_error_response(err: &std::io::Error) -> Response<ProxyBody> {
    if err.kind() == std::io::ErrorKind::TimedOut {
        text_response(StatusCode::GATEWAY_TIMEOUT, "upstream connect timed out\n")
    } else {
        text_response(
            StatusCode::BAD_GATEWAY,
            &format!("upstream connect failed: {err}\n"),
        )
    }
}

async fn handle_connect(
    req: Request<Incoming>,
    ctx: Arc<ProxyContext>,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Response<ProxyBody> {
    let Some((host, port)) = connect_authority(&req) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "CONNECT requires an authority-form host:port request target\n",
        );
    };
    let addresses = match resolve_target_addrs(&ctx, &host).await {
        Ok(addresses) => addresses,
        Err(err) => {
            debug!("HTTP CONNECT {host}:{port} rejected: {err}");
            return failure_response(&err);
        }
    };

    if ctx.fast_connect {
        let upstream = FastConnect::start(&ctx.upstream, &addresses, port);
        let on_upgrade = hyper::upgrade::on(req);
        let timeout = ctx.connect_timeout;
        let use_splice = ctx.use_splice;
        tokio::spawn(async move {
            let _permit = permit;
            let (upgraded, upstream) = tokio::join!(on_upgrade, upstream.finish(timeout));
            match (upgraded, upstream) {
                (Ok(upgraded), Ok(upstream)) => {
                    if let Err(err) = relay(upgraded, upstream, use_splice).await {
                        debug!("HTTP CONNECT {host}:{port} relay ended: {err:#}");
                    }
                }
                (Err(err), _) => debug!("HTTP CONNECT upgrade failed: {err}"),
                (_, Err(err)) => {
                    warn!("HTTP fast CONNECT {host}:{port} failed after 200 reply: {err}")
                }
            }
        });
        let mut resp = Response::new(empty_body());
        *resp.status_mut() = StatusCode::OK;
        resp
    } else {
        let upstream = match connect_any(&ctx.upstream, &addresses, port, ctx.connect_timeout).await
        {
            Ok(upstream) => upstream,
            Err(err) => {
                debug!("HTTP CONNECT {host}:{port} failed: {err}");
                return connect_error_response(&err);
            }
        };
        let on_upgrade = hyper::upgrade::on(req);
        let use_splice = ctx.use_splice;
        tokio::spawn(async move {
            let _permit = permit;
            match on_upgrade.await {
                Ok(upgraded) => {
                    if let Err(err) = relay(upgraded, upstream, use_splice).await {
                        debug!("HTTP CONNECT {host}:{port} relay ended: {err:#}");
                    }
                }
                Err(err) => debug!("HTTP CONNECT upgrade failed: {err}"),
            }
        });
        let mut resp = Response::new(empty_body());
        *resp.status_mut() = StatusCode::OK;
        resp
    }
}

async fn relay(client: Upgraded, mut upstream: TcpStream, use_splice: bool) -> Result<()> {
    let _ = upstream.set_nodelay(true);
    if !use_splice {
        let mut client = TokioIo::new(client);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }
    match client.downcast::<TokioIo<TcpStream>>() {
        Ok(parts) => {
            // Bytes the client sent immediately after its CONNECT request
            // (e.g. TLS ClientHello in a fast-connect handshake) were read
            // into hyper's upgrade buffer. Forward those first, then splice
            // every remaining byte in kernel pages.
            if !parts.read_buf.is_empty() {
                upstream
                    .write_all(&parts.read_buf)
                    .await
                    .context("failed to forward HTTP CONNECT early bytes")?;
            }
            let client = parts.io.into_inner();
            splice_bidirectional(&client, &upstream)
                .await
                .context("HTTP CONNECT splice relay failed")?;
        }
        Err(upgraded) => {
            // Defensive fallback: if hyper ever changes its upgrade wrapper
            // type, correct byte relay wins over the zero-copy optimization.
            let mut client = TokioIo::new(upgraded);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
    }
    Ok(())
}

/// Extract (host, port) from a CONNECT request's authority-form URI.
fn connect_authority(req: &Request<Incoming>) -> Option<(String, u16)> {
    let uri = req.uri();
    let host = uri.host()?;
    if host.is_empty() {
        return None;
    }
    let port = uri.port_u16().unwrap_or(443);
    // http::Uri::host() omits IPv6 brackets. Keep the hostname verbatim
    // otherwise; DNS/IDNA validation happens in the DoT resolver.
    Some((host.to_owned(), port))
}

async fn handle_plain_http(
    req: Request<Incoming>,
    ctx: Arc<ProxyContext>,
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Response<ProxyBody> {
    if req.headers().contains_key(UPGRADE) {
        return text_response(
            StatusCode::NOT_IMPLEMENTED,
            "protocol upgrades on non-CONNECT requests are not supported\n",
        );
    }
    let uri = req.uri().clone();
    if uri.scheme_str() != Some("http") {
        return text_response(
            StatusCode::BAD_REQUEST,
            "plain HTTP proxy requests need an absolute http:// URI; use CONNECT for https\n",
        );
    }
    let Some(host) = uri.host().map(str::to_owned) else {
        return text_response(StatusCode::BAD_REQUEST, "absolute URI has no host\n");
    };
    let port = uri.port_u16().unwrap_or(80);
    let origin = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    let addresses = match resolve_target_addrs(&ctx, &host).await {
        Ok(addresses) => addresses,
        Err(err) => return failure_response(&err),
    };
    let upstream = match connect_any(&ctx.upstream, &addresses, port, ctx.connect_timeout).await {
        Ok(upstream) => upstream,
        Err(err) => return connect_error_response(&err),
    };

    let (mut sender, connection) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .max_buf_size(256 * 1024)
        .handshake::<_, Incoming>(TokioIo::new(upstream))
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream HTTP handshake failed: {err}\n"),
            );
        }
    };
    let conn_host = host.clone();
    tokio::spawn(async move {
        if let Err(err) = connection.await {
            debug!("upstream HTTP connection for {conn_host}:{port} ended: {err}");
        }
    });

    let (mut parts, body) = req.into_parts();
    match origin.parse() {
        Ok(uri) => parts.uri = uri,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "invalid request target\n"),
    }
    sanitize_hop_by_hop(&mut parts.headers);
    // The Expect handshake is handled locally while streaming the body; the
    // origin does not need a second 100-continue exchange.
    parts.headers.remove(http::header::EXPECT);
    if !parts.headers.contains_key(HOST) {
        let host_value = if port == 80 {
            host.clone()
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if let Ok(value) = http::HeaderValue::from_str(&host_value) {
            parts.headers.insert(HOST, value);
        }
    }
    let upstream_request = Request::from_parts(parts, body);
    let response = match sender.send_request(upstream_request).await {
        Ok(response) => response,
        Err(err) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream HTTP request failed: {err}\n"),
            );
        }
    };
    let (mut rparts, body) = response.into_parts();
    sanitize_hop_by_hop(&mut rparts.headers);
    // The Incoming body is already de-chunked by hyper; removing hop framing
    // lets the server-side hyper choose correct framing for this client.
    rparts.headers.remove(TRANSFER_ENCODING);
    Response::from_parts(rparts, incoming_body(body))
}

/// Remove RFC 9110 hop-by-hop fields plus headers nominated by Connection.
fn sanitize_hop_by_hop(headers: &mut HeaderMap) {
    let mut nominated = Vec::new();
    if let Some(connection) = headers.get(CONNECTION) {
        if let Ok(value) = connection.to_str() {
            for token in value.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                    nominated.push(name);
                }
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for static_name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "transfer-encoding",
    ] {
        headers.remove(HeaderName::from_bytes(static_name.as_bytes()).expect("static header name"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_by_hop_removed_including_connection_tokens() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, "keep-alive, X-Custom-Hop".parse().unwrap());
        h.insert("x-custom-hop", "secret".parse().unwrap());
        h.insert("proxy-connection", "keep-alive".parse().unwrap());
        h.insert(http::header::CONTENT_LENGTH, "10".parse().unwrap());
        h.insert(HOST, "example.com".parse().unwrap());
        sanitize_hop_by_hop(&mut h);
        assert!(!h.contains_key("x-custom-hop"));
        assert!(!h.contains_key("proxy-connection"));
        assert!(h.contains_key(http::header::CONTENT_LENGTH));
        assert!(h.contains_key(HOST));
    }
}
