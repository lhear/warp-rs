//! Cloudflare WARP account registration and MASQUE device enrollment.
//!
//! Only this control-plane setup uses `reqwest`'s normal HTTPS client. The
//! proxy data plane never calls the system resolver.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde_json::{Value, json};
use tracing::info;

use crate::config::{WarpConfig, parse_endpoint_ip};
use crate::crypto::{decode_private_key, encode_private_key, fill_random, generate_ec_keypair};

pub const API_URL: &str = "https://api.cloudflareclient.com";
pub const API_VERSION: &str = "v0a4471";
pub const DEFAULT_MODEL: &str = "PC";
pub const DEFAULT_LOCALE: &str = "en_US";

#[derive(Debug, Clone)]
pub struct RegisterOptions {
    pub model: String,
    pub locale: String,
    pub jwt: Option<String>,
    pub name: Option<String>,
    pub accept_tos: bool,
    pub force: bool,
}

fn headers() -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static("WARP for Android"));
    headers.insert("CF-Client-Version", HeaderValue::from_static("a-6.35-4471"));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    Ok(headers)
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .default_headers(headers()?)
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(40))
        .build()
        .context("failed to build HTTPS client")
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

fn sanitize_body(body: &str) -> String {
    let mut s: String = body.chars().take(768).collect();
    if body.chars().count() > 768 {
        s.push('…');
    }
    s.replace(['\r', '\n'], " ")
}

async fn check_response(resp: reqwest::Response, action: &str) -> Result<Value> {
    let status = resp.status();
    let body = resp
        .text()
        .await
        .with_context(|| format!("failed to read {action} response"))?;
    if !status.is_success() {
        bail!(
            "{action} failed with HTTP {status}: {}",
            sanitize_body(&body)
        );
    }
    serde_json::from_str(&body)
        .with_context(|| format!("{action} returned invalid JSON ({} bytes)", body.len()))
}

fn get_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |v, key| v.get(*key))
}

fn string_at(value: &Value, path: &[&str]) -> Option<String> {
    get_path(value, path)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
}

fn extract_device(value: &Value) -> Result<ExtractedDevice> {
    let peer = get_path(value, &["config", "peers"])
        .and_then(Value::as_array)
        .and_then(|peers| peers.first())
        .context("Cloudflare response did not contain config.peers[0]")?;

    let mut endpoint_v4 = string_at(peer, &["endpoint", "v4"]).unwrap_or_default();
    let endpoint_v6 = string_at(peer, &["endpoint", "v6"]).unwrap_or_default();
    // Some responses put an IPv6 literal into endpoint.v4 (or omit v4).
    let primary = if !endpoint_v4.is_empty() {
        endpoint_v4.clone()
    } else {
        endpoint_v6.clone()
    };
    if primary.is_empty() {
        bail!("Cloudflare response did not contain a MASQUE peer endpoint");
    }
    let primary_ip = parse_endpoint_ip(&primary)?;
    endpoint_v4 = primary_ip.to_string();
    let endpoint_v6 = if endpoint_v6.is_empty() {
        endpoint_v6
    } else {
        parse_endpoint_ip(&endpoint_v6)?.to_string()
    };

    let public_key = string_at(peer, &["public_key"])
        .context("Cloudflare response did not contain peer.public_key")?;
    let ipv4 = string_at(value, &["config", "interface", "addresses", "v4"])
        .context("Cloudflare response did not contain interface IPv4 address")?;
    let ipv6 = string_at(value, &["config", "interface", "addresses", "v6"])
        .context("Cloudflare response did not contain interface IPv6 address")?;
    let license = string_at(value, &["account", "license"]).unwrap_or_default();
    Ok(ExtractedDevice {
        public_key,
        endpoint_v4,
        endpoint_v6,
        ipv4,
        ipv6,
        license,
    })
}

struct ExtractedDevice {
    public_key: String,
    endpoint_v4: String,
    endpoint_v6: String,
    ipv4: String,
    ipv6: String,
    license: String,
}

/// Register a fresh WARP account, enroll an ECDSA P-256 MASQUE identity, and
/// atomically save the private configuration.
pub async fn register_and_save(opts: &RegisterOptions, config_path: &Path) -> Result<WarpConfig> {
    if !opts.accept_tos {
        bail!(
            "registration requires accepting Cloudflare's Terms of Service \
             (https://www.cloudflare.com/application/terms/); pass --accept-tos"
        );
    }
    if config_path.exists() && !opts.force {
        bail!(
            "config {} already exists; use --force to overwrite it",
            config_path.display()
        );
    }

    let client = http_client()?;
    let wg_public_key = STANDARD.encode(random_bytes::<32>()?);
    let serial = hex::encode(random_bytes::<8>()?);
    let now = rfc3339_now();
    let registration = json!({
        "key": wg_public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": now,
        "model": opts.model,
        "serial_number": serial,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": opts.locale,
    });

    let url = format!("{API_URL}/{API_VERSION}/reg");
    let mut request = client.post(&url).json(&registration);
    if let Some(jwt) = opts.jwt.as_deref().filter(|s| !s.is_empty()) {
        request = request.header("CF-Access-Jwt-Assertion", jwt);
    }
    info!("requesting a WARP registration");
    let account = check_response(
        request
            .send()
            .await
            .context("registration request failed")?,
        "registration",
    )
    .await?;
    let id = string_at(&account, &["id"]).context("registration response omitted device id")?;
    let token = string_at(&account, &["token"])
        .or_else(|| string_at(&account, &["access_token"]))
        .context("registration response omitted access token (a Zero Trust JWT may be required)")?;
    let registered = extract_device(&account).context("invalid registration response")?;

    info!("enrolling the P-256 MASQUE identity");
    let (private_der, public_der) = generate_ec_keypair()?;
    // Validate what will be written before using the network.
    let private_b64 = STANDARD.encode(&private_der);
    let signing = decode_private_key(&private_b64).context("generated key failed self-check")?;
    let _ = encode_private_key(&signing)?;

    let update = json!({
        "key": STANDARD.encode(&public_der),
        "key_type": "secp256r1",
        "tunnel_type": "masque",
        "name": opts.name.as_deref().unwrap_or(""),
    });
    let enroll_url = format!("{API_URL}/{API_VERSION}/reg/{id}");
    let response = client
        .patch(&enroll_url)
        .bearer_auth(&token)
        .json(&update)
        .send()
        .await
        .context("enrollment request failed")?;
    let updated = check_response(response, "enrollment").await?;
    let enrolled = extract_device(&updated).unwrap_or(ExtractedDevice {
        public_key: registered.public_key,
        endpoint_v4: registered.endpoint_v4,
        endpoint_v6: registered.endpoint_v6,
        ipv4: registered.ipv4,
        ipv6: registered.ipv6,
        license: registered.license,
    });

    let cfg = WarpConfig {
        private_key: private_b64,
        endpoint_v4: enrolled.endpoint_v4,
        endpoint_v6: enrolled.endpoint_v6,
        endpoint_pub_key: enrolled.public_key,
        license: enrolled.license,
        id,
        access_token: token,
        ipv4: enrolled
            .ipv4
            .parse()
            .context("Cloudflare returned an invalid IPv4 address")?,
        ipv6: enrolled
            .ipv6
            .parse()
            .context("Cloudflare returned an invalid IPv6 address")?,
    };
    cfg.validate()?;
    cfg.save_private(config_path)?;
    info!(
        "saved private WARP configuration to {}",
        config_path.display()
    );
    Ok(cfg)
}

fn rfc3339_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = now.as_secs() as i64;
    let days = total_secs.div_euclid(86_400);
    let secs = total_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let millis = now.subsec_millis();
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}+00:00",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Convert days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_shape_matches_cloudflare_clients() {
        let now = rfc3339_now();
        assert!(now.contains('T'), "{now}");
        assert!(now.ends_with("+00:00"), "{now}");
        assert_eq!(now.len(), 29, "{now}");
        assert_eq!(&now[10..11], "T");
    }

    #[test]
    fn civil_conversion() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn endpoint_extraction_accepts_ipv6_in_v4_slot() {
        let value = json!({
            "account": {"license": "lic"},
            "config": {
                "peers": [{"public_key": "pin", "endpoint": {"v4": "[2606:4700:103::2]:0", "v6": "[2606:4700:102::2]:0"}}],
                "interface": {"addresses": {"v4": "172.16.0.3", "v6": "2606:4700:110::4"}}
            }
        });
        let device = extract_device(&value).unwrap();
        assert_eq!(device.endpoint_v4, "2606:4700:103::2");
        assert_eq!(device.endpoint_v6, "2606:4700:102::2");
        assert_eq!(device.ipv4, "172.16.0.3");
    }
}
