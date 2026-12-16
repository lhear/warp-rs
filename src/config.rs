//! On-disk WARP registration configuration.
//!
//! The JSON layout is deliberately compatible with the configuration files
//! written by the Go and Rust `usque` clients, so existing enrolled identities
//! can be reused. It contains private key material and is always written with
//! mode `0600`.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpConfig {
    /// Base64 PKCS#8 (or SEC1) DER encoding of the enrolled P-256 identity key.
    pub private_key: String,
    /// Cloudflare HTTP/3 MASQUE endpoint. Despite the historical field name,
    /// this may hold either an IPv4 or an IPv6 literal.
    pub endpoint_v4: String,
    #[serde(default)]
    pub endpoint_v6: String,
    /// PEM SubjectPublicKeyInfo pin for the MASQUE server certificate.
    pub endpoint_pub_key: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub id: String,
    #[serde(default, rename = "access_token")]
    pub access_token: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

impl fmt::Debug for WarpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarpConfig")
            .field("private_key", &"<redacted>")
            .field("endpoint_v4", &self.endpoint_v4)
            .field("endpoint_v6", &self.endpoint_v6)
            .field("endpoint_pub_key", &"<pinned SPKI>")
            .field("license", &self.license)
            .field("id", &self.id)
            .field("access_token", &"<redacted>")
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .finish()
    }
}

impl WarpConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes =
            fs::read(path).with_context(|| format!("failed to read config {}", path.display()))?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let key = self.private_key.trim();
        if key.is_empty() {
            bail!("config private_key is empty");
        }
        if self.endpoint_v4.trim().is_empty() && self.endpoint_v6.trim().is_empty() {
            bail!("config has neither endpoint_v4 nor endpoint_v6");
        }
        if self.endpoint_pub_key.trim().is_empty() {
            bail!("config endpoint_pub_key is empty");
        }
        Ok(())
    }

    /// Persist the configuration atomically, owner-readable only.
    pub fn save_private(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        let tmp = temporary_path(path);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| -> Result<()> {
            let mut file = options
                .open(&tmp)
                .with_context(|| format!("failed to create {}", tmp.display()))?;
            serde_json::to_writer_pretty(&mut file, self).context("failed to encode config")?;
            file.write_all(b"\n")?;
            file.sync_all().context("failed to sync config")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            }
            fs::rename(&tmp, path)
                .with_context(|| format!("failed to replace config {}", path.display()))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Pick the HTTP/3 MASQUE endpoint. `prefer_v6` selects `endpoint_v6`,
    /// otherwise `endpoint_v4`; either field may be an IPv4 or IPv6 literal.
    pub fn endpoint(&self, prefer_v6: bool, port: u16) -> Result<SocketAddr> {
        let raw = if prefer_v6 {
            &self.endpoint_v6
        } else {
            &self.endpoint_v4
        };
        if raw.trim().is_empty() {
            bail!("selected WARP endpoint field is empty (prefer_v6={prefer_v6}); check config");
        }
        Ok(SocketAddr::new(parse_endpoint_ip(raw)?, port))
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_owned());
    path.with_file_name(format!(".{name}.tmp.{}", std::process::id()))
}

/// Accept the several endpoint spellings emitted by Cloudflare/usque:
/// `1.2.3.4`, `1.2.3.4:0`, `2606:...::1`, `[2606:...::1]`, `[...]:443`.
pub fn parse_endpoint_ip(raw: &str) -> Result<IpAddr> {
    let value = raw.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip);
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr.ip());
    }
    if value.starts_with('[') {
        if let Some(end) = value.find(']') {
            if let Ok(ip) = value[1..end].parse::<IpAddr>() {
                return Ok(ip);
            }
        }
    }
    bail!("invalid endpoint address {raw:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> WarpConfig {
        WarpConfig {
            private_key: "abc".into(),
            endpoint_v4: "162.159.198.1:0".into(),
            endpoint_v6: "[2606:4700:103::2]:0".into(),
            endpoint_pub_key: "pem".into(),
            license: "lic".into(),
            id: "id".into(),
            access_token: "secret-token".into(),
            ipv4: Ipv4Addr::new(172, 16, 0, 2),
            ipv6: "2606:4700:110::1".parse().unwrap(),
        }
    }

    #[test]
    fn endpoints_accept_all_emitted_spellings() {
        assert_eq!(
            parse_endpoint_ip("162.159.198.1:0").unwrap(),
            "162.159.198.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_endpoint_ip("[2606:4700:103::2]:0").unwrap(),
            "2606:4700:103::2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_endpoint_ip("2606:4700:103::2").unwrap(),
            "2606:4700:103::2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_endpoint_ip("[2606:4700:103::2]").unwrap(),
            "2606:4700:103::2".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn endpoint_supports_ipv6_in_legacy_v4_field() {
        let cfg = sample();
        assert_eq!(
            cfg.endpoint(false, 443).unwrap(),
            "162.159.198.1:443".parse::<SocketAddr>().unwrap()
        );
        let mut cfg = sample();
        cfg.endpoint_v4 = "2606:4700:103::2".into();
        assert_eq!(
            cfg.endpoint(false, 443).unwrap(),
            "[2606:4700:103::2]:443".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let s = format!("{:?}", sample());
        assert!(!s.contains("secret-token"));
        assert!(!s.contains("abc"));
        assert!(s.contains("redacted"));
    }

    #[test]
    fn save_is_private_and_roundtrips() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("warp-rs-config-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let cfg = sample();
        cfg.save_private(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = WarpConfig::load(&path).unwrap();
        assert_eq!(cfg, loaded);
        let _ = fs::remove_dir_all(&dir);
    }
}
