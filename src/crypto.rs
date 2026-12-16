//! Cryptographic identity, endpoint key pinning, and TLS configurations.
//!
//! WARP MASQUE authenticates clients with a self-signed P-256 certificate
//! whose key was enrolled through the Cloudflare API, and authenticates the
//! edge with a pinned SubjectPublicKeyInfo (provided by registration). The
//! pin verifier below checks both the SPKI and the TLS handshake signature;
//! it never turns off cryptographic verification.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pem::parse;
use rcgen::{CertificateParams, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};

/// The ECDSA P-256 signing key type used for enrollment and TLS identities.
pub type SigningKey = EcdsaKeyPair;

/// Pinned HTTP/3 MASQUE endpoint key, stored as X.509 SPKI DER.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerPublicKey(Vec<u8>);

impl PeerPublicKey {
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    pub fn into_der(self) -> Vec<u8> {
        self.0
    }
}

impl std::fmt::Debug for PeerPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerPublicKey(<pinned>)")
    }
}

/// Install the process-wide rustls aws-lc-rs provider. Idempotent.
pub fn init_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Generate a fresh P-256 identity. Returns `(PKCS#8 DER, SPKI DER)`.
pub fn generate_ec_keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| anyhow::anyhow!("failed to generate P-256 key pair"))?;
    let private = key
        .to_pkcs8v1()
        .context("failed to marshal private key")?
        .as_ref()
        .to_vec();
    let public = public_key_spki_der(&key)?;
    Ok((private, public))
}

/// Decode a base64 PKCS#8 or SEC1 P-256 private key.
pub fn decode_private_key(b64: &str) -> Result<SigningKey> {
    let der = STANDARD
        .decode(b64.trim())
        .context("private_key is not valid base64")?;
    EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
        .map_err(|e| anyhow::anyhow!("failed to parse P-256 private key: {e}"))
}

pub fn encode_private_key(key: &SigningKey) -> Result<String> {
    let der = key.to_pkcs8v1().context("failed to marshal private key")?;
    Ok(STANDARD.encode(der.as_ref()))
}

pub fn public_key_spki_der(key: &SigningKey) -> Result<Vec<u8>> {
    let der = AsDer::<PublicKeyX509Der>::as_der(key.public_key())
        .map_err(|_| anyhow::anyhow!("failed to marshal P-256 public key"))?;
    Ok(der.as_ref().to_vec())
}

pub fn private_key_pkcs8_der(key: &SigningKey) -> Result<Vec<u8>> {
    let der = key.to_pkcs8v1().context("failed to marshal private key")?;
    Ok(der.as_ref().to_vec())
}

/// Decode the PEM PUBLIC KEY block returned by enrollment.
pub fn decode_endpoint_public_key(pem_str: &str) -> Result<PeerPublicKey> {
    let pem = parse(pem_str.trim()).context("endpoint_pub_key is not valid PEM")?;
    if pem.tag() != "PUBLIC KEY" {
        bail!("endpoint_pub_key must be a PUBLIC KEY PEM block");
    }
    Ok(PeerPublicKey(pem.contents().to_vec()))
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| anyhow::anyhow!("operating-system random generator failed"))
}

fn make_client_certificate(
    key: &SigningKey,
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let key_der = private_key_pkcs8_der(key)?;
    let key_der = PrivatePkcs8KeyDer::from(key_der);
    let key_pair = RcgenKeyPair::from_pkcs8_der_and_sign_algo(&key_der, &PKCS_ECDSA_P256_SHA256)
        .context("failed to load enrolled key into rcgen")?;

    let mut params = CertificateParams::new(Vec::<String>::new())
        .context("failed to create certificate parameters")?;
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2125, 1, 1);
    let cert = params
        .self_signed(&key_pair)
        .context("failed to create self-signed client certificate")?;
    let cert_der = cert.der().clone();
    let private_der = PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    Ok((cert_der, private_der))
}

/// Build the mTLS + endpoint-pinned TLS configuration for WARP HTTP/3.
pub fn build_warp_tls_config(private_key_b64: &str, pinned_pem: &str) -> Result<Arc<ClientConfig>> {
    let key = decode_private_key(private_key_b64)?;
    let peer = decode_endpoint_public_key(pinned_pem)?;
    build_warp_tls_config_for(&key, peer)
}

fn build_warp_tls_config_for(key: &SigningKey, peer: PeerPublicKey) -> Result<Arc<ClientConfig>> {
    let (cert, private_key) = make_client_certificate(key)?;
    let verifier = Arc::new(PinnedKeyVerifier::new(peer));
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], PrivateKeyDer::Pkcs8(private_key))
        .context("failed to configure WARP client certificate")?;
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.enable_sni = true;
    // Session resumption and QUIC 0-RTT are disabled: every (re)connection
    // performs a complete TLS handshake with the pinned endpoint.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// DNS-over-TLS configuration using the Mozilla root program. Certificate and
/// hostname validation are always on; the DoT server address is not resolved
/// through the system resolver.
pub fn build_dot_tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_tls_config_with_roots(roots)
}

/// Same as [`build_dot_tls_config`] with a caller-supplied trust store (tests
/// and private PKI can use this; the CLI never disables verification).
pub fn build_tls_config_with_roots(roots: RootCertStore) -> Arc<ClientConfig> {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported by the configured provider")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

#[derive(Debug)]
struct PinnedKeyVerifier {
    expected_spki: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl PinnedKeyVerifier {
    fn new(peer: PeerPublicKey) -> Self {
        Self {
            expected_spki: peer.into_der(),
            provider: provider(),
        }
    }
}

impl ServerCertVerifier for PinnedKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::General("failed to parse WARP server certificate".into()))?;
        if cert.public_key().raw.as_ref() != self.expected_spki.as_slice() {
            return Err(RustlsError::General(
                "WARP server certificate public key does not match endpoint_pub_key pin".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_is_stable_across_pkcs8_roundtrip() {
        let (private_der, public_der) = generate_ec_keypair().unwrap();
        assert!(private_der.len() > 100);
        assert!(!public_der.is_empty());
        let b64 = STANDARD.encode(&private_der);
        let key = decode_private_key(&b64).unwrap();
        let again = encode_private_key(&key).unwrap();
        assert_eq!(
            decode_private_key(&again)
                .unwrap()
                .public_key()
                .as_ref()
                .to_vec(),
            key.public_key().as_ref().to_vec()
        );
        assert_eq!(public_key_spki_der(&key).unwrap(), public_der);
    }

    #[test]
    fn warp_tls_config_uses_h3_and_accepts_enrolled_key() {
        let (private_der, public_der) = generate_ec_keypair().unwrap();
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(&public_der)
        );
        let cfg = build_warp_tls_config(&STANDARD.encode(private_der), &pem).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[test]
    fn pin_mismatch_is_rejected() {
        let key = decode_private_key(&STANDARD.encode(generate_ec_keypair().unwrap().0)).unwrap();
        let (cert, _) = make_client_certificate(&key).unwrap();
        let mut wrong = generate_ec_keypair().unwrap().1;
        wrong.push(0);
        let verifier = PinnedKeyVerifier::new(PeerPublicKey(wrong));
        let result = verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("consumer-masque.cloudflareclient.com").unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(result.is_err());
    }
}
