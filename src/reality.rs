use crate::client_hello::{BuiltClientHello, ClientHelloParams, build_client_hello};
use crate::protocol::constant_time_eq;
use crate::utls::UtlsFingerprint;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Sha256, Sha512};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 1;
const TLS_GROUP_X25519: u16 = 29;
const TLS_GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;
const TLS_GROUP_X25519_MLKEM768: u16 = 0x11ec;
const TLS_MAX_RECORD_LEN: usize = u16::MAX as usize;
const REALITY_SESSION_ID_LEN: usize = 32;
const REALITY_AUTH_PLAIN_LEN: usize = 16;
/// Bound on peeking/authenticating the ClientHello and on the
/// subsequent TLS accept, so a stalled probe cannot pin a task
/// forever. A peek that times out (or is not TLS at all) is
/// proxied to the dest, exactly like an unauthenticated hello.
pub(crate) const REALITY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on the peeked ClientHello handshake. Real hellos (even with
/// hybrid ML-KEM key shares) are a few KiB; anything larger is not
/// a browser hello and goes to the fallback without buffering it.
const REALITY_MAX_CLIENT_HELLO_LEN: usize = 64 * 1024;
/// Unauthenticated fallback bounds: a stalled/slow-drip probe must
/// not pin the admission permit and a dest connection forever.
pub(crate) const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const FALLBACK_TOTAL_TIMEOUT: Duration = Duration::from_secs(30 * 60);

type HmacSha512 = Hmac<Sha512>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealityFallbackLimit {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes: u64,
}

impl Default for RealityFallbackLimit {
    fn default() -> Self {
        Self {
            after_bytes: 0,
            bytes_per_sec: 64 * 1024,
            burst_bytes: 256 * 1024,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityServerConfig {
    pub server_name: String,
    pub server_port: u16,
    pub server_names: Vec<String>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Maximum allowed |server_time - client_time| in seconds
    /// (Xray `maxTimeDiff`, which is expressed in milliseconds in
    /// JSON and converted by the config layer). 0 disables the check.
    pub max_time_diff_secs: u64,
    /// Xray `minClientVer` (e.g. "1.8.0" -> [1, 8, 0, 0]).
    pub min_client_version: Option<[u8; 4]>,
    /// Xray `maxClientVer` (e.g. "1.8.0" -> [1, 8, 0, 0]).
    pub max_client_version: Option<[u8; 4]>,
    pub fallback_limit: RealityFallbackLimit,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityClientConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
}
impl std::fmt::Debug for RealityClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("RealityClientConfig")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawClientHello {
    pub prefix: Vec<u8>,
    pub handshake: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatedClientHello {
    pub server_name: String,
    pub client_version: [u8; 4],
    pub client_time: u32,
    pub short_id: [u8; 8],
    pub auth_key: [u8; 32],
}

#[derive(Clone, PartialEq, Eq)]
pub struct BuiltRealityClientHello {
    pub raw: RawClientHello,
    pub client_hello: BuiltClientHello,
    pub auth_key: [u8; 32],
}

pub struct RealityCertificateState {
    key_der: Vec<u8>,
    public_key: [u8; 32],
    certificate_template: Vec<u8>,
    signature_offset: usize,
}

#[derive(Debug)]
struct RealitySigningKey(Arc<dyn rustls::sign::SigningKey>);

// Manual Debug impls: never print key material if a config/state
// is ever logged with `{:?}`.
impl std::fmt::Debug for RealityServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityServerConfig")
            .field("server_name", &self.server_name)
            .field("server_port", &self.server_port)
            .field("server_names", &self.server_names)
            .field("private_key", &"<redacted>")
            .field("short_ids", &self.short_ids.len())
            .field("alpn_protocols", &self.alpn_protocols)
            .field("max_time_diff_secs", &self.max_time_diff_secs)
            .field("min_client_version", &self.min_client_version)
            .field("max_client_version", &self.max_client_version)
            .field("fallback_limit", &self.fallback_limit)
            .finish()
    }
}

impl std::fmt::Debug for AuthenticatedClientHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedClientHello")
            .field("server_name", &self.server_name)
            .field("client_version", &self.client_version)
            .field("client_time", &self.client_time)
            .field("short_id", &"<redacted>")
            .field("auth_key", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for BuiltRealityClientHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltRealityClientHello")
            .field("auth_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RealityCertificateState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityCertificateState")
            .field("key_der", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl rustls::sign::SigningKey for RealitySigningKey {
    fn choose_scheme(
        &self,
        _offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        // Authenticated REALITY uses Ed25519 CertificateVerify, including for
        // Chrome fingerprints that omit Ed25519. This matches XTLS/REALITY;
        // the signature is still generated and verified with the real key.
        self.0.choose_scheme(&[rustls::SignatureScheme::ED25519])
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}

impl RealityServerConfig {
    pub fn from_strings(
        server_name: impl Into<String>,
        server_port: u16,
        server_names: Vec<String>,
        private_key: &str,
        short_ids: &[String],
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let server_name = server_name.into().trim().to_string();
        let mut names: Vec<String> = Vec::new();
        for name in server_names {
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            // Dedupe here (normalized) instead of failing
            // startup in validate() for a harmless duplicate.
            let normalized = name.trim_end_matches('.').to_ascii_lowercase();
            if !names.iter().any(|existing| {
                existing
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&normalized)
            }) {
                names.push(name);
            }
        }
        if names.is_empty() {
            names.push(server_name.clone());
        }
        // Order-preserving dedupe (Vec::dedup only removes
        // adjacent repeats, so a non-adjacent duplicate reached
        // validate() and failed startup).
        let mut alpn_protocols = alpn_protocols;
        let mut seen_alpn: Vec<Vec<u8>> = Vec::new();
        alpn_protocols.retain(|proto| {
            if seen_alpn.contains(proto) {
                false
            } else {
                seen_alpn.push(proto.clone());
                true
            }
        });
        Ok(Self {
            server_name,
            server_port,
            server_names: names,
            private_key: parse_reality_key(private_key)?,
            short_ids: parse_short_ids(short_ids)?,
            alpn_protocols,
            max_time_diff_secs: 0,
            min_client_version: None,
            max_client_version: None,
            fallback_limit: RealityFallbackLimit::default(),
        })
    }

    /// Validate cross-field invariants that struct-literal
    /// construction can bypass. Server entry points call this at
    /// startup so a contradictory config fails loudly instead of
    /// rejecting (or accepting) every client at handshake time.
    pub fn validate(&self) -> Result<()> {
        if let (Some(min), Some(max)) = (self.min_client_version, self.max_client_version) {
            ensure!(
                u32::from_be_bytes(min) <= u32::from_be_bytes(max),
                "REALITY minClientVer {min:?} is newer than maxClientVer {max:?}"
            );
        }
        ensure!(
            !self.server_names.is_empty(),
            "REALITY server_names must not be empty"
        );
        ensure!(
            !self.short_ids.is_empty(),
            "REALITY shortIds must not be empty"
        );
        ensure!(
            valid_reality_hostname(self.server_name.trim()),
            "REALITY server_name is not a valid hostname"
        );
        ensure!(self.server_port != 0, "REALITY server port must not be 0");
        let mut seen_names = std::collections::HashSet::new();
        for name in &self.server_names {
            let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                valid_reality_hostname(&normalized),
                "REALITY server name is not a valid hostname"
            );
            ensure!(
                seen_names.insert(normalized),
                "REALITY server_names contains duplicates"
            );
        }
        let mut seen_short_ids = std::collections::HashSet::new();
        for short_id in &self.short_ids {
            ensure!(
                seen_short_ids.insert(short_id),
                "REALITY shortIds contains duplicates"
            );
        }
        ensure!(
            self.alpn_protocols
                .iter()
                .all(|proto| !proto.is_empty() && proto.len() <= 255),
            "REALITY ALPN protocol id length out of range"
        );
        let mut seen_alpn = std::collections::HashSet::new();
        ensure!(
            self.alpn_protocols
                .iter()
                .all(|proto| seen_alpn.insert(proto)),
            "REALITY ALPN protocols contain duplicates"
        );
        Ok(())
    }
}

/// Parse an Xray REALITY client-version string ("x.y.z", each part
/// 0-255) into the 4-byte form carried in the ClientHello session
/// id. Empty input means "no limit" and returns `None`.
pub fn parse_reality_client_version(value: &str) -> Result<Option<[u8; 4]>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let mut version = [0u8; 4];
    let parts: Vec<&str> = value.split('.').collect();
    ensure!(
        parts.len() == 3,
        "REALITY client version {value:?} must be in x.y.z form"
    );
    for (index, part) in parts.iter().enumerate() {
        ensure!(
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()),
            "REALITY client version {value:?} must be in x.y.z form"
        );
        version[index] = part
            .parse::<u8>()
            .with_context(|| format!("REALITY client version {value:?} part exceeds 255"))?;
    }
    Ok(Some(version))
}

impl RealityClientConfig {
    pub fn from_strings(public_key: &str, short_id: &str) -> Result<Self> {
        Ok(Self {
            public_key: parse_reality_key(public_key).context("decode REALITY public key")?,
            short_id: parse_short_id(short_id)?,
        })
    }
}

pub fn build_reality_client_hello(
    config: &RealityClientConfig,
    server_name: &str,
    fingerprint: UtlsFingerprint,
) -> Result<BuiltRealityClientHello> {
    build_reality_client_hello_with_alpn(config, server_name, fingerprint, None)
}

pub fn build_reality_client_hello_with_alpn(
    config: &RealityClientConfig,
    server_name: &str,
    fingerprint: UtlsFingerprint,
    alpn_protocols: Option<Vec<Vec<u8>>>,
) -> Result<BuiltRealityClientHello> {
    build_reality_client_hello_with_time(
        config,
        server_name,
        fingerprint,
        alpn_protocols,
        // Present the minimum REALITY-capable client version, the
        // same compat value sing-box/mihomo send, so a server with
        // `minClientVer: "1.8.0"` (a common anti-probe setting)
        // accepts Aerion clients instead of falling back.
        [1, 8, 0, 0],
        unix_time_u32()?,
    )
}

pub fn build_reality_client_hello_with_time(
    config: &RealityClientConfig,
    server_name: &str,
    fingerprint: UtlsFingerprint,
    alpn_protocols: Option<Vec<Vec<u8>>>,
    client_version: [u8; 4],
    client_time: u32,
) -> Result<BuiltRealityClientHello> {
    let mut client_hello = build_client_hello(ClientHelloParams {
        server_name: server_name.to_string(),
        fingerprint,
        alpn_protocols,
        session_id: Some([0u8; REALITY_SESSION_ID_LEN]),
        ..ClientHelloParams::default()
    })?;
    let shared_secret = StaticSecret::from(client_hello.private_key)
        .diffie_hellman(&PublicKey::from(config.public_key));
    ensure!(
        shared_secret.was_contributory(),
        "REALITY server public key is a low-order X25519 point"
    );
    let shared_key = shared_secret.to_bytes();
    let hkdf = Hkdf::<Sha256>::new(Some(&client_hello.random[..20]), &shared_key);
    let mut auth_key = [0u8; 32];
    hkdf.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow::anyhow!("derive REALITY client auth key failed"))?;

    let mut plaintext = Vec::with_capacity(REALITY_AUTH_PLAIN_LEN);
    plaintext.extend_from_slice(&client_version);
    plaintext.extend_from_slice(&client_time.to_be_bytes());
    plaintext.extend_from_slice(&config.short_id);
    let encrypted = Aes256Gcm::new_from_slice(&auth_key)
        .context("initialize REALITY client session id cipher")?
        .encrypt(
            Nonce::from_slice(&client_hello.random[20..]),
            Payload {
                msg: &plaintext,
                aad: &client_hello.handshake,
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypt REALITY client session id"))?;
    ensure!(
        encrypted.len() == REALITY_SESSION_ID_LEN,
        "REALITY encrypted session id must be 32 bytes"
    );
    let session_range = client_hello.session_id_offset
        ..client_hello.session_id_offset + client_hello.session_id_len;
    client_hello.handshake[session_range.clone()].copy_from_slice(&encrypted);
    client_hello.record[5 + session_range.start..5 + session_range.end].copy_from_slice(&encrypted);
    Ok(BuiltRealityClientHello {
        raw: RawClientHello {
            prefix: client_hello.record.clone(),
            handshake: client_hello.handshake.clone(),
        },
        client_hello,
        auth_key,
    })
}

impl RealityCertificateState {
    pub fn build() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .context("generate REALITY Ed25519 key")?;
        let public_key = key.public_key_raw();
        ensure!(
            public_key.len() == 32,
            "REALITY Ed25519 public key length mismatch"
        );
        let mut public = [0u8; 32];
        public.copy_from_slice(public_key);

        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .context("build REALITY certificate template")?;
        let certificate_template = certificate.der().as_ref().to_vec();
        let signature_offset = certificate_signature_offset(&certificate_template)?;
        Ok(Self {
            key_der: key.serialize_der(),
            public_key: public,
            certificate_template,
            signature_offset,
        })
    }

    pub fn server_config(
        &self,
        auth_key: &[u8; 32],
        alpn: &[Vec<u8>],
    ) -> Result<Arc<ServerConfig>> {
        crate::tls::init_crypto();
        let certificate = self.certificate_for_auth_key(auth_key)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let key = rustls::crypto::ring::sign::any_supported_type(&key)
            .context("load REALITY Ed25519 signing key")?;
        let certified = rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(certificate)],
            Arc::new(RealitySigningKey(key)),
        );
        certified
            .keys_match()
            .context("validate REALITY certificate key")?;
        let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        config.alpn_protocols = alpn.to_vec();
        Ok(Arc::new(config))
    }

    fn certificate_for_auth_key(&self, auth_key: &[u8; 32]) -> Result<Vec<u8>> {
        let mut hmac = <HmacSha512 as Mac>::new_from_slice(auth_key)
            .context("initialize REALITY certificate HMAC")?;
        hmac.update(&self.public_key);
        let signature = hmac.finalize().into_bytes();
        let mut certificate = self.certificate_template.clone();
        ensure!(
            self.signature_offset + signature.len() <= certificate.len(),
            "REALITY certificate template signature offset is invalid"
        );
        certificate[self.signature_offset..self.signature_offset + signature.len()]
            .copy_from_slice(&signature);
        Ok(certificate)
    }
}

pub async fn peek_client_hello(stream: &TcpStream) -> Result<RawClientHello> {
    let mut buffer = vec![0u8; 5];
    // peek() does not consume, so readable() stays ready while a
    // partial hello sits in the socket buffer: waiting on it
    // would busy-spin. Back off exponentially instead (reset on
    // progress), so a stalled probe costs ~20 wakeups/sec at
    // most instead of 1000.
    let mut backoff = std::time::Duration::from_millis(1);
    let mut last_read = 0usize;
    // Only reparse once the bytes the last parse asked for have
    // arrived: reparsing from scratch on every trickled byte
    // was O(n^2) unauthenticated CPU (audit9 low).
    let mut needed = 5usize;
    loop {
        let read = stream
            .peek(&mut buffer)
            .await
            .context("peek REALITY ClientHello")?;
        ensure!(read > 0, "REALITY ClientHello stream closed");
        if read > last_read {
            last_read = read;
            backoff = std::time::Duration::from_millis(1);
        }
        if read < needed {
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
            continue;
        }
        match parse_client_hello_prefix(&buffer[..read])? {
            PrefixParse::Complete(client_hello) => return Ok(client_hello),
            PrefixParse::NeedMore(size) => {
                needed = size;
                if buffer.len() < size {
                    buffer.resize(size, 0);
                } else {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
                }
            }
        }
    }
}

pub fn authenticate_client_hello(
    client_hello: &RawClientHello,
    config: &RealityServerConfig,
) -> Result<AuthenticatedClientHello> {
    let parsed = parse_client_hello(&client_hello.handshake)?;
    // Trailing-dot SNI (example.com.) is the same host; a
    // client sending it must not fall through to fallback.
    let sni = parsed.server_name.trim_end_matches('.');
    ensure!(
        config
            .server_names
            .iter()
            .any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(sni)),
        // No SNI/server_names in the error: it is logged on the
        // probe path and the SNI is attacker-controlled.
        "REALITY ClientHello SNI does not match configured server_names"
    );

    let peer_public_key = parse_peer_public_key(parsed.key_share)?;
    let shared_key = derive_shared_key(config.private_key, peer_public_key)?;
    let hkdf = Hkdf::<Sha256>::new(Some(&parsed.random[..20]), &shared_key);
    let mut auth_key = [0u8; 32];
    hkdf.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow::anyhow!("derive REALITY auth key failed"))?;

    let mut aad = client_hello.handshake.clone();
    aad[parsed.session_start..parsed.session_start + parsed.session_id.len()].fill(0);
    let plain = Aes256Gcm::new_from_slice(&auth_key)
        .context("initialize REALITY session id cipher")?
        .decrypt(
            Nonce::from_slice(&parsed.random[20..]),
            Payload {
                msg: parsed.session_id,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("decrypt REALITY session id"))?;
    ensure!(
        plain.len() == REALITY_AUTH_PLAIN_LEN,
        "REALITY decrypted session id prefix must be 16 bytes"
    );

    let mut client_version = [0u8; 4];
    client_version.copy_from_slice(&plain[..4]);
    let client_time = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
    let mut short_id = [0u8; 8];
    short_id.copy_from_slice(&plain[8..16]);
    ensure!(
        short_id_allowed(&config.short_ids, &short_id),
        // Never log the short_id: it is a credential.
        "REALITY ClientHello short_id does not match configured short_id"
    );
    if let Some(min_version) = config.min_client_version {
        ensure!(
            u32::from_be_bytes(client_version) >= u32::from_be_bytes(min_version),
            "REALITY client version {:?} is older than minClientVer {:?}",
            client_version,
            min_version
        );
    }
    if let Some(max_version) = config.max_client_version {
        ensure!(
            u32::from_be_bytes(client_version) <= u32::from_be_bytes(max_version),
            "REALITY client version {:?} is newer than maxClientVer {:?}",
            client_version,
            max_version
        );
    }
    if config.max_time_diff_secs > 0 {
        let now = unix_time_u32()?;
        let delta = now.abs_diff(client_time);
        ensure!(
            u64::from(delta) <= config.max_time_diff_secs,
            "REALITY client time {client_time} is outside maxTimeDiff window {delta}s"
        );
    }

    Ok(AuthenticatedClientHello {
        server_name: parsed.server_name,
        client_version,
        client_time,
        short_id,
        auth_key,
    })
}

pub async fn proxy_fallback(stream: TcpStream, config: &RealityServerConfig) -> Result<()> {
    // audit15 L-09 (masquerade L-05 shape): dest is operator
    // configured, so an IP-literal private dest is an explicit
    // choice; a *domain* resolving into private/reserved space
    // is DNS rebinding and must not let unauthenticated probes
    // relay into local services. Resolve, filter, dial the
    // checked address, all inside the handshake timeout.
    let host = config.server_name.trim();
    let connect = async {
        if host.parse::<std::net::IpAddr>().is_ok() {
            return TcpStream::connect((host, config.server_port)).await;
        }
        let addrs = crate::io_util::lookup_host_timeout(host, config.server_port).await?;
        let mut last_error = None;
        // audit16 L05: filter private first, then cap (was
        // take(8) first, dropping later public answers).
        for addr in addrs
            .into_iter()
            .filter(|addr| {
                !crate::routing::is_private_blocked_ip(crate::srs::canonical_ip(addr.ip()))
            })
            .take(8)
        {
            match TcpStream::connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "REALITY fallback dest resolves to a private address",
            )
        }))
    };
    let fallback = tokio::time::timeout(REALITY_HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| anyhow::anyhow!("connect REALITY fallback timed out"))?
        .with_context(|| {
            format!(
                "connect REALITY fallback {}:{}",
                config.server_name, config.server_port
            )
        })?;
    relay_fallback(stream, fallback, &config.fallback_limit).await
}

/// Bidirectional unauthenticated-fallback relay shared by REALITY
/// and Trojan: each direction is copied independently (a half-close
/// in one direction must not truncate the other, which would both
/// break the dest site and fingerprint the fallback), rate-limited
/// like Xray's fallback limiter, and bounded by idle + total
/// timeouts so a probe cannot pin the connection forever.
pub(crate) async fn relay_fallback<C, F>(
    client: C,
    fallback: F,
    limit: &RealityFallbackLimit,
) -> Result<()>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut fallback_reader, mut fallback_writer) = tokio::io::split(fallback);
    let deadline = Instant::now() + FALLBACK_TOTAL_TIMEOUT;
    // Half-close in one direction still lets the other drain,
    // but an error in either direction ends the relay instead
    // of pinning it until the idle/total timeout (audit9 low).
    let result = {
        let up = copy_limited(&mut client_reader, &mut fallback_writer, limit, deadline);
        let down = copy_limited(&mut fallback_reader, &mut client_writer, limit, deadline);
        tokio::pin!(up);
        tokio::pin!(down);
        let mut up_done = false;
        let mut down_done = false;
        loop {
            if up_done && down_done {
                break Ok(());
            }
            tokio::select! {
                res = &mut up, if !up_done => {
                    up_done = true;
                    if let Err(err) = res {
                        break Err(err);
                    }
                }
                res = &mut down, if !down_done => {
                    down_done = true;
                    if let Err(err) = res {
                        break Err(err);
                    }
                }
            }
        }
    };
    let _ = fallback_writer.shutdown().await;
    let _ = client_writer.shutdown().await;
    result
}

/// Shared REALITY server handshake state: one certificate state per
/// inbound, cloned cheaply per connection. Used by every protocol
/// that can run over REALITY (VLESS, Trojan) so the
/// unauthenticated-ClientHello fallback semantics stay identical:
/// a ClientHello that does not authenticate is proxied verbatim to
/// the configured dest (`server_name:server_port`) and the caller
/// never sees a TLS stream for it.
#[derive(Clone)]
pub struct RealityServerAcceptor {
    config: RealityServerConfig,
    cert_state: Arc<RealityCertificateState>,
}

impl RealityServerAcceptor {
    pub fn new(config: RealityServerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            cert_state: Arc::new(RealityCertificateState::build()?),
        })
    }

    pub fn config(&self) -> &RealityServerConfig {
        &self.config
    }

    /// Peek and authenticate the ClientHello without consuming
    /// it. On success returns the stream back with the rustls
    /// server config, so the caller can wrap the stream however
    /// its protocol needs (plain, Vision RecordIo, ...) before the
    /// TLS accept. On authentication failure the connection is
    /// proxied verbatim to the REALITY dest and `Ok(None)` is
    /// returned.
    pub async fn authenticate_or_fallback(
        &self,
        stream: TcpStream,
    ) -> Result<Option<(TcpStream, Arc<ServerConfig>)>> {
        // Anything that is not an authenticated REALITY
        // ClientHello goes to the dest verbatim: a plain-HTTP
        // probe, a TLS hello for another SNI, a version/time
        // limit failure, or a stalled partial hello. Dropping
        // such connections instead would fingerprint the inbound
        // as not-the-dest. Fallback traffic is unauthenticated
        // and is never billed to any user.
        let peeked = tokio::time::timeout(REALITY_HANDSHAKE_TIMEOUT, peek_client_hello(&stream))
            .await
            .map_err(|_| anyhow::anyhow!("REALITY ClientHello peek timed out"))
            .and_then(|result| result);
        let authenticated = match peeked
            .and_then(|client_hello| authenticate_client_hello(&client_hello, &self.config))
        {
            Ok(authenticated) => authenticated,
            Err(error) => {
                // Probes hitting fallback are the normal case;
                // warn per probe is a log flood (audit9 L-03).
                tracing::debug!("REALITY ClientHello rejected: {error:?}");
                proxy_fallback(stream, &self.config).await?;
                return Ok(None);
            }
        };
        let server_config = self
            .cert_state
            .server_config(&authenticated.auth_key, &self.config.alpn_protocols)?;
        Ok(Some((stream, server_config)))
    }

    /// Full server handshake for protocols that accept plain TLS:
    /// authenticate, fall back to the dest on failure (consuming
    /// the stream), otherwise complete the TLS accept.
    pub async fn accept(
        &self,
        stream: TcpStream,
    ) -> Result<Option<tokio_rustls::server::TlsStream<TcpStream>>> {
        let Some((stream, server_config)) = self.authenticate_or_fallback(stream).await? else {
            return Ok(None);
        };
        let stream = tokio::time::timeout(
            REALITY_HANDSHAKE_TIMEOUT,
            tokio_rustls::TlsAcceptor::from(server_config).accept(stream),
        )
        .await
        .map_err(|_| anyhow::anyhow!("accept REALITY TLS timed out"))?
        .context("accept REALITY TLS")?;
        Ok(Some(stream))
    }
}

async fn copy_limited<R, W>(
    reader: &mut R,
    writer: &mut W,
    limit: &RealityFallbackLimit,
    deadline: Instant,
) -> Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut copied = 0u64;
    let mut buffer = vec![0u8; 16 * 1024];
    let started = Instant::now();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "fallback relay total timeout");
        let read = tokio::time::timeout(
            FALLBACK_IDLE_TIMEOUT.min(remaining),
            reader.read(&mut buffer),
        )
        .await
        .map_err(|_| anyhow::anyhow!("fallback relay idle/total timeout"))??;
        if read == 0 {
            writer.shutdown().await.ok();
            return Ok(copied);
        }
        if limit.bytes_per_sec > 0 && copied >= limit.after_bytes {
            let elapsed = started.elapsed().as_secs_f64();
            let allowed = limit.after_bytes
                + (elapsed * limit.bytes_per_sec as f64) as u64
                + limit.burst_bytes;
            let projected = copied + read as u64;
            if projected > allowed {
                let extra = projected - allowed;
                let sleep = Duration::from_secs_f64(extra as f64 / limit.bytes_per_sec as f64);
                // Rate-limit sleep must not outlive the total deadline.
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "fallback relay total timeout");
                tokio::time::sleep(sleep.min(remaining)).await;
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "fallback relay total timeout");
        tokio::time::timeout(
            FALLBACK_IDLE_TIMEOUT.min(remaining),
            writer.write_all(&buffer[..read]),
        )
        .await
        .map_err(|_| anyhow::anyhow!("fallback relay write timeout"))??;
        copied += read as u64;
    }
}

fn short_id_allowed(ids: &[[u8; 8]], candidate: &[u8; 8]) -> bool {
    let mut allowed = false;
    for id in ids {
        allowed |= constant_time_eq(id, candidate);
    }
    allowed
}

enum PrefixParse {
    NeedMore(usize),
    Complete(RawClientHello),
}

fn parse_client_hello_prefix(data: &[u8]) -> Result<PrefixParse> {
    let mut offset = 0usize;
    let mut handshake = Vec::new();
    let mut expected_handshake_len = None;

    loop {
        if data.len() < offset + 5 {
            return Ok(PrefixParse::NeedMore(offset + 5));
        }
        let record_header = &data[offset..offset + 5];
        ensure!(
            record_header[0] == TLS_CONTENT_TYPE_HANDSHAKE,
            "REALITY expected initial TLS handshake record"
        );
        // A bogus legacy record version would authenticate here
        // and then be rejected by rustls, disconnecting instead
        // of falling back like the dest would (audit9 low).
        ensure!(
            record_header[1] == 0x03 && (0x01..=0x03).contains(&record_header[2]),
            "REALITY initial TLS record version is invalid"
        );
        let record_len = u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
        ensure!(
            record_len <= TLS_MAX_RECORD_LEN,
            "REALITY TLS record is too large"
        );
        let record_end = offset + 5 + record_len;
        ensure!(
            record_end <= REALITY_MAX_CLIENT_HELLO_LEN + 5,
            "REALITY ClientHello records exceed peek cap"
        );
        if data.len() < record_end {
            return Ok(PrefixParse::NeedMore(record_end));
        }

        let mut payload = &data[offset + 5..record_end];
        while !payload.is_empty() {
            let expected_len = match expected_handshake_len {
                Some(expected_len) => expected_len,
                None => {
                    ensure!(
                        payload.len() >= 4,
                        "truncated REALITY ClientHello handshake header"
                    );
                    ensure!(
                        payload[0] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
                        "REALITY expected ClientHello handshake message"
                    );
                    let declared_len = read_be_u24(payload, 1, "REALITY ClientHello length")?;
                    handshake.extend_from_slice(&payload[..4]);
                    payload = &payload[4..];
                    let expected_len = declared_len as usize + 4;
                    ensure!(
                        expected_len <= REALITY_MAX_CLIENT_HELLO_LEN,
                        "REALITY ClientHello exceeds {REALITY_MAX_CLIENT_HELLO_LEN} bytes"
                    );
                    expected_handshake_len = Some(expected_len);
                    expected_len
                }
            };

            let missing = expected_len.saturating_sub(handshake.len());
            let take = missing.min(payload.len());
            handshake.extend_from_slice(&payload[..take]);
            payload = &payload[take..];
            if handshake.len() == expected_len {
                return Ok(PrefixParse::Complete(RawClientHello {
                    prefix: data[..record_end].to_vec(),
                    handshake,
                }));
            }
        }
        offset = record_end;
    }
}

struct ParsedClientHello<'a> {
    server_name: String,
    random: [u8; 32],
    session_id: &'a [u8],
    session_start: usize,
    key_share: &'a [u8],
}

fn parse_client_hello(raw: &[u8]) -> Result<ParsedClientHello<'_>> {
    ensure!(raw.len() > 4 + 2 + 32, "truncated REALITY ClientHello");
    ensure!(
        raw[0] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        "REALITY expected ClientHello handshake message"
    );
    let declared_len = read_be_u24(raw, 1, "REALITY ClientHello length")? as usize;
    ensure!(
        declared_len + 4 == raw.len(),
        "REALITY ClientHello length does not match payload"
    );

    let mut offset = 4;
    ensure!(
        raw[offset..offset + 2] == [0x03, 0x03],
        "REALITY ClientHello legacy_version must be TLS 1.2 (0x0303)"
    );
    offset += 2;
    ensure!(
        offset + 32 <= raw.len(),
        "truncated REALITY ClientHello random"
    );
    let mut random = [0u8; 32];
    random.copy_from_slice(&raw[offset..offset + 32]);
    offset += 32;

    ensure!(
        offset < raw.len(),
        "truncated REALITY ClientHello session id length"
    );
    let session_len = raw[offset] as usize;
    offset += 1;
    let session_start = offset;
    let session_end = session_start + session_len;
    ensure!(
        session_end <= raw.len(),
        "truncated REALITY ClientHello session id"
    );
    let session_id = &raw[session_start..session_end];
    ensure!(
        session_id.len() == REALITY_SESSION_ID_LEN,
        "REALITY ClientHello session id must be 32 bytes"
    );
    offset = session_end;

    let cipher_suites_len =
        read_be_u16(raw, offset, "REALITY ClientHello cipher suites length")? as usize;
    offset += 2;
    ensure!(
        cipher_suites_len >= 2 && cipher_suites_len.is_multiple_of(2),
        "REALITY ClientHello cipher suites length is invalid"
    );
    ensure!(
        offset + cipher_suites_len <= raw.len(),
        "truncated REALITY ClientHello cipher suites"
    );
    ensure!(
        raw[offset..offset + cipher_suites_len]
            .as_chunks::<2>()
            .0
            .iter()
            .any(|suite| matches!(suite, [0x13, 0x01] | [0x13, 0x02] | [0x13, 0x03])),
        "REALITY ClientHello offers no TLS 1.3 cipher suite"
    );
    offset += cipher_suites_len;

    ensure!(
        offset < raw.len(),
        "truncated REALITY ClientHello compression methods length"
    );
    let compression_methods_len = raw[offset] as usize;
    offset += 1;
    ensure!(
        offset + compression_methods_len <= raw.len(),
        "truncated REALITY ClientHello compression methods"
    );
    ensure!(
        compression_methods_len >= 1 && raw[offset..offset + compression_methods_len].contains(&0),
        "REALITY ClientHello must offer null compression"
    );
    offset += compression_methods_len;

    let extensions_len =
        read_be_u16(raw, offset, "REALITY ClientHello extensions length")? as usize;
    offset += 2;
    let extensions_end = offset + extensions_len;
    ensure!(
        extensions_end == raw.len(),
        "REALITY ClientHello extensions length does not match payload"
    );

    let mut server_name = None;
    let mut key_share = None;
    let mut supports_tls13 = false;
    let mut seen_extensions: Vec<u16> = Vec::new();
    while offset < extensions_end {
        let extension_type = read_be_u16(raw, offset, "REALITY ClientHello extension type")?;
        let extension_len =
            read_be_u16(raw, offset + 2, "REALITY ClientHello extension length")? as usize;
        let data_start = offset + 4;
        let data_end = data_start + extension_len;
        ensure!(
            data_end <= extensions_end,
            "truncated REALITY ClientHello extension"
        );
        let data = &raw[data_start..data_end];
        // TLS forbids duplicate extensions; rustls rejects them.
        // Accepting a later duplicate here would let authentication
        // and the TLS handshake see different SNI/key_share values.
        ensure!(
            !seen_extensions.contains(&extension_type),
            "REALITY ClientHello has duplicate extension {extension_type}"
        );
        seen_extensions.push(extension_type);

        match extension_type {
            0 => server_name = Some(parse_server_name_extension(data)?),
            43 => supports_tls13 = parse_supported_versions_extension(data)?,
            51 => key_share = Some(data),
            _ => {}
        }
        offset = data_end;
    }
    ensure!(supports_tls13, "REALITY ClientHello must support TLS 1.3");

    Ok(ParsedClientHello {
        server_name: server_name.context("REALITY ClientHello missing SNI")?,
        random,
        session_id,
        session_start,
        key_share: key_share.context("REALITY ClientHello missing key_share")?,
    })
}

fn parse_server_name_extension(bytes: &[u8]) -> Result<String> {
    let list_len = read_be_u16(bytes, 0, "REALITY server_name list length")? as usize;
    ensure!(
        list_len + 2 == bytes.len(),
        "REALITY server_name list length does not match payload"
    );
    let mut offset = 2;
    let mut host_name: Option<String> = None;
    while offset < bytes.len() {
        ensure!(
            offset + 3 <= bytes.len(),
            "truncated REALITY server_name entry"
        );
        let name_type = bytes[offset];
        let name_len = read_be_u16(bytes, offset + 1, "REALITY server_name length")? as usize;
        let name_start = offset + 3;
        let name_end = name_start + name_len;
        ensure!(
            name_end <= bytes.len(),
            "truncated REALITY server_name bytes"
        );
        if name_type == 0 {
            ensure!(
                host_name.is_none(),
                "REALITY ClientHello has multiple host_name SNI entries"
            );
            let server_name = std::str::from_utf8(&bytes[name_start..name_end])
                .context("decode REALITY server_name as UTF-8")?;
            ensure!(
                valid_reality_hostname(server_name),
                "REALITY ClientHello SNI is not a valid hostname"
            );
            host_name = Some(server_name.to_string());
        }
        offset = name_end;
    }
    host_name.context("REALITY ClientHello missing host_name SNI entry")
}

fn parse_supported_versions_extension(bytes: &[u8]) -> Result<bool> {
    ensure!(
        !bytes.is_empty(),
        "truncated REALITY supported_versions extension"
    );
    let declared_len = bytes[0] as usize;
    ensure!(
        declared_len + 1 == bytes.len(),
        "REALITY supported_versions length does not match payload"
    );
    ensure!(
        declared_len.is_multiple_of(2),
        "REALITY supported_versions payload must contain whole versions"
    );
    Ok(bytes[1..].as_chunks::<2>().0.contains(&[0x03, 0x04]))
}

fn parse_peer_public_key(key_share: &[u8]) -> Result<&[u8]> {
    let declared_len = read_be_u16(key_share, 0, "REALITY key_share list length")? as usize;
    ensure!(
        declared_len + 2 == key_share.len(),
        "REALITY key_share list length does not match payload"
    );
    let mut offset = 2;
    let mut hybrid_public_key = None;
    let mut x25519_public_key = None;
    let mut seen_groups: Vec<u16> = Vec::new();
    while offset < key_share.len() {
        ensure!(
            offset + 4 <= key_share.len(),
            "truncated REALITY key_share entry"
        );
        let group = u16::from_be_bytes([key_share[offset], key_share[offset + 1]]);
        let data_len = u16::from_be_bytes([key_share[offset + 2], key_share[offset + 3]]) as usize;
        let data_start = offset + 4;
        let data_end = data_start + data_len;
        ensure!(
            data_end <= key_share.len(),
            "truncated REALITY key_share data"
        );
        let data = &key_share[data_start..data_end];
        ensure!(
            !seen_groups.contains(&group),
            "REALITY key_share has duplicate group {group}"
        );
        seen_groups.push(group);
        if group == TLS_GROUP_X25519 && data.len() == 32 {
            // Do not return early: a later duplicate group must
            // still be rejected above.
            x25519_public_key = Some(data);
        }
        // Hybrid shares have a fixed layout (1184-byte PQ public
        // key + 32-byte X25519); require the exact length so the
        // X25519 slice cannot be shifted by trailing junk.
        if group == TLS_GROUP_X25519_KYBER768_DRAFT00 && data.len() == 1184 + 32 {
            hybrid_public_key = Some(&data[..32]);
        }
        if group == TLS_GROUP_X25519_MLKEM768 && data.len() == 1184 + 32 {
            hybrid_public_key = Some(&data[data.len() - 32..]);
        }
        offset = data_end;
    }
    x25519_public_key
        .or(hybrid_public_key)
        .context("REALITY ClientHello missing X25519 key_share")
}

fn derive_shared_key(private_key: [u8; 32], peer_public_key: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        peer_public_key.len() == 32,
        "REALITY X25519 public key must be 32 bytes"
    );
    let secret = StaticSecret::from(private_key);
    let public = PublicKey::from(
        <[u8; 32]>::try_from(peer_public_key).context("load REALITY X25519 peer key")?,
    );
    let shared = secret.diffie_hellman(&public);
    // Reject low-order peer points: they force a known all-zero
    // shared secret, which would make the REALITY auth key public
    // knowledge and reduce authentication to the shortId alone.
    // Returning Err here sends the connection to the fallback,
    // preserving anti-probe behaviour.
    ensure!(
        shared.was_contributory(),
        "REALITY peer X25519 key is a low-order point"
    );
    Ok(shared.to_bytes())
}

fn certificate_signature_offset(certificate: &[u8]) -> Result<usize> {
    let root = read_der_element(certificate, 0)?;
    ensure!(
        root.tag == 0x30,
        "REALITY certificate root is not a SEQUENCE"
    );
    ensure!(
        root.end == certificate.len(),
        "REALITY certificate has trailing DER data"
    );
    let tbs = read_der_element(certificate, root.content_start)?;
    ensure!(tbs.tag == 0x30, "REALITY certificate TBS is not a SEQUENCE");
    let algorithm = read_der_element(certificate, tbs.end)?;
    ensure!(
        algorithm.tag == 0x30,
        "REALITY certificate signature algorithm is not a SEQUENCE"
    );
    let signature = read_der_element(certificate, algorithm.end)?;
    ensure!(
        signature.tag == 0x03,
        "REALITY certificate signature is not a BIT STRING"
    );
    ensure!(
        signature.content_end == root.content_end,
        "REALITY certificate signature is not the final element"
    );
    ensure!(
        signature.content_end >= signature.content_start + 1 + 64,
        "REALITY certificate signature BIT STRING is too short"
    );
    ensure!(
        certificate[signature.content_start] == 0,
        "REALITY certificate signature BIT STRING has unused bits"
    );
    Ok(signature.content_start + 1)
}

struct DerElement {
    tag: u8,
    content_start: usize,
    content_end: usize,
    end: usize,
}

fn read_der_element(bytes: &[u8], offset: usize) -> Result<DerElement> {
    ensure!(offset + 2 <= bytes.len(), "truncated DER element");
    let tag = bytes[offset];
    let first_len = bytes[offset + 1];
    let (len, content_start) = if first_len & 0x80 == 0 {
        (first_len as usize, offset + 2)
    } else {
        let len_len = (first_len & 0x7f) as usize;
        ensure!(len_len > 0, "indefinite DER length is not supported");
        ensure!(len_len <= 4, "DER length field is too large");
        ensure!(offset + 2 + len_len <= bytes.len(), "truncated DER length");
        let mut len = 0usize;
        for &byte in &bytes[offset + 2..offset + 2 + len_len] {
            len = (len << 8) | byte as usize;
        }
        (len, offset + 2 + len_len)
    };
    let content_end = content_start + len;
    ensure!(content_end <= bytes.len(), "truncated DER content");
    Ok(DerElement {
        tag,
        content_start,
        content_end,
        end: content_end,
    })
}

fn read_be_u16(bytes: &[u8], offset: usize, label: &str) -> Result<u16> {
    ensure!(offset + 2 <= bytes.len(), "truncated {label}");
    Ok(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]))
}

fn read_be_u24(bytes: &[u8], offset: usize, label: &str) -> Result<u32> {
    ensure!(offset + 3 <= bytes.len(), "truncated {label}");
    Ok(((bytes[offset] as u32) << 16)
        | ((bytes[offset + 1] as u32) << 8)
        | bytes[offset + 2] as u32)
}

fn parse_reality_key(value: &str) -> Result<[u8; 32]> {
    let decoded = decode_base64(value.trim()).context("decode REALITY private key")?;
    ensure!(
        decoded.len() == 32,
        "REALITY private key must decode to 32 bytes"
    );
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn parse_short_ids(values: &[String]) -> Result<Vec<[u8; 8]>> {
    ensure!(!values.is_empty(), "REALITY shortIds must not be empty");
    let mut ids: Vec<[u8; 8]> = Vec::new();
    for value in values {
        let id = parse_short_id(value)?;
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Hostname shape for REALITY SNI names. Underscore is allowed
/// (seen in real SNI values); labels must be non-empty and not
/// start/end with a hyphen; at most one trailing dot.
fn valid_reality_hostname(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && !name.ends_with('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn parse_short_id(value: &str) -> Result<[u8; 8]> {
    let text = value.trim();
    ensure!(
        text.len() <= 16 && text.len().is_multiple_of(2),
        "REALITY short_id must be 0 to 16 hex characters"
    );
    let mut id = [0u8; 8];
    if !text.is_empty() {
        let decoded = hex::decode(text).context("decode REALITY short_id")?;
        id[..decoded.len()].copy_from_slice(&decoded);
    }
    Ok(id)
}

fn decode_base64(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .or_else(|_| STANDARD.decode(value))
        .context("decode base64")
}

fn unix_time_u32() -> Result<u32> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system time before UNIX_EPOCH")?
        .as_secs();
    ensure!(seconds <= u32::MAX as u64, "UNIX time exceeds u32");
    Ok(seconds as u32)
}

#[cfg(test)]
mod tests;
