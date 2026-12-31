//! TLS Encrypted Client Hello (ECH) server key parsing and optional BoringSSL backend.
//!
//! rustls 0.23 (ring) does not expose server-side ECH yet. When `ech_server_keys` is configured,
//! Aerion uses BoringSSL via the `server-ech` feature (enabled by default on desktop builds).

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use std::path::{Path, PathBuf};

/// Cap on ECH server-key material. Each entry is a private key
/// plus an ECHConfig (tens to a few hundred bytes), so 256 KiB
/// holds hundreds of rotated entries; anything larger is a
/// wrong path, and the regular-file check keeps a FIFO path
/// from hanging startup.
pub(crate) const MAX_ECH_KEYS_LEN: usize = 256 * 1024;

/// Server ECH key material in Xray `echServerKeys` binary encoding.
#[derive(Clone, Eq, PartialEq)]
pub struct EchServerKeyEntry {
    pub private_key: Vec<u8>,
    pub config: Vec<u8>,
}

// Manual Debug: both structs carry ECH private key material.
impl std::fmt::Debug for EchServerKeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchServerKeyEntry")
            .field("private_key", &"***")
            .field("config", &self.config.len())
            .finish()
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct TlsEchServerKeys {
    pub path: Option<PathBuf>,
    pub inline: Option<String>,
}

impl std::fmt::Debug for TlsEchServerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsEchServerKeys")
            .field("path", &self.path)
            .field("inline", &self.inline.as_ref().map(|_| "***"))
            .finish()
    }
}

impl TlsEchServerKeys {
    pub fn is_configured(&self) -> bool {
        self.path
            .as_ref()
            .is_some_and(|path| !path.as_os_str().is_empty())
            || self
                .inline
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty())
    }

    pub fn load_entries(&self) -> Result<Vec<EchServerKeyEntry>> {
        ensure!(
            !(self
                .path
                .as_ref()
                .is_some_and(|path| !path.as_os_str().is_empty())
                && self
                    .inline
                    .as_ref()
                    .is_some_and(|value| !value.trim().is_empty())),
            "ECH server keys set both a path and inline material; remove one of them"
        );
        let raw = if let Some(path) = self.path.as_ref().filter(|p| !p.as_os_str().is_empty()) {
            crate::io_util::read_regular_file_capped(path, MAX_ECH_KEYS_LEN)
                .with_context(|| format!("read ECH server keys from {}", path.display()))?
        } else {
            decode_ech_keys_text(
                self.inline
                    .as_deref()
                    .context("ECH server keys inline material is missing")?,
            )?
        };
        ensure!(
            raw.len() <= MAX_ECH_KEYS_LEN,
            "ECH server keys exceed the {MAX_ECH_KEYS_LEN}-byte limit"
        );
        parse_xray_ech_keys(&raw).context("parse ECH server keys")
    }
}

pub fn ensure_server_ech_available(ech: &Option<TlsEchServerKeys>) -> Result<()> {
    if ech.as_ref().is_some_and(TlsEchServerKeys::is_configured) {
        #[cfg(not(feature = "server-ech"))]
        {
            bail!(
                "TLS ECH server keys are configured but Aerion was built without the `server-ech` feature; \
                 rustls does not support server ECH yet — rebuild with `--features server-ech`"
            );
        }
        #[cfg(feature = "server-ech")]
        {
            ech.as_ref()
                .expect("checked above")
                .load_entries()
                .context("load configured ECH server keys")?;
        }
    }
    Ok(())
}

pub fn decode_ech_keys_text(text: &str) -> Result<Vec<u8>> {
    // Cap before base64 decoding so the decode allocation is
    // bounded too (base64 expands by 4/3; 2x is generous).
    ensure!(
        text.len() <= MAX_ECH_KEYS_LEN * 2,
        "ECH server keys material exceeds the {MAX_ECH_KEYS_LEN}-byte limit"
    );
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("ECH server keys material is empty");
    }
    if trimmed.contains("BEGIN ECH KEYS") {
        // Strict PEM: exactly one BEGIN/END pair, body lines
        // base64 only. Collecting every non----- line let
        // garbage (or a second block) silently enter the keys.
        let mut lines = trimmed.lines().map(str::trim).filter(|l| !l.is_empty());
        ensure!(
            lines.next() == Some("-----BEGIN ECH KEYS-----"),
            "ECH KEYS PEM must start with -----BEGIN ECH KEYS-----"
        );
        let mut body = String::new();
        let mut ended = false;
        for line in lines {
            if line == "-----END ECH KEYS-----" {
                ended = true;
                break;
            }
            ensure!(
                line.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
                "ECH KEYS PEM body contains non-base64 data"
            );
            body.push_str(line);
        }
        ensure!(ended, "ECH KEYS PEM missing -----END ECH KEYS-----");
        ensure!(!body.is_empty(), "ECH KEYS PEM body is empty");
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .context("base64-decode PEM ECH KEYS block")
    } else if looks_like_base64(trimmed) {
        base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .context("base64-decode inline ECH server keys")
    } else {
        Ok(trimmed.as_bytes().to_vec())
    }
}

fn looks_like_base64(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '\n' | '\r'))
}

/// Parse Xray / Go `EncryptedClientHelloKeys` wire format.
pub fn parse_xray_ech_keys(data: &[u8]) -> Result<Vec<EchServerKeyEntry>> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        ensure!(
            offset + 4 <= data.len(),
            "truncated ECH server keys at offset {offset}"
        );
        let key_length = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        ensure!(
            offset + 2 + key_length + 2 <= data.len(),
            "truncated ECH server key at offset {offset}"
        );
        let config_length =
            u16::from_be_bytes([data[offset + 2 + key_length], data[offset + 3 + key_length]])
                as usize;
        let record_len = 2 + key_length + 2 + config_length;
        ensure!(
            offset + record_len <= data.len(),
            "invalid ECH key record length at offset {offset}"
        );
        ensure!(
            key_length > 0 && config_length > 0,
            "ECH server key entry at offset {offset} has an empty private key or config"
        );
        ensure!(
            entries.len() < 1024,
            "ECH server keys contain more than 1024 entries"
        );
        let key_start = offset + 2;
        let config_start = key_start + key_length + 2;
        entries.push(EchServerKeyEntry {
            private_key: data[key_start..key_start + key_length].to_vec(),
            config: data[config_start..config_start + config_length].to_vec(),
        });
        offset += record_len;
    }
    ensure!(!entries.is_empty(), "ECH server keys contain no entries");
    Ok(entries)
}

pub fn tls_ech_from_path(path: impl AsRef<Path>) -> TlsEchServerKeys {
    TlsEchServerKeys {
        path: Some(path.as_ref().to_path_buf()),
        inline: None,
    }
}

pub fn tls_ech_from_inline(inline: impl Into<String>) -> TlsEchServerKeys {
    TlsEchServerKeys {
        path: None,
        inline: Some(inline.into()),
    }
}

pub fn tls_ech_from_compat_reference(value: &str) -> TlsEchServerKeys {
    let value = value.trim();
    // A real ECH key blob base64-encodes to well over 32 chars;
    // a short bare word is a filename (`keys`), not inline keys.
    if value.contains("BEGIN ECH KEYS") || (value.len() >= 32 && looks_like_base64(value)) {
        tls_ech_from_inline(value)
    } else {
        tls_ech_from_path(value)
    }
}

pub fn tls_ech_from_singbox_value(value: &serde_json::Value) -> Result<Option<TlsEchServerKeys>> {
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .context("sing-box tls.ech must be an object")?;
    for key in object.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "enabled"
                    | "key"
                    | "keys"
                    | "key_path"
                    | "keyPath"
                    | "config"
                    | "config_path"
                    | "configPath"
            ),
            "sing-box tls.ech has unsupported field {key}"
        );
    }
    let enabled = match value.get("enabled") {
        None => true,
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(_) => bail!("sing-box tls.ech.enabled must be a boolean"),
    };
    if !enabled {
        return Ok(None);
    }
    ensure!(
        !(value.get("key").is_some() || value.get("keys").is_some())
            || (value.get("key_path").is_none() && value.get("keyPath").is_none()),
        "sing-box tls.ech sets both key and key_path; remove one of them"
    );
    if let Some(keys) = value.get("key").or_else(|| value.get("keys")) {
        let inline = match keys {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Array(items) => {
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    parts.push(
                        item.as_str()
                            .context("sing-box tls.ech.key array entries must be strings")?,
                    );
                }
                parts.join("\n")
            }
            _ => bail!("sing-box tls.ech.key must be a string or string array"),
        };
        ensure!(!inline.trim().is_empty(), "sing-box tls.ech.key is empty");
        return Ok(Some(tls_ech_from_inline(inline)));
    }
    if let Some(raw_path) = value.get("key_path").or_else(|| value.get("keyPath")) {
        let path = raw_path
            .as_str()
            .context("sing-box tls.ech.key_path must be a string")?;
        ensure!(
            !path.trim().is_empty(),
            "sing-box tls.ech.key_path is empty"
        );
        return Ok(Some(tls_ech_from_path(path)));
    }
    if value
        .get("config")
        .or_else(|| value.get("config_path"))
        .or_else(|| value.get("configPath"))
        .is_some()
    {
        bail!(
            "sing-box tls.ech requires key/key_path with Xray-format ECH server keys; config-only ECH is client-side"
        );
    }
    bail!("sing-box tls.ech is enabled but missing key material")
}

/// HPKE KEM ids that can appear in an ECHConfig.
#[cfg(feature = "server-ech")]
pub(crate) const ECH_KEM_DHKEM_P256_SHA256: u16 = 0x0010;
#[cfg(feature = "server-ech")]
pub(crate) const ECH_KEM_DHKEM_X25519_SHA256: u16 = 0x0020;

/// Extract the KEM id (and public-key length) from a single
/// ECHConfig: version(2) length(2) config_id(1) kem_id(2)
/// public_key_len(2) public_key... The backend must select the
/// HPKE KEM matching the config — feeding an X25519 key to a
/// P-256 KEM (or vice versa) fails or silently never decrypts.
#[cfg(any(feature = "server-ech", test))]
pub(crate) fn ech_config_kem(config: &[u8]) -> Result<(u16, usize)> {
    ensure!(
        config.len() >= 9,
        "ECH config is too short ({} bytes)",
        config.len()
    );
    let version = u16::from_be_bytes([config[0], config[1]]);
    ensure!(
        version == 0xfe0d,
        "unsupported ECH config version {version:#06x}"
    );
    let kem_id = u16::from_be_bytes([config[5], config[6]]);
    let public_key_len = usize::from(u16::from_be_bytes([config[7], config[8]]));
    ensure!(
        config.len() >= 9 + public_key_len,
        "ECH config public key overruns config"
    );
    Ok((kem_id, public_key_len))
}

#[cfg(feature = "server-ech")]
pub mod boring_backend {
    use super::{
        ECH_KEM_DHKEM_P256_SHA256, ECH_KEM_DHKEM_X25519_SHA256, TlsEchServerKeys, ech_config_kem,
    };
    use anyhow::{Context, Result, bail, ensure};
    use boring::hpke::HpkeKey;
    use boring::pkey::PKey;
    use boring::ssl::{
        SslAcceptor, SslContext, SslContextBuilder, SslMethod, SslVerifyMode, SslVersion,
    };
    use boring::x509::X509;
    use std::path::Path;
    use std::sync::Arc;
    use tokio_boring::SslStream;

    pub struct BoringTlsAcceptor {
        inner: SslAcceptor,
    }

    impl BoringTlsAcceptor {
        pub async fn accept(
            &self,
            stream: tokio::net::TcpStream,
        ) -> Result<SslStream<tokio::net::TcpStream>> {
            tokio_boring::accept(&self.inner, stream)
                .await
                .map_err(|error| anyhow::anyhow!("BoringSSL TLS accept failed: {error:?}"))
        }
    }

    pub fn build_boring_acceptor(
        cert_path: Option<&Path>,
        key_path: Option<&Path>,
        certificates: &[String],
        key_pem: Option<&str>,
        label: &str,
        alpn_protocols: &[Vec<u8>],
        ech: &Option<TlsEchServerKeys>,
    ) -> Result<Arc<BoringTlsAcceptor>> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
            .with_context(|| format!("create BoringSSL acceptor for {label}"))?;
        builder.set_verify(SslVerifyMode::NONE);
        install_identity(
            &mut builder,
            cert_path,
            key_path,
            certificates,
            key_pem,
            label,
        )?;
        if !alpn_protocols.is_empty() {
            // ALPN ids are length-prefixed with one byte; a
            // longer id must error, not truncate into a
            // different protocol name.
            ensure!(
                alpn_protocols
                    .iter()
                    .all(|proto| !proto.is_empty() && proto.len() <= 255),
                "ALPN protocol id length out of range for {label}"
            );
            builder
                .set_alpn_protos(
                    &alpn_protocols
                        .iter()
                        .flat_map(|proto| {
                            std::iter::once(proto.len() as u8).chain(proto.iter().copied())
                        })
                        .collect::<Vec<_>>(),
                )
                .with_context(|| format!("set ALPN protocols for {label}"))?;
        }
        if let Some(ech) = ech {
            install_ech_keys(&mut builder, ech).context("install ECH server keys")?;
        }
        Ok(Arc::new(BoringTlsAcceptor {
            inner: builder.build(),
        }))
    }

    /// BoringSSL context for QUIC servers (Hy2/TUIC) with ECH:
    /// TLS 1.3 only, same identity/ALPN/ECH installation as TCP.
    pub fn build_boring_quic_context(
        cert_path: Option<&Path>,
        key_path: Option<&Path>,
        certificates: &[String],
        key_pem: Option<&str>,
        label: &str,
        alpn_protocols: &[Vec<u8>],
        ech: &TlsEchServerKeys,
    ) -> Result<SslContext> {
        let mut builder = SslContextBuilder::new(SslMethod::tls())
            .with_context(|| format!("create BoringSSL QUIC context for {label}"))?;
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .context("require TLS 1.3 for QUIC")?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .context("require TLS 1.3 for QUIC")?;
        // Keep ServerHello small: ML-KEM key shares (~1KB) blow
        // past the QUIC Initial MTU and some clients stall on
        // fragmented Initial CRYPTO. Classical groups only,
        // matching rustls/ring defaults.
        builder
            .set_curves_list("X25519:P-256:P-384")
            .context("restrict QUIC curves")?;
        install_identity(
            &mut builder,
            cert_path,
            key_path,
            certificates,
            key_pem,
            label,
        )?;
        if !alpn_protocols.is_empty() {
            ensure!(
                alpn_protocols
                    .iter()
                    .all(|proto| !proto.is_empty() && proto.len() <= 255),
                "ALPN protocol id length out of range for {label}"
            );
            // Server-side ALPN selection: pick the first
            // server-preferred protocol the client offered.
            // (set_alpn_protos alone is the client-side API and
            // leaves ALPN unselected, which QUIC clients reject.)
            let server_protos: Vec<Vec<u8>> = alpn_protocols.to_vec();
            builder.set_alpn_select_callback(move |_ssl, client_protos| {
                let mut offered: Vec<&[u8]> = Vec::new();
                let mut rest = client_protos;
                while !rest.is_empty() {
                    let len = rest[0] as usize;
                    if rest.len() < 1 + len {
                        break;
                    }
                    offered.push(&rest[1..1 + len]);
                    rest = &rest[1 + len..];
                }
                for proto in &server_protos {
                    if let Some(found) = offered.iter().copied().find(|o| *o == proto.as_slice()) {
                        return Ok(found);
                    }
                }
                Err(boring::ssl::AlpnError::ALERT_FATAL)
            });
        }
        install_ech_keys(&mut builder, ech).context("install ECH server keys")?;
        Ok(builder.build())
    }

    fn install_identity(
        builder: &mut SslContextBuilder,
        cert_path: Option<&Path>,
        key_path: Option<&Path>,
        certificates: &[String],
        key_pem: Option<&str>,
        label: &str,
    ) -> Result<()> {
        // Same bounds and chain semantics as the rustls path:
        // files are read through the capped regular-file reader
        // (no FIFO hang, no unbounded read) and *every*
        // certificate in the PEM becomes part of the chain —
        // `set_certificate_file` alone installs only the leaf,
        // silently dropping intermediates when ECH is on.
        let cert_path = cert_path.filter(|path| !path.as_os_str().is_empty());
        let key_path = key_path.filter(|path| !path.as_os_str().is_empty());
        ensure!(
            cert_path.is_none() || certificates.is_empty(),
            "{label} sets both a certificate path and inline certificates; remove one of them"
        );
        ensure!(
            key_path.is_none() || key_pem.is_none_or(|pem| pem.trim().is_empty()),
            "{label} sets both a private key path and an inline private key; remove one of them"
        );
        let cert_pem: Vec<u8> = if let Some(path) = cert_path {
            crate::io_util::read_regular_file_capped(path, crate::tls::MAX_CERT_FILE_LEN)
                .with_context(|| format!("load {label} certificate {}", path.display()))?
        } else {
            ensure!(!certificates.is_empty(), "{label} is missing certificate");
            let total: usize = certificates.iter().map(|cert| cert.len() + 1).sum();
            ensure!(
                total <= crate::tls::MAX_CERT_FILE_LEN,
                "{label} certificate exceeds the {}-byte limit",
                crate::tls::MAX_CERT_FILE_LEN
            );
            certificates.join("\n").into_bytes()
        };
        let chain = parse_pem_certificate_chain(&cert_pem)
            .with_context(|| format!("parse {label} certificate chain"))?;
        ensure!(
            !chain.is_empty(),
            "{label} certificate contains no certificate"
        );
        let mut chain = chain.into_iter();
        let leaf = chain.next().expect("checked non-empty");
        builder
            .set_certificate(&leaf)
            .with_context(|| format!("install {label} leaf certificate"))?;
        for (index, intermediate) in chain.enumerate() {
            builder
                .add_extra_chain_cert(intermediate)
                .with_context(|| {
                    format!("install {label} intermediate certificate {}", index + 1)
                })?;
        }
        let key_pem_bytes: Vec<u8> = if let Some(path) = key_path {
            crate::io_util::read_regular_file_capped(path, crate::tls::MAX_KEY_FILE_LEN)
                .with_context(|| format!("load {label} private key {}", path.display()))?
        } else {
            let pem = key_pem.with_context(|| format!("{label} is missing private key"))?;
            ensure!(
                pem.len() <= crate::tls::MAX_KEY_FILE_LEN,
                "{label} private key exceeds the {}-byte limit",
                crate::tls::MAX_KEY_FILE_LEN
            );
            pem.as_bytes().to_vec()
        };
        let key = PKey::private_key_from_pem(&key_pem_bytes)
            .with_context(|| format!("parse {label} private key"))?;
        builder
            .set_private_key(&key)
            .with_context(|| format!("install {label} private key"))?;
        builder
            .check_private_key()
            .with_context(|| format!("validate {label} certificate and private key"))?;
        Ok(())
    }

    /// Split a PEM bundle into its certificates, in order.
    fn parse_pem_certificate_chain(pem: &[u8]) -> Result<Vec<X509>> {
        let text = std::str::from_utf8(pem).context("certificate PEM is not UTF-8")?;
        let mut certs = Vec::new();
        let mut rest = text;
        while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
            let block = &rest[begin..];
            let end = block
                .find("-----END CERTIFICATE-----")
                .context("truncated certificate PEM block")?
                + "-----END CERTIFICATE-----".len();
            certs.push(X509::from_pem(&block.as_bytes()[..end])?);
            rest = &block[end..];
        }
        Ok(certs)
    }

    // BoringSSL FFI for the P-256 KEM: the boring crate's only
    // constructor is misnamed `dhkem_p256_sha256` but actually
    // initializes EVP_hpke_x25519_hkdf_sha256 (verified in
    // boring 5.3.0 hpke.rs), so X25519 configs work through it
    // and P-256 configs need this direct path. Selecting by the
    // config's kem_id makes a mismatch an explicit startup
    // error instead of a key that silently never decrypts.
    unsafe extern "C" {
        fn EVP_HPKE_KEY_new() -> *mut std::ffi::c_void;
        fn EVP_HPKE_KEY_init(
            key: *mut std::ffi::c_void,
            kem: *const std::ffi::c_void,
            private_key: *const u8,
            private_key_len: usize,
        ) -> std::ffi::c_int;
        fn EVP_hpke_p256_hkdf_sha256() -> *const std::ffi::c_void;
    }

    fn hpke_key_for_entry(entry: &super::EchServerKeyEntry) -> Result<HpkeKey> {
        let (kem_id, public_key_len) = ech_config_kem(&entry.config)?;
        match kem_id {
            ECH_KEM_DHKEM_X25519_SHA256 => {
                ensure!(
                    entry.private_key.len() == 32 && public_key_len == 32,
                    "ECH X25519 entry has private/public key lengths {}/{} (want 32/32)",
                    entry.private_key.len(),
                    public_key_len
                );
                // Misnamed upstream: this is the X25519 KEM.
                HpkeKey::dhkem_p256_sha256(&entry.private_key)
                    .context("initialize ECH X25519 HPKE key")
            }
            ECH_KEM_DHKEM_P256_SHA256 => {
                ensure!(
                    entry.private_key.len() == 32 && public_key_len == 65,
                    "ECH P-256 entry has private/public key lengths {}/{} (want 32/65)",
                    entry.private_key.len(),
                    public_key_len
                );
                // SAFETY: EVP_HPKE_KEY_new returns an owned key or
                // null; from_ptr takes ownership (Drop frees it),
                // including on the init-failure path below.
                let key = unsafe {
                    let raw = EVP_HPKE_KEY_new();
                    ensure!(!raw.is_null(), "EVP_HPKE_KEY_new failed");
                    let key: HpkeKey = foreign_types::ForeignType::from_ptr(raw as *mut _);
                    let ok = EVP_HPKE_KEY_init(
                        raw,
                        EVP_hpke_p256_hkdf_sha256(),
                        entry.private_key.as_ptr(),
                        entry.private_key.len(),
                    );
                    ensure!(ok == 1, "EVP_HPKE_KEY_init (P-256) failed");
                    key
                };
                Ok(key)
            }
            other => bail!(
                "unsupported ECH KEM id {other:#06x}: only DHKEM(X25519, HKDF-SHA256)                  and DHKEM(P-256, HKDF-SHA256) are supported"
            ),
        }
    }

    fn install_ech_keys(builder: &mut SslContextBuilder, ech: &TlsEchServerKeys) -> Result<()> {
        let entries = ech.load_entries()?;
        let mut keys = boring::ssl::SslEchKeys::builder().context("allocate SslEchKeys")?;
        for (index, entry) in entries.iter().enumerate() {
            ensure!(
                !entry.private_key.is_empty() && !entry.config.is_empty(),
                "ECH key entry is missing private key or config"
            );
            let hpke_key = hpke_key_for_entry(entry)
                .with_context(|| format!("parse ECH HPKE private key entry {}", index + 1))?;
            keys.add_key(index == 0, &entry.config, hpke_key)
                .with_context(|| format!("add ECH server key entry {}", index + 1))?;
        }
        builder
            .set_ech_keys(&keys.build())
            .context("register ECH server keys on TLS context")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
