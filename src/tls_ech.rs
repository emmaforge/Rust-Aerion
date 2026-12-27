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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EchServerKeyEntry {
    pub private_key: Vec<u8>,
    pub config: Vec<u8>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsEchServerKeys {
    pub path: Option<PathBuf>,
    pub inline: Option<String>,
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
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("ECH server keys material is empty");
    }
    if trimmed.contains("BEGIN ECH KEYS") {
        let body = trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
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
    if value.contains("BEGIN ECH KEYS") || looks_like_base64(value) {
        tls_ech_from_inline(value)
    } else {
        tls_ech_from_path(value)
    }
}

pub fn tls_ech_from_singbox_value(value: &serde_json::Value) -> Result<Option<TlsEchServerKeys>> {
    if value.is_null() {
        return Ok(None);
    }
    let enabled = value
        .get("enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    if !enabled {
        return Ok(None);
    }
    if let Some(keys) = value.get("key").or_else(|| value.get("keys")) {
        let inline = match keys {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Array(items) => items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            _ => bail!("sing-box tls.ech.key must be a string or string array"),
        };
        ensure!(!inline.trim().is_empty(), "sing-box tls.ech.key is empty");
        return Ok(Some(tls_ech_from_inline(inline)));
    }
    if let Some(path) = value
        .get("key_path")
        .or_else(|| value.get("keyPath"))
        .and_then(serde_json::Value::as_str)
    {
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

#[cfg(feature = "server-ech")]
pub mod boring_backend {
    use super::TlsEchServerKeys;
    use anyhow::{Context, Result, ensure};
    use boring::hpke::HpkeKey;
    use boring::pkey::PKey;
    use boring::ssl::{
        SslAcceptor, SslContext, SslContextBuilder, SslFiletype, SslMethod, SslVerifyMode,
        SslVersion,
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
        if let Some(path) = cert_path.filter(|path| !path.as_os_str().is_empty()) {
            builder
                .set_certificate_file(path, SslFiletype::PEM)
                .with_context(|| format!("load {label} certificate {}", path.display()))?;
        } else {
            ensure!(!certificates.is_empty(), "{label} is missing certificate");
            for (index, pem) in certificates.iter().enumerate() {
                let cert = X509::from_pem(pem.as_bytes())
                    .with_context(|| format!("parse {label} inline certificate {}", index + 1))?;
                builder
                    .set_certificate(&cert)
                    .with_context(|| format!("install {label} inline certificate {}", index + 1))?;
            }
        }
        if let Some(path) = key_path.filter(|path| !path.as_os_str().is_empty()) {
            builder
                .set_private_key_file(path, SslFiletype::PEM)
                .with_context(|| format!("load {label} private key {}", path.display()))?;
        } else {
            let pem = key_pem.with_context(|| format!("{label} is missing private key"))?;
            let key = PKey::private_key_from_pem(pem.as_bytes())
                .with_context(|| format!("parse {label} inline private key"))?;
            builder
                .set_private_key(&key)
                .with_context(|| format!("install {label} inline private key"))?;
        }
        builder
            .check_private_key()
            .with_context(|| format!("validate {label} certificate and private key"))?;
        Ok(())
    }

    fn install_ech_keys(builder: &mut SslContextBuilder, ech: &TlsEchServerKeys) -> Result<()> {
        let entries = ech.load_entries()?;
        let mut keys = boring::ssl::SslEchKeys::builder().context("allocate SslEchKeys")?;
        for (index, entry) in entries.iter().enumerate() {
            ensure!(
                !entry.private_key.is_empty() && !entry.config.is_empty(),
                "ECH key entry is missing private key or config"
            );
            let hpke_key = HpkeKey::dhkem_p256_sha256(&entry.private_key)
                .context("parse ECH HPKE private key")?;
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
