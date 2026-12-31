use crate::tls_ech::ensure_server_ech_available;
use crate::utls::UtlsFingerprint;
use anyhow::{Context, Result, bail, ensure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const MAX_EARLY_DATA_SIZE: u32 = 64 * 1024;
/// Caps on operator-supplied TLS material. A certificate chain
/// is a few KiB (1 MiB is already absurd headroom for a long
/// chain with cross-signs); a private key is smaller still.
/// The caps plus the regular-file check keep a config path
/// pointing at a huge file or a FIFO from OOMing or hanging
/// startup (see `io_util::read_regular_file_capped`).
pub(crate) const MAX_CERT_FILE_LEN: usize = 1024 * 1024;
pub(crate) const MAX_KEY_FILE_LEN: usize = 256 * 1024;

pub use crate::tls_ech::TlsEchServerKeys;

/// Material required to build a server-side TLS acceptor (rustls or BoringSSL+ECH).
#[derive(Clone)]
pub struct ServerTlsMaterial {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub label: String,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub early_data: bool,
    pub ech: Option<TlsEchServerKeys>,
}

// Manual Debug: `key` is a private key and `ech` carries ECH
// private key material; neither may ever reach a log line.
impl fmt::Debug for ServerTlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTlsMaterial")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("certificates", &self.certificates.len())
            .field("key", &self.key.as_ref().map(|_| "***"))
            .field("label", &self.label)
            .field("alpn_protocols", &self.alpn_protocols.len())
            .field("early_data", &self.early_data)
            .field("ech", &self.ech)
            .finish()
    }
}

impl ServerTlsMaterial {
    pub fn ensure_supported(&self) -> Result<()> {
        if self
            .ech
            .as_ref()
            .is_some_and(TlsEchServerKeys::is_configured)
            && self.early_data
        {
            bail!(
                "TLS early data is incompatible with server ECH on {}; disable one of them",
                self.label
            );
        }
        ensure_server_ech_available(&self.ech)
    }
}

pub enum ServerTlsAcceptor {
    Rustls(tokio_rustls::TlsAcceptor),
    #[cfg(feature = "server-ech")]
    Boring(std::sync::Arc<crate::tls_ech::boring_backend::BoringTlsAcceptor>),
}

impl Clone for ServerTlsAcceptor {
    fn clone(&self) -> Self {
        match self {
            Self::Rustls(acceptor) => Self::Rustls(acceptor.clone()),
            #[cfg(feature = "server-ech")]
            Self::Boring(acceptor) => Self::Boring(acceptor.clone()),
        }
    }
}

impl ServerTlsAcceptor {
    pub async fn accept(&self, stream: tokio::net::TcpStream) -> Result<ServerTlsStream> {
        match self {
            Self::Rustls(acceptor) => {
                let stream = acceptor
                    .accept(stream)
                    .await
                    .context("accept rustls client")?;
                Ok(ServerTlsStream::Rustls(stream))
            }
            #[cfg(feature = "server-ech")]
            Self::Boring(acceptor) => {
                let stream = acceptor.accept(stream).await?;
                Ok(ServerTlsStream::Boring(stream))
            }
        }
    }
}

// Boxing the rustls stream would allocate per accepted connection;
// the enum itself lives on the connection task's heap future.
#[allow(clippy::large_enum_variant)]
pub enum ServerTlsStream {
    Rustls(tokio_rustls::server::TlsStream<tokio::net::TcpStream>),
    #[cfg(feature = "server-ech")]
    Boring(tokio_boring::SslStream<tokio::net::TcpStream>),
}

impl ServerTlsStream {
    pub fn rustls_early_data(&mut self) -> Option<impl Read + '_> {
        match self {
            Self::Rustls(stream) => stream.get_mut().1.early_data(),
            #[cfg(feature = "server-ech")]
            Self::Boring(_) => None,
        }
    }

    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<()> {
        match self {
            Self::Rustls(stream) => stream
                .get_ref()
                .1
                .export_keying_material(out, label, Some(context))
                .context("export rustls keying material")
                .map(|_| ()),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => {
                let label_str = std::str::from_utf8(label).context("non-UTF-8 exporter label")?;
                stream
                    .ssl()
                    .export_keying_material(out, label_str, Some(context))
                    .context("export BoringSSL keying material")
            }
        }
    }
}

impl tokio::io::AsyncRead for ServerTlsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for ServerTlsStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::result::Result<usize, std::io::Error>> {
        match &mut *self {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        match &mut *self {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::result::Result<usize, std::io::Error>> {
        match &mut *self {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Rustls(stream) => stream.is_write_vectored(),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        match &mut *self {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "server-ech")]
            Self::Boring(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub fn build_server_tls_acceptor(material: &ServerTlsMaterial) -> Result<ServerTlsAcceptor> {
    material.ensure_supported()?;
    if material
        .ech
        .as_ref()
        .is_some_and(TlsEchServerKeys::is_configured)
    {
        #[cfg(feature = "server-ech")]
        {
            return Ok(ServerTlsAcceptor::Boring(
                crate::tls_ech::boring_backend::build_boring_acceptor(
                    material.cert_path.as_deref(),
                    material.key_path.as_deref(),
                    &material.certificates,
                    material.key.as_deref(),
                    &material.label,
                    &material.alpn_protocols,
                    &material.ech,
                )?,
            ));
        }
        #[cfg(not(feature = "server-ech"))]
        {
            bail!(
                "TLS ECH server keys are configured for {} but Aerion was built without the `server-ech` feature",
                material.label
            );
        }
    }
    let (certs, key) = server_identity(
        material.cert_path.as_deref(),
        material.key_path.as_deref(),
        &material.certificates,
        material.key.as_deref(),
        &material.label,
    )?;
    let mut config = build_server_config(certs, key, &material.label)?;
    if !material.alpn_protocols.is_empty() {
        config.alpn_protocols = material.alpn_protocols.clone();
    } else {
        config.alpn_protocols.clear();
    }
    if material.early_data {
        config.max_early_data_size = MAX_EARLY_DATA_SIZE;
    }
    Ok(ServerTlsAcceptor::Rustls(tokio_rustls::TlsAcceptor::from(
        Arc::new(config),
    )))
}

#[derive(Debug)]
/// `insecure: true` only: accepts any certificate AND any
/// handshake signature (rustls requires the verifier to assert
/// both). This is the documented meaning of insecure mode —
/// it must never be reachable without the explicit opt-in,
/// which the config layer enforces against pins/CA combos.
pub(crate) struct InsecureVerifier;

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_signature_schemes()
    }
}

#[derive(Debug)]
pub(crate) struct CertificateFingerprintVerifier {
    fingerprint: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl CertificateFingerprintVerifier {
    pub(crate) fn from_sha256(value: &str) -> Result<Self> {
        let value = value.trim();
        let value = if value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sha256:"))
        {
            &value[7..]
        } else {
            value
        };
        let value = value
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace() && *ch != ':')
            .collect::<String>();
        ensure!(
            value.len() == 64,
            "Hysteria2 certificate fingerprint must be a SHA-256 hex digest"
        );
        let bytes = hex::decode(&value).context("decode Hysteria2 certificate fingerprint")?;
        Ok(Self {
            fingerprint: bytes.as_slice().try_into().map_err(|_| {
                anyhow::anyhow!("Hysteria2 certificate fingerprint length is invalid")
            })?,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        })
    }
}

impl ServerCertVerifier for CertificateFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if digest.as_slice() == self.fingerprint.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "Hysteria2 server certificate SHA-256 fingerprint mismatch".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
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
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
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

#[derive(Debug)]
pub(crate) struct CertificatePinsVerifier {
    fingerprints: Vec<[u8; 32]>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl CertificatePinsVerifier {
    pub(crate) fn from_sha256_values(values: &[String]) -> Result<Self> {
        Ok(Self {
            fingerprints: parse_certificate_sha256_pins(values)?,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        })
    }
}

impl ServerCertVerifier for CertificatePinsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if self
            .fingerprints
            .iter()
            .any(|fingerprint| digest.as_slice() == fingerprint.as_slice())
        {
            return Ok(ServerCertVerified::assertion());
        }
        Err(RustlsError::General(
            "server certificate SHA-256 pin mismatch".to_string(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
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
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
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

/// CA chain verification AND certificate pins: configuring both
/// a custom CA and pins must apply both checks (the pin is a
/// safety net under the CA), never silently drop one of them.
#[derive(Debug)]
struct PinnedCaVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: CertificatePinsVerifier,
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.pins
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub(crate) fn parse_certificate_sha256_pins(values: &[String]) -> Result<Vec<[u8; 32]>> {
    let mut fingerprints = Vec::new();
    for value in values {
        for value in value.split(',') {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let value = if value
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sha256:"))
            {
                &value[7..]
            } else {
                value
            };
            let value = value
                .chars()
                .filter(|ch| !ch.is_ascii_whitespace() && *ch != ':')
                .collect::<String>();
            ensure!(
                value.len() == 64,
                "certificate SHA-256 pin must be a hex digest"
            );
            let bytes = hex::decode(&value).context("decode certificate SHA-256 pin")?;
            let pin: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("certificate SHA-256 pin length is invalid"))?;
            if !fingerprints.contains(&pin) {
                fingerprints.push(pin);
            }
        }
    }
    ensure!(
        values.is_empty() || !fingerprints.is_empty(),
        "certificate SHA-256 pin list contains no pin"
    );
    Ok(fingerprints)
}

fn supported_signature_schemes() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::ED25519,
    ]
}

pub fn init_crypto() {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        // Another provider was installed first (embedding host);
        // surface it instead of silently running on unknown
        // crypto defaults.
        tracing::warn!(
            "rustls default crypto provider was already installed; keeping the existing provider"
        );
    }
}

pub fn client_config(insecure: bool) -> Arc<ClientConfig> {
    client_config_with_fingerprint(insecure, None)
}

pub fn client_config_early_data(insecure: bool) -> Arc<ClientConfig> {
    client_config_with_fingerprint_early_data(insecure, None)
}

pub fn client_config_with_fingerprint(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
) -> Arc<ClientConfig> {
    build_client_config(insecure, fingerprint, false)
}

pub fn client_config_with_fingerprint_early_data(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
) -> Arc<ClientConfig> {
    build_client_config(insecure, fingerprint, true)
}

pub fn client_config_with_custom_roots(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
) -> Result<Arc<ClientConfig>> {
    client_config_with_custom_root_material(insecure, ca_cert_paths, &[])
}

pub fn client_config_with_custom_roots_early_data(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
) -> Result<Arc<ClientConfig>> {
    client_config_with_custom_root_material_early_data(insecure, ca_cert_paths, &[])
}

pub fn client_config_with_custom_root_material(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
) -> Result<Arc<ClientConfig>> {
    client_config_with_custom_root_material_and_system_roots(
        insecure,
        ca_cert_paths,
        ca_certificates,
        false,
    )
}

pub fn client_config_with_custom_root_material_and_system_roots(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
) -> Result<Arc<ClientConfig>> {
    client_config_with_custom_root_material_options(
        insecure,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        &[],
    )
}

pub fn client_config_with_custom_root_material_options(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
    pinned_cert_sha256: &[String],
) -> Result<Arc<ClientConfig>> {
    client_config_with_fingerprint_and_custom_root_material_options(
        insecure,
        None,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        pinned_cert_sha256,
    )
}

pub fn client_config_with_custom_root_material_early_data(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
) -> Result<Arc<ClientConfig>> {
    client_config_with_custom_root_material_early_data_and_system_roots(
        insecure,
        ca_cert_paths,
        ca_certificates,
        false,
    )
}

pub fn client_config_with_custom_root_material_early_data_and_system_roots(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
) -> Result<Arc<ClientConfig>> {
    client_config_with_custom_root_material_early_data_options(
        insecure,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        &[],
    )
}

pub fn client_config_with_custom_root_material_early_data_options(
    insecure: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
    pinned_cert_sha256: &[String],
) -> Result<Arc<ClientConfig>> {
    build_client_config_with_custom_roots(
        insecure,
        None,
        true,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        pinned_cert_sha256,
    )
}

pub fn client_config_with_fingerprint_and_custom_roots(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    ca_cert_paths: &[PathBuf],
) -> Result<Arc<ClientConfig>> {
    client_config_with_fingerprint_and_custom_root_material(
        insecure,
        fingerprint,
        ca_cert_paths,
        &[],
    )
}

pub fn client_config_with_fingerprint_and_custom_root_material(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
) -> Result<Arc<ClientConfig>> {
    client_config_with_fingerprint_and_custom_root_material_and_system_roots(
        insecure,
        fingerprint,
        ca_cert_paths,
        ca_certificates,
        false,
    )
}

pub fn client_config_with_fingerprint_and_custom_root_material_and_system_roots(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
) -> Result<Arc<ClientConfig>> {
    client_config_with_fingerprint_and_custom_root_material_options(
        insecure,
        fingerprint,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        &[],
    )
}

pub fn client_config_with_fingerprint_and_custom_root_material_options(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
    pinned_cert_sha256: &[String],
) -> Result<Arc<ClientConfig>> {
    build_client_config_with_custom_roots(
        insecure,
        fingerprint,
        false,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        pinned_cert_sha256,
    )
}

pub fn client_config_with_fingerprint_and_custom_root_material_early_data_options(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
    pinned_cert_sha256: &[String],
) -> Result<Arc<ClientConfig>> {
    build_client_config_with_custom_roots(
        insecure,
        fingerprint,
        true,
        ca_cert_paths,
        ca_certificates,
        disable_system_roots,
        pinned_cert_sha256,
    )
}

fn build_client_config_with_custom_roots(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    early_data: bool,
    ca_cert_paths: &[PathBuf],
    ca_certificates: &[String],
    disable_system_roots: bool,
    pinned_cert_sha256: &[String],
) -> Result<Arc<ClientConfig>> {
    // `insecure` must not silently override pins/CA: an operator
    // who configured a pin as a safety net under `insecure`
    // would otherwise get no verification at all. Refuse that
    // combination. Pins plus a custom CA is unambiguous and
    // strictly stronger than either alone, so both checks apply
    // (PinnedCaVerifier); rejecting it broke configurations
    // that set both.
    ensure!(
        !insecure
            || (pinned_cert_sha256.is_empty()
                && ca_cert_paths.is_empty()
                && ca_certificates.is_empty()
                && !disable_system_roots),
        "insecure TLS cannot be combined with certificate pins or custom CA settings; remove one of them"
    );
    if insecure {
        return Ok(build_client_config(insecure, fingerprint, early_data));
    }
    let has_custom_ca = !ca_cert_paths.is_empty() || !ca_certificates.is_empty();
    if !pinned_cert_sha256.is_empty() && !has_custom_ca {
        // Pin-only: no CA chain check (self-signed servers).
        let mut config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(
                CertificatePinsVerifier::from_sha256_values(pinned_cert_sha256)?,
            ))
            .with_no_client_auth();
        config.alpn_protocols = fingerprint
            .map(UtlsFingerprint::rustls_alpn_protocols)
            .unwrap_or_default();
        config.enable_early_data = early_data;
        return Ok(Arc::new(config));
    }
    if !has_custom_ca && !disable_system_roots {
        return Ok(build_client_config(insecure, fingerprint, early_data));
    }
    let mut roots = RootCertStore::empty();
    if !disable_system_roots {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for path in ca_cert_paths {
        for cert in load_certs(path)? {
            roots
                .add(cert)
                .with_context(|| format!("add custom root certificate {}", path.display()))?;
        }
    }
    for (index, pem) in ca_certificates.iter().enumerate() {
        let label = format!("inline custom root certificate {}", index + 1);
        for cert in load_certs_from_pem(&label, pem)? {
            roots.add(cert).with_context(|| format!("add {label}"))?;
        }
    }
    let mut config = if pinned_cert_sha256.is_empty() {
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        // Custom CA + pins: chain/name/expiry verification
        // against the roots AND the pin must both pass.
        let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .context("build CA certificate verifier")?;
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCaVerifier {
                inner,
                pins: CertificatePinsVerifier::from_sha256_values(pinned_cert_sha256)?,
            }))
            .with_no_client_auth()
    };
    config.alpn_protocols = fingerprint
        .map(UtlsFingerprint::rustls_alpn_protocols)
        .unwrap_or_default();
    config.enable_early_data = early_data;
    if let Some(fingerprint) = fingerprint {
        tracing::debug!(
            fingerprint = %fingerprint,
            profile = fingerprint.rustls_profile_note(),
            "applied uTLS-like rustls client profile"
        );
    }
    Ok(Arc::new(config))
}

fn build_client_config(
    insecure: bool,
    fingerprint: Option<UtlsFingerprint>,
    early_data: bool,
) -> Arc<ClientConfig> {
    let mut config = if insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = fingerprint
        .map(UtlsFingerprint::rustls_alpn_protocols)
        .unwrap_or_default();
    config.enable_early_data = early_data;
    if let Some(fingerprint) = fingerprint {
        tracing::debug!(
            fingerprint = %fingerprint,
            profile = fingerprint.rustls_profile_note(),
            "applied uTLS-like rustls client profile"
        );
    }
    Arc::new(config)
}

pub fn server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let (certs, key) = server_identity(Some(cert_path), Some(key_path), &[], None, "TLS server")?;
    let mut config = build_server_config(
        certs,
        key,
        &format!(
            "cert {} and key {}",
            DisplayPath(cert_path),
            DisplayPath(key_path)
        ),
    )?;
    config.alpn_protocols.clear();
    Ok(Arc::new(config))
}

pub fn server_config_early_data(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let mut config = Arc::unwrap_or_clone(server_config(cert_path, key_path)?);
    config.max_early_data_size = MAX_EARLY_DATA_SIZE;
    Ok(Arc::new(config))
}

pub fn server_config_from_material(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    certificates: &[String],
    key: Option<&str>,
    label: &str,
) -> Result<Arc<ServerConfig>> {
    let (certs, key) = server_identity(cert_path, key_path, certificates, key, label)?;
    let mut config = build_server_config(certs, key, label)?;
    config.alpn_protocols.clear();
    Ok(Arc::new(config))
}

pub fn server_config_early_data_from_material(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    certificates: &[String],
    key: Option<&str>,
    label: &str,
) -> Result<Arc<ServerConfig>> {
    let mut config = Arc::unwrap_or_clone(server_config_from_material(
        cert_path,
        key_path,
        certificates,
        key,
        label,
    )?);
    config.max_early_data_size = MAX_EARLY_DATA_SIZE;
    Ok(Arc::new(config))
}

pub fn server_identity(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    certificates: &[String],
    key: Option<&str>,
    label: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    // An empty path means "unset" on every backend (the
    // BoringSSL/ECH path already treated it that way); a path
    // *and* inline material is ambiguous and previously the
    // path silently won, so refuse it explicitly.
    let cert_path = cert_path.filter(|path| !path.as_os_str().is_empty());
    let key_path = key_path.filter(|path| !path.as_os_str().is_empty());
    ensure!(
        cert_path.is_none() || certificates.is_empty(),
        "{label} sets both a certificate path and inline certificates; remove one of them"
    );
    ensure!(
        key_path.is_none() || key.is_none_or(|key| key.trim().is_empty()),
        "{label} sets both a private key path and an inline private key; remove one of them"
    );
    let certs = if let Some(path) = cert_path {
        load_certs(path)?
    } else {
        ensure!(!certificates.is_empty(), "{label} is missing certificate");
        // Cap before joining so the join allocation itself is
        // bounded by the same limit the parser enforces.
        let total: usize = certificates.iter().map(|cert| cert.len() + 1).sum();
        ensure!(
            total <= MAX_CERT_FILE_LEN,
            "{label} certificate exceeds the {MAX_CERT_FILE_LEN}-byte limit"
        );
        load_certs_from_pem(&format!("{label} certificate"), &certificates.join("\n"))?
    };
    let key = if let Some(path) = key_path {
        load_key(path)?
    } else {
        load_key_from_pem(
            &format!("{label} private key"),
            key.with_context(|| format!("{label} is missing private key"))?,
        )?
    };
    Ok((certs, key))
}

pub fn present_path(path: &Path) -> Option<&Path> {
    (!path.as_os_str().is_empty()).then_some(path)
}

fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    label: &str,
) -> Result<ServerConfig> {
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .with_context(|| format!("build TLS server config with {label}"))
}

pub(crate) fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = crate::io_util::read_regular_file_capped(path, MAX_CERT_FILE_LEN)
        .with_context(|| format!("read certificate {}", DisplayPath(path)))?;
    let mut reader = BufReader::new(bytes.as_slice());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read certificate {}", DisplayPath(path)))?;
    anyhow::ensure!(
        !certs.is_empty(),
        "certificate file contains no certificate"
    );
    Ok(certs)
}

pub(crate) fn load_certs_from_pem(label: &str, pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    ensure!(
        pem.len() <= MAX_CERT_FILE_LEN,
        "{label} exceeds the {MAX_CERT_FILE_LEN}-byte limit"
    );
    let mut reader = BufReader::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read {label}"))?;
    anyhow::ensure!(!certs.is_empty(), "{label} contains no certificate");
    Ok(certs)
}

pub(crate) fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let bytes = crate::io_util::read_regular_file_capped(path, MAX_KEY_FILE_LEN)
        .with_context(|| format!("read private key {}", DisplayPath(path)))?;
    let mut reader = BufReader::new(bytes.as_slice());
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("read private key {}", DisplayPath(path)))?
        .with_context(|| format!("private key file contains no key: {}", DisplayPath(path)))
}

pub(crate) fn load_key_from_pem(label: &str, pem: &str) -> Result<PrivateKeyDer<'static>> {
    ensure!(
        pem.len() <= MAX_KEY_FILE_LEN,
        "{label} exceeds the {MAX_KEY_FILE_LEN}-byte limit"
    );
    let mut reader = BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("read {label}"))?
        .with_context(|| format!("{label} contains no private key"))
}

struct DisplayPath<'a>(&'a Path);

impl fmt::Display for DisplayPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

#[cfg(test)]
mod tests;
