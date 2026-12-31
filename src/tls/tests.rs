use super::*;
use anyhow::{Context, Result};
use std::io::Read;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::test]
async fn accepts_tls13_early_data_after_ticket_resumption() -> Result<()> {
    init_crypto();

    let temp = tempfile::tempdir()?;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = temp.path().join("early.crt");
    let key_path = temp.path().join("early.key");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.signing_key.serialize_pem())?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(server_config_early_data(&cert_path, &key_path)?);
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await?;
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut stream = acceptor.accept(stream).await?;
                if let Some(mut early_data) = stream.get_mut().1.early_data() {
                    let mut buf = Vec::new();
                    early_data.read_to_end(&mut buf)?;
                    if !buf.is_empty() {
                        stream.write_all(b"EARLY:").await?;
                        stream.write_all(&buf).await?;
                    }
                }
                stream.write_all(b"LATE:").await?;
                let mut buf = [0u8; 1024];
                loop {
                    let read = stream.read(&mut buf).await?;
                    if read == 0 {
                        stream.shutdown().await?;
                        return Ok::<(), anyhow::Error>(());
                    }
                    stream.write_all(&buf[..read]).await?;
                }
            });
        }
        Ok::<(), anyhow::Error>(())
    });

    let config = client_config_early_data(true);
    let (accepted, body) = early_data_roundtrip(config.clone(), addr, b"hello").await?;
    assert!(!accepted);
    assert_eq!(body, b"LATE:hello");

    let (accepted, body) = early_data_roundtrip(config, addr, b"world").await?;
    assert!(accepted);
    assert_eq!(body, b"EARLY:worldLATE:");

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn accepts_inline_server_certificate_material() -> Result<()> {
    init_crypto();

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(server_config_from_material(
        None,
        None,
        std::slice::from_ref(&cert_pem),
        Some(&key_pem),
        "inline TLS test",
    )?);
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let mut stream = acceptor.accept(stream).await?;
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        Ok::<(), anyhow::Error>(())
    });

    let config =
        client_config_with_custom_root_material(false, &[], std::slice::from_ref(&cert_pem))?;
    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost").context("build server name")?;
    let mut stream = TlsConnector::from(config)
        .connect(server_name, tcp)
        .await
        .context("connect inline TLS server")?;
    stream.write_all(b"hello").await?;
    let mut echoed = [0u8; 5];
    stream.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"hello");
    server_task.await??;
    Ok(())
}

struct CertificateChain {
    root: String,
    intermediate: String,
    leaf: String,
    key: String,
}

fn certificate_chain(expired: bool) -> Result<CertificateChain> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    };

    let ca_params = |name: &str| -> Result<CertificateParams> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Ok(params)
    };
    let root_params = ca_params("TLS regression root")?;
    let root_key = KeyPair::generate()?;
    let root = root_params.self_signed(&root_key)?;
    let root_issuer = Issuer::from_params(&root_params, &root_key);
    let intermediate_params = ca_params("TLS regression intermediate")?;
    let intermediate_key = KeyPair::generate()?;
    let intermediate = intermediate_params.signed_by(&intermediate_key, &root_issuer)?;
    let intermediate_issuer = Issuer::from_params(&intermediate_params, &intermediate_key);
    let mut leaf_params = CertificateParams::new(vec!["chain.test".to_owned()])?;
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    if expired {
        leaf_params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    let leaf_key = KeyPair::generate()?;
    let leaf = leaf_params.signed_by(&leaf_key, &intermediate_issuer)?;
    Ok(CertificateChain {
        root: root.pem(),
        intermediate: intermediate.pem(),
        leaf: leaf.pem(),
        key: leaf_key.serialize_pem(),
    })
}

async fn certificate_chain_error(
    chain: &CertificateChain,
    include_intermediate: bool,
    trusted_root: &str,
    server_name: &str,
) -> Result<Option<rustls::CertificateError>> {
    init_crypto();
    let mut certificates = vec![chain.leaf.clone()];
    if include_intermediate {
        certificates.push(chain.intermediate.clone());
    }
    let server_config = server_config_from_material(
        None,
        None,
        &certificates,
        Some(&chain.key),
        "certificate chain regression",
    )?;
    let client_config = client_config_with_custom_root_material_options(
        false,
        &[],
        &[trusted_root.to_owned()],
        true,
        &[],
    )?;
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let connector = TlsConnector::from(client_config);
    let acceptor = TlsAcceptor::from(server_config);
    let name = ServerName::try_from(server_name.to_owned())?;
    let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            connector.connect(name, client_io),
            acceptor.accept(server_io)
        )
    })
    .await
    .context("certificate chain handshake timed out")?;
    match client {
        Ok(_) => {
            server.context("server certificate chain handshake failed")?;
            Ok(None)
        }
        Err(error) => match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<RustlsError>())
        {
            Some(RustlsError::InvalidCertificate(reason)) => Ok(Some(reason.clone())),
            _ => bail!("unexpected certificate chain handshake error: {error}"),
        },
    }
}

#[tokio::test]
async fn accepts_complete_intermediate_certificate_chain() -> Result<()> {
    let chain = certificate_chain(false)?;
    assert!(
        certificate_chain_error(&chain, true, &chain.root, "chain.test")
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn rejects_missing_intermediate_certificate() -> Result<()> {
    let chain = certificate_chain(false)?;
    assert!(
        certificate_chain_error(&chain, false, &chain.root, "chain.test")
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn rejects_untrusted_certificate_chain() -> Result<()> {
    let chain = certificate_chain(false)?;
    let unrelated = certificate_chain(false)?;
    assert!(
        certificate_chain_error(&chain, true, &unrelated.root, "chain.test")
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn rejects_certificate_chain_for_wrong_hostname() -> Result<()> {
    let chain = certificate_chain(false)?;
    assert!(
        certificate_chain_error(&chain, true, &chain.root, "other.test")
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn rejects_expired_certificate_in_chain() -> Result<()> {
    let chain = certificate_chain(true)?;
    assert!(
        certificate_chain_error(&chain, true, &chain.root, "chain.test")
            .await?
            .is_some()
    );
    Ok(())
}

async fn early_data_roundtrip(
    config: Arc<ClientConfig>,
    addr: std::net::SocketAddr,
    payload: &[u8],
) -> Result<(bool, Vec<u8>)> {
    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost").context("build server name")?;
    let mut stream = TlsConnector::from(config)
        .early_data(true)
        .connect(server_name, tcp)
        .await
        .context("connect with early data")?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await?;
    let accepted = stream.get_ref().1.is_early_data_accepted();
    Ok((accepted, body))
}

#[test]
fn load_certs_and_key_reject_oversize_and_non_regular_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    // Oversize cert/key files fail on the cap before PEM parsing.
    let big_cert = temp.path().join("big.crt");
    std::fs::write(&big_cert, vec![b'A'; MAX_CERT_FILE_LEN + 1])?;
    let error = load_certs(&big_cert).unwrap_err();
    assert!(
        format!("{error:#}").contains("over the"),
        "cert cap error: {error:#}"
    );
    let big_key = temp.path().join("big.key");
    std::fs::write(&big_key, vec![b'A'; MAX_KEY_FILE_LEN + 1])?;
    assert!(load_key(&big_key).is_err());
    // A directory (and by the same check a FIFO) is refused
    // without opening it, so startup cannot hang on it.
    assert!(load_certs(temp.path()).is_err());
    assert!(load_key(temp.path()).is_err());
    // Inline material is capped the same way.
    assert!(load_certs_from_pem("test", &"A".repeat(MAX_CERT_FILE_LEN + 1)).is_err());
    assert!(load_key_from_pem("test", &"A".repeat(MAX_KEY_FILE_LEN + 1)).is_err());
    // A real cert/key pair still loads from disk.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = temp.path().join("ok.crt");
    let key_path = temp.path().join("ok.key");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.signing_key.serialize_pem())?;
    assert_eq!(load_certs(&cert_path)?.len(), 1);
    load_key(&key_path)?;
    Ok(())
}

#[test]
fn insecure_combined_with_pin_or_ca_is_rejected() {
    let pin = vec!["aa".repeat(32)];
    assert!(client_config_with_custom_root_material_options(true, &[], &[], false, &pin).is_err());
    assert!(
        client_config_with_custom_root_material_options(
            true,
            &[PathBuf::from("ca.pem")],
            &[],
            false,
            &[]
        )
        .is_err()
    );
    // Pin + CA applies both checks and builds with real CA
    // material (a missing CA file still errors on load).
    assert!(
        client_config_with_custom_root_material_options(
            false,
            &[PathBuf::from("ca.pem")],
            &[],
            false,
            &pin
        )
        .is_err()
    );
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    assert!(
        client_config_with_custom_root_material_options(
            false,
            &[],
            &[certified.cert.pem()],
            false,
            &pin
        )
        .is_ok()
    );
    // Each option alone still builds.
    assert!(client_config_with_custom_root_material_options(true, &[], &[], false, &[]).is_ok());
    assert!(client_config_with_custom_root_material_options(false, &[], &[], false, &pin).is_ok());
}

#[test]
fn empty_pin_list_is_rejected() {
    assert!(parse_certificate_sha256_pins(&["".to_string()]).is_err());
    assert!(parse_certificate_sha256_pins(&[",".to_string()]).is_err());
    assert!(parse_certificate_sha256_pins(&[]).unwrap().is_empty());
}

#[test]
fn server_identity_rejects_path_and_inline_together() {
    let certs = vec!["-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----".to_string()];
    assert!(
        server_identity(
            Some(Path::new("cert.pem")),
            Some(Path::new("key.pem")),
            &certs,
            None,
            "test",
        )
        .is_err()
    );
    assert!(
        server_identity(
            None,
            Some(Path::new("key.pem")),
            &certs,
            Some("inline-key"),
            "test",
        )
        .is_err()
    );
}

#[test]
fn server_tls_material_debug_redacts_key() {
    let material = ServerTlsMaterial {
        cert_path: None,
        key_path: None,
        certificates: Vec::new(),
        key: Some("super-secret-private-key".to_string()),
        label: "test".to_string(),
        alpn_protocols: Vec::new(),
        early_data: false,
        ech: None,
    };
    assert!(!format!("{material:?}").contains("super-secret-private-key"));
}
