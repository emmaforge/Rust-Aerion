use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn panel_header() -> Value {
    serde_json::json!({
        "type": "http",
        "request": {
            "path": ["/"],
            "method": "GET",
            "headers": {"Host": "example.com", "User-Agent": ["Mozilla/5.0"]},
            "version": "1.1"
        },
        "response": {"reason": "OK", "status": "200", "version": "1.1"}
    })
}

#[test]
fn parses_panel_and_xray_header_shapes() -> Result<()> {
    let options = TcpHttpHeaderOptions::parse_xray_header(&panel_header())?
        .context("http header must parse")?;
    assert_eq!(options.request_method, "GET");
    assert_eq!(options.request_paths, vec!["/".to_string()]);
    assert_eq!(options.response_status, 200);
    assert_eq!(options.response_reason, "OK");
    assert!(
        options
            .request_headers
            .iter()
            .any(|(name, values)| name == "Host" && values == &vec!["example.com".to_string()])
    );

    // Bare {type: "http"} gets Xray-compatible defaults.
    let options = TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({"type": "http"}))?
        .context("bare http header must parse")?;
    assert_eq!(options, TcpHttpHeaderOptions::default());

    // PHP empty-array headers and string path are accepted.
    let options = TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({
        "type": "http",
        "request": {"path": "/camouflage", "headers": []},
        "response": {"status": 204, "headers": {"Content-Type": "text/html"}}
    }))?
    .context("php-shaped header must parse")?;
    assert_eq!(options.request_paths, vec!["/camouflage".to_string()]);
    assert!(options.request_headers.is_empty());
    assert_eq!(options.response_status, 204);
    Ok(())
}

#[test]
fn none_and_empty_mean_no_camouflage_but_other_types_reject() {
    assert_eq!(
        TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({"type": "none"})).unwrap(),
        None
    );
    assert_eq!(
        TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({})).unwrap(),
        None
    );
    let error =
        TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({"type": "srtp"})).unwrap_err();
    assert!(error.to_string().contains("srtp"), "{error}");
    // A none header carrying sections must not silently drop them.
    assert!(
        TcpHttpHeaderOptions::parse_xray_header(
            &serde_json::json!({"type": "none", "request": {"path": ["/"]}})
        )
        .is_err()
    );
}

#[test]
fn rejects_unknown_fields_and_head_injection() {
    for value in [
        serde_json::json!({"type": "http", "bogus": 1}),
        serde_json::json!({"type": "http", "request": {"bogus": 1}}),
        serde_json::json!({"type": "http", "response": {"bogus": 1}}),
        // CRLF injection through a header value.
        serde_json::json!({"type": "http", "request": {"headers": {"X-Test": "a\r\nInjected: 1"}}}),
        serde_json::json!({"type": "http", "request": {"path": ["no-leading-slash"]}}),
        serde_json::json!({"type": "http", "request": {"path": ["/a b"]}}),
        serde_json::json!({"type": "http", "request": {"method": "GE T"}}),
        serde_json::json!({"type": "http", "request": {"version": "2"}}),
        serde_json::json!({"type": "http", "response": {"status": 99}}),
        serde_json::json!({"type": "http", "response": {"reason": "OK\r\nX: y"}}),
    ] {
        assert!(
            TcpHttpHeaderOptions::parse_xray_header(&value).is_err(),
            "{value} must reject"
        );
    }
}

#[tokio::test]
async fn client_and_server_handshakes_exchange_heads_then_raw_bytes() -> Result<()> {
    let options = TcpHttpHeaderOptions::parse_xray_header(&panel_header())?
        .context("http header must parse")?;
    let (mut client, mut server) = tokio::io::duplex(4096);
    let server_options = options.clone();
    let server_task = tokio::spawn(async move {
        server_handshake(&mut server, &server_options).await?;
        let mut buffer = [0u8; 5];
        server.read_exact(&mut buffer).await?;
        server.write_all(b"pong!").await?;
        Ok::<_, anyhow::Error>(buffer)
    });
    client_handshake(&mut client, &options, "fallback.example.com").await?;
    client.write_all(b"ping!").await?;
    let mut buffer = [0u8; 5];
    client.read_exact(&mut buffer).await?;
    assert_eq!(&buffer, b"pong!");
    assert_eq!(&server_task.await??, b"ping!");
    Ok(())
}

#[tokio::test]
async fn server_rejects_unconfigured_path_and_accepts_any_host() -> Result<()> {
    let options = TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({
        "type": "http",
        "request": {"path": ["/only"], "headers": {}}
    }))?
    .context("http header must parse")?;

    // Wrong path: explicit error, no response head.
    let (mut client, mut server) = tokio::io::duplex(4096);
    client
        .write_all(b"GET /other HTTP/1.1\r\nHost: anything.example\r\n\r\n")
        .await?;
    let error = server_handshake(&mut server, &options).await.unwrap_err();
    assert!(error.to_string().contains("/other"), "{error}");

    // Free-flow Host with the configured path (query tolerated).
    let (mut client, mut server) = tokio::io::duplex(4096);
    client
        .write_all(b"POST /only?x=1 HTTP/1.1\r\nHost: free.flow.example\r\n\r\n")
        .await?;
    server_handshake(&mut server, &options).await?;
    let mut response = [0u8; 64];
    let read = client.read(&mut response).await?;
    assert!(
        String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 200 OK\r\n"),
        "{}",
        String::from_utf8_lossy(&response[..read])
    );
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_request_line_and_host_injection() -> Result<()> {
    let options = TcpHttpHeaderOptions::default();
    let (mut client, mut server) = tokio::io::duplex(4096);
    client
        .write_all(b"GET / HTTP/1.1 EXTRA\r\nHost: example.com\r\n\r\n")
        .await?;
    assert!(server_handshake(&mut server, &options).await.is_err());

    let (mut client, _server) = tokio::io::duplex(4096);
    assert!(
        client_handshake(&mut client, &options, "evil.example\r\nInjected: 1")
            .await
            .is_err()
    );
    Ok(())
}
