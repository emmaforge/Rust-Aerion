use super::*;

#[test]
fn transport_alpn_matches_wire_protocol() -> Result<()> {
    for (network, expected) in [
        ("tcp", Vec::new()),
        ("ws", vec![b"http/1.1".to_vec()]),
        ("httpupgrade", vec![b"http/1.1".to_vec()]),
        ("xhttp", vec![b"http/1.1".to_vec()]),
        ("h2", vec![b"h2".to_vec()]),
        ("grpc", vec![b"h2".to_vec()]),
    ] {
        let transport = VlessTransportConfig::from_network(network, None, None, vec![])?;
        assert_eq!(transport.alpn_protocols(), expected, "{network}");
    }
    Ok(())
}

#[test]
fn explicit_alpn_cannot_override_http_transport_protocol() -> Result<()> {
    let ws = VlessTransportConfig::websocket(None, None, vec![]);
    let http1 = vec![b"http/1.1".to_vec()];
    assert_eq!(ws.resolve_alpn_protocols(vec![])?, http1);
    assert_eq!(ws.resolve_alpn_protocols(http1.clone())?, http1);
    assert!(ws.resolve_alpn_protocols(vec![b"h2".to_vec()]).is_err());
    assert!(
        ws.resolve_alpn_protocols(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .is_err()
    );
    let raw = VlessTransportConfig::tcp();
    assert_eq!(
        raw.resolve_alpn_protocols(vec![b"custom".to_vec()])?,
        vec![b"custom".to_vec()]
    );
    Ok(())
}

#[test]
fn grpc_service_name_maps_to_tun_path() {
    let transport = VlessTransportConfig::grpc(Some("TunService".to_string()), None, vec![]);
    assert_eq!(transport.path, "/TunService/Tun");
}

#[test]
fn grpc_xray_style_path_uses_stream_before_pipe() {
    let transport =
        VlessTransportConfig::grpc(Some("/my/service/Tun|TunMulti".to_string()), None, vec![]);
    assert_eq!(transport.path, "/my/service/Tun");
}

#[test]
fn xhttp_preserves_all_modes_and_defaults_to_auto() -> Result<()> {
    for mode in ["auto", "stream-one", "stream-up", "packet-up"] {
        let transport = VlessTransportConfig::xhttp(
            Some("x".to_string()),
            None,
            vec![],
            Some(mode.to_string()),
        )?;
        assert_eq!(transport.kind, VlessTransportKind::Xhttp);
        assert_eq!(transport.path, "/x");
        assert_eq!(transport.mode, mode);
    }
    // No mode configured is Xray's "auto", not stream-one.
    let transport = VlessTransportConfig::xhttp(None, None, vec![], None)?;
    assert_eq!(transport.mode, "auto");
    let transport = VlessTransportConfig::xhttp(None, None, vec![], Some("  ".to_string()))?;
    assert_eq!(transport.mode, "auto");
    assert!(VlessTransportConfig::xhttp(None, None, vec![], Some("bogus".to_string())).is_err());
    Ok(())
}

#[test]
fn splithttp_is_xhttp_alias() -> Result<()> {
    let transport =
        VlessTransportConfig::from_network("splithttp", Some("/split".to_string()), None, vec![])?;
    assert_eq!(transport.kind, VlessTransportKind::Xhttp);
    assert_eq!(transport.path, "/split");
    assert_eq!(transport.mode, "auto");
    Ok(())
}

#[test]
fn xhttp_server_alpn_offers_h2_after_http11() -> Result<()> {
    let client = VlessTransportConfig::xhttp(None, None, vec![], None)?;
    assert_eq!(client.alpn_protocols(), vec![b"http/1.1".to_vec()]);
    let server = client.for_server();
    assert_eq!(
        server.alpn_protocols(),
        vec![b"http/1.1".to_vec(), b"h2".to_vec()]
    );
    Ok(())
}

#[test]
fn xhttp_extra_ignores_unknown_and_rejects_misplaced_fields() {
    let extra = serde_json::json!({"unknownFieldXYZ": 1});
    VlessTransportConfig::xhttp_with_extra(
        None,
        None,
        vec![],
        Some("packet-up".to_string()),
        Some(&extra),
    )
    .expect("unknown extra field warn-ignored like Xray, must not kill node");

    // uplinkDataPlacement header is packet-up only (Xray rule).
    let extra = serde_json::json!({"uplinkDataPlacement": "header"});
    assert!(
        VlessTransportConfig::xhttp_with_extra(
            None,
            None,
            vec![],
            Some("auto".to_string()),
            Some(&extra),
        )
        .is_err()
    );
    assert!(
        VlessTransportConfig::xhttp_with_extra(
            None,
            None,
            vec![],
            Some("packet-up".to_string()),
            Some(&extra),
        )
        .is_ok()
    );

    // xmux/downloadSettings are client-only and accepted as a
    // documented server no-op; extra.headers merge into transport.
    let extra = serde_json::json!({
        "xmux": {"maxConcurrency": "16-32", "hKeepAlivePeriod": 5},
        "downloadSettings": {"address": "127.0.0.1", "port": 443},
        "headers": {"X-Custom": "abc"}
    });
    let transport = VlessTransportConfig::xhttp_with_extra(
        None,
        None,
        vec![],
        Some("stream-up".to_string()),
        Some(&extra),
    )
    .unwrap();
    assert!(
        transport
            .headers
            .iter()
            .any(|(k, v)| k == "X-Custom" && v == "abc")
    );
}

#[tokio::test]
async fn into_tcp_stream_unwraps_nested_plain_tcp_and_rejects_wrapped() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (client, _accepted) = tokio::try_join!(
        tokio::net::TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    // The plain transport path boxes an already-boxed stream.
    let nested: BoxedTransportStream = Box::new(Box::new(client) as BoxedTransportStream);
    assert!(into_tcp_stream(nested).is_ok());
    let wrapped: BoxedTransportStream = Box::new(tokio::io::duplex(64).0);
    assert!(into_tcp_stream(wrapped).is_err());
    Ok(())
}
