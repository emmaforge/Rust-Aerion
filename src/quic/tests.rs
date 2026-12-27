use super::*;

#[test]
fn applies_only_protocol_supported_congestion_controls() -> Result<()> {
    let mut transport = quinn::TransportConfig::default();
    apply_congestion_controller(
        &mut transport,
        "",
        QuicCongestion::Bbr,
        BBR_RENO_CONGESTION_CONTROLS,
        "Hysteria2",
        "congestion_control",
    )?;

    let error = apply_congestion_controller(
        &mut transport,
        "new_reno",
        QuicCongestion::Bbr,
        BBR_RENO_CONGESTION_CONTROLS,
        "Hysteria2",
        "congestion_control",
    )
    .expect_err("Hysteria2 does not accept the new_reno alias");
    assert!(
        error
            .to_string()
            .contains("unsupported Hysteria2 congestion_control new_reno")
    );
    Ok(())
}

#[test]
fn server_endpoint_recv_capacity_covers_quic_go_initial() {
    // quic-go pads Initial datagrams to 1280 bytes (plus 8 bytes
    // of salamander salt on Hy2 nodes) before learning our
    // transport parameters. quinn sizes receive buffers from
    // max_udp_payload_size, so capping it at 1200 truncated
    // those datagrams and broke the handshake.
    assert!(
        server_endpoint_config().get_max_udp_payload_size() >= 1280,
        "endpoint receive capacity must cover 1280-byte Initial datagrams"
    );
}

fn h3_frame(frame_type: u64, payload_len: usize) -> Vec<u8> {
    fn varint(mut value: u64) -> Vec<u8> {
        if value < 64 {
            return vec![value as u8];
        }
        if value < 16_384 {
            value |= 0x4000;
            return value.to_be_bytes()[6..].to_vec();
        }
        if value < 1_073_741_824 {
            value |= 0x8000_0000;
            return value.to_be_bytes()[4..].to_vec();
        }
        value |= 0xc000_0000_0000_0000;
        value.to_be_bytes().to_vec()
    }
    let mut frame = varint(frame_type);
    frame.extend(varint(payload_len as u64));
    frame.resize(frame.len() + payload_len, 0x61);
    frame
}

#[test]
fn h3_budget_refuses_oversized_declared_headers_before_payload() {
    // Only the frame header is fed: the declared HEADERS
    // payload alone exceeds the budget, so it must be refused
    // before a single payload byte is delivered to h3.
    let mut budget = H3RecvBudget::default();
    let header_only = &h3_frame(0x01, H3_HEADERS_BUDGET_BYTES + 1)[..5];
    assert!(budget.process(header_only).is_err());
    assert_eq!(
        budget.pre_headers_delivered, 0,
        "refused chunk not accounted"
    );
}

#[test]
fn h3_budget_bounds_cumulative_pre_headers_bytes() {
    // Unknown frames before HEADERS count too: 600 KiB of
    // grease plus a 600 KiB HEADERS frame crosses 1 MiB even
    // though each frame individually fits.
    let mut budget = H3RecvBudget::default();
    budget
        .process(&h3_frame(0x21, 600 * 1024))
        .expect("grease within budget");
    assert!(
        budget.process(&h3_frame(0x01, 600 * 1024)).is_err(),
        "cumulative pre-headers bytes over budget must be refused"
    );
    // Endless small unknown frames are bounded the same way.
    let mut budget = H3RecvBudget::default();
    let grease = h3_frame(0x21, 64 * 1024);
    let mut refused = false;
    for _ in 0..64 {
        if budget.process(&grease).is_err() {
            refused = true;
            break;
        }
    }
    assert!(refused, "unknown-frame flood must hit the budget");
    assert!(budget.pre_headers_delivered <= H3_HEADERS_BUDGET_BYTES);
}

#[test]
fn h3_budget_allows_headers_at_exactly_the_budget_then_releases() {
    // HEADERS frame whose total wire size is exactly 1 MiB,
    // fed in 64 KiB chunks, resolves; DATA after it (the
    // tunnel) is no longer budget-bound.
    let frame = h3_frame(0x01, H3_HEADERS_BUDGET_BYTES - 5);
    assert_eq!(frame.len(), H3_HEADERS_BUDGET_BYTES);
    let mut budget = H3RecvBudget::default();
    for chunk in frame.chunks(64 * 1024) {
        budget.process(chunk).expect("headers within budget");
    }
    assert!(budget.headers_resolved);
    let data = h3_frame(0x00, 4 * 1024 * 1024);
    budget.process(&data).expect("DATA after headers released");
    budget.process(&data).expect("DATA stays released");
}

#[test]
fn h3_budget_one_byte_chunks_and_pipelined_data() {
    // Varints split across 1-byte chunks parse correctly, and
    // a chunk carrying the end of HEADERS plus pipelined DATA
    // body is delivered (release at HEADERS completion).
    let mut budget = H3RecvBudget::default();
    let headers = h3_frame(0x01, 100);
    for byte in &headers {
        budget.process(&[*byte]).expect("1-byte headers chunk");
    }
    assert!(budget.headers_resolved);

    let mut budget = H3RecvBudget::default();
    let mut pipelined = h3_frame(0x01, 100);
    pipelined.extend(h3_frame(0x00, 2 * 1024 * 1024));
    budget
        .process(&pipelined)
        .expect("pipelined DATA after small HEADERS must not trip the budget");
    assert!(budget.headers_resolved);
}

#[test]
fn h3_budget_bounds_trailers_after_release() {
    // Trailers are buffered whole by h3 before decode too, so
    // an oversized declared HEADERS frame stays refused after
    // the initial release, while normal DATA flows.
    let mut budget = H3RecvBudget::default();
    budget.process(&h3_frame(0x01, 100)).expect("headers");
    budget.process(&h3_frame(0x00, 1024 * 1024)).expect("data");
    let trailer_header = &h3_frame(0x01, H3_HEADERS_BUDGET_BYTES + 1)[..5];
    assert!(
        budget.process(trailer_header).is_err(),
        "oversized trailers refused at declaration"
    );
    // A within-budget trailer frame is fine.
    let mut budget = H3RecvBudget::default();
    budget.process(&h3_frame(0x01, 100)).expect("headers");
    budget
        .process(&h3_frame(0x01, 100))
        .expect("small trailers");
}

#[test]
fn h3_uni_budget_refuses_oversized_declared_control_frame_before_payload() {
    // Control stream type + only the frame header of an unknown
    // frame declaring 64 KiB + 1: refused at declaration, before
    // a single payload byte is delivered to h3 (which would
    // otherwise buffer the whole declared payload).
    let mut budget = H3UniRecvBudget::default();
    let mut chunk = vec![0x00];
    chunk.extend_from_slice(&h3_frame(0x21, H3_CONTROL_FRAME_BUDGET_BYTES + 1)[..5]);
    assert_eq!(budget.process(&chunk), Err(H3_FRAME_ERROR));
    assert_eq!(budget.delivered, 0, "refused chunk not accounted");

    // A frame declaring exactly the per-frame cap is fine.
    let mut budget = H3UniRecvBudget::default();
    let mut chunk = vec![0x00];
    chunk.extend(h3_frame(0x21, H3_CONTROL_FRAME_BUDGET_BYTES));
    budget.process(&chunk).expect("64 KiB control frame");
    assert_eq!(budget.delivered, chunk.len());
}

#[test]
fn h3_uni_budget_bounds_cumulative_control_bytes() {
    // Individually legal 64 KiB grease frames still hit the
    // cumulative cap; the frame that would cross it is refused
    // at its header, so delivered never exceeds the budget.
    let mut budget = H3UniRecvBudget::default();
    budget.process(&[0x00]).expect("control type");
    let grease = h3_frame(0x21, H3_CONTROL_FRAME_BUDGET_BYTES);
    let mut refused = false;
    for _ in 0..64 {
        if budget.process(&grease) == Err(H3_FRAME_ERROR) {
            refused = true;
            break;
        }
    }
    assert!(refused, "control-frame flood must hit the budget");
    assert!(budget.delivered <= H3_UNI_STREAM_BUDGET_BYTES);
}

#[test]
fn h3_uni_budget_allows_control_at_exactly_the_cumulative_cap() {
    // 1 (type) + 15 x (5 + 64 KiB) + (5 + 65455) = exactly
    // 1 MiB; one further byte is refused.
    let mut budget = H3UniRecvBudget::default();
    budget.process(&[0x00]).expect("control type");
    for _ in 0..15 {
        budget
            .process(&h3_frame(0x21, H3_CONTROL_FRAME_BUDGET_BYTES))
            .expect("grease within budget");
    }
    budget
        .process(&h3_frame(0x21, 65_455))
        .expect("frame landing exactly on the cap");
    assert_eq!(budget.delivered, H3_UNI_STREAM_BUDGET_BYTES);
    assert_eq!(budget.process(&[0x21]), Err(H3_FRAME_ERROR));
    assert_eq!(budget.delivered, H3_UNI_STREAM_BUDGET_BYTES);
}

#[test]
fn h3_uni_budget_legit_control_and_push_streams_pass() {
    // SETTINGS + GOAWAY + small grease, fed one byte at a time
    // so varints split across chunks.
    let mut stream = vec![0x00];
    stream.extend(h3_frame(0x04, 12)); // SETTINGS
    stream.extend(h3_frame(0x07, 1)); // GOAWAY
    stream.extend(h3_frame(0x21, 6)); // grease
    let mut budget = H3UniRecvBudget::default();
    for byte in &stream {
        budget.process(&[*byte]).expect("legit control stream");
    }
    assert_eq!(budget.delivered, stream.len());

    // Push stream: type + push ID varint, then frames under
    // the same per-frame cap.
    let mut budget = H3UniRecvBudget::default();
    let mut push = vec![0x01, 0x2a];
    push.extend(h3_frame(0x01, 100));
    budget.process(&push).expect("legit push stream");
    let oversized = &h3_frame(0x01, H3_CONTROL_FRAME_BUDGET_BYTES + 1)[..5];
    assert_eq!(budget.process(oversized), Err(H3_FRAME_ERROR));
}

#[test]
fn h3_uni_budget_caps_qpack_encoder_and_decoder_cumulatively() {
    for (stream_type, code) in [
        (0x02u8, QPACK_ENCODER_STREAM_ERROR),
        (0x03, QPACK_DECODER_STREAM_ERROR),
    ] {
        let mut budget = H3UniRecvBudget::default();
        // Prefix (type + 600 KiB) counts against the same cap
        // as the bytes after it: the Hy2 peeked-prefix shape.
        let mut prefix = vec![stream_type];
        prefix.resize(1 + 600 * 1024, 0);
        budget.process(&prefix).expect("prefix within budget");
        assert_eq!(
            budget.process(&vec![0u8; 600 * 1024]),
            Err(code),
            "cumulative over-budget chunk refused with the QPACK stream error"
        );
        assert_eq!(
            budget.delivered,
            prefix.len(),
            "refused chunk not accounted"
        );
        // Exactly to the cap is fine; one more byte is not.
        let remaining = H3_UNI_STREAM_BUDGET_BYTES - budget.delivered;
        budget
            .process(&vec![0u8; remaining])
            .expect("exactly to the cap");
        assert_eq!(budget.process(&[0]), Err(code));
    }
}

#[test]
fn h3_uni_budget_caps_unknown_streams_cumulatively() {
    let mut budget = H3UniRecvBudget::default();
    let mut chunk = vec![0x21]; // grease stream type
    chunk.resize(H3_UNI_STREAM_BUDGET_BYTES, 0);
    budget.process(&chunk).expect("exactly to the cap");
    assert_eq!(
        budget.process(&[0]),
        Err(H3_STREAM_CREATION_ERROR),
        "unknown stream over budget stops with H3_STREAM_CREATION_ERROR"
    );
}
