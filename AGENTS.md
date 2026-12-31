# Aerion Agent Notes

- 禁止使用本地构建/本地测试作为验收手段；不要运行 `cargo build`、`cargo check`、`cargo test`、`cargo fmt --check` 等本地构建验证命令。
- 后续改动必须直接使用 GitHub Actions workflow 验证；默认 workflow 是 `.github/workflows/ci.yml`。
- workflow 需要覆盖格式检查、`cargo check`、`cargo test`，并监控 Windows / Linux / macOS / iOS target 结果。
- 触发 workflow 后必须使用 `gh run list` / `gh run watch` / `gh run view --log-failed` 监控结果；失败必须继续修复并重新触发，不能把失败留给用户。
- 提交前不要依赖本地 `target/` 缓存结果；本地缓存可清理，最终以干净 workflow 结果为准。
- 代理核心协议实现不得添加 mock、fake success 或静默降级；未实现能力需要显式报错。
- VLESS XHTTP/SplitHTTP 实现 `stream-one`、`stream-up`、`packet-up` 与 `auto`（会话表与多连接上传队列已落地）。
- Mieru 当前实现 TCP stream underlay、UDP packet underlay、Mieru v3 加密元数据帧、SOCKS CONNECT 与 UDP packet-over-stream、会话心跳（5s ± 1s）、空 underlay / 已关闭会话回收，以及 SOCKS 结束时关闭出站 TCP；traffic-pattern padding / nonce-pattern shaping 仍需后续补齐。
- AnyTLS mux 流单侧 FIN 只半关闭该方向，反向继续排空（half-close drain）；客户端空闲 TLS 会话超时后必须真正 shutdown，不能只从池里丢掉。
- TCP 字节流转发默认 half-close drain（DrainGate）：单侧 EOF 只关该方向写半部，反向在 120s 无进展上限内继续排空，避免截断与 CLOSE-WAIT；`AERION_RELAY_HALF_CLOSE=0` 可回退旧 first-finisher。sing-mux `STATUS_END` 等协议级结束语义不在此列。
