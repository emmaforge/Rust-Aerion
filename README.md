# Rust-Aerion

Rust 代理协议核心库，为 [Rust-RsNode](https://github.com/emmaforge/Rust-RsNode) 提供单内核协议实现：VLESS（Reality / ML-KEM Encryption / Vision / XHTTP 全模式）、VMess、Trojan、Shadowsocks、Hysteria1/2、AnyTLS、TUIC、Naive、SOCKS/HTTP 入站，smux/yamux/h2mux，路由引擎与协议嗅探。

> 本项目 fork 自 MoeclubM 的 Aerion 核心（MIT），感谢原作者。版本号独立管理，Rust-RsNode 固定引用 tag 版本。

## 使用

```toml
[dependencies]
aerion = { git = "https://github.com/emmaforge/Rust-Aerion", tag = "v0.2.0" }
```

## 许可证

MIT，见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
