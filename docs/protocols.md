# Protocols

Aerion implements both client and server stacks unless noted. Local client inbounds are SOCKS5 CONNECT and, where the protocol allows it, UDP ASSOCIATE.

Unsupported options fail at config time. See [limitations.md](limitations.md).

## Capability matrix

| Protocol | Client | Server | TCP | UDP | Notes |
| --- | :---: | :---: | :---: | :---: | --- |
| AnyTLS | yes | yes | mux over TLS | UoT v2 / legacy magic | Padding scheme update; multi-user `users` |
| Hysteria2 | yes | yes | QUIC stream `0x401` | native datagrams | Salamander obfs; masquerade proxy/file/string (pre-auth); Gecko/Brutal explicitly rejected; BBR / NewReno |
| Hysteria v1 | — | yes | QUIC data streams | datagram sessions + fragmentation | auth_str users, xplus obfs, bandwidth negotiation; BBR (no Brutal) |
| Mieru | yes | yes | stream underlay | packet underlay | XChaCha20-Poly1305; SOCKS UDP over stream |
| Naive | yes | yes | HTTP/1.1, H2, H3 CONNECT | UoT when enabled | Basic auth; optional extra headers |
| HTTP proxy | yes | yes | CONNECT + absolute-form | — | Basic auth (panel UUID pairs or arbitrary pairs); optional TLS (HTTPS proxy) |
| SOCKS | yes | yes | CONNECT | ASSOCIATE | Username/password auth (panel UUID pairs or arbitrary pairs); explicit no-auth only |
| Direct / block | yes | — | yes | yes | mihomo `direct`/`reject`, sing-box `direct`/`block`, Xray `freedom`/`blackhole` |
| Shadowsocks | yes | yes | AEAD / 2022 | SS UDP + UoT | SIP003 plugins fail explicitly |
| Trojan | yes | yes | TLS / REALITY stream | UDP over stream | WS / HTTPUpgrade / H2 / gRPC / XHTTP stream-one / TCP HTTP header camouflage |
| TUIC v5 | yes | yes | QUIC bidi | native datagram or uni stream | UUID + password exporter token |
| VLESS | yes | yes | TCP / WS / H2 / gRPC / XHTTP | UDP + XUDP + Mux | TLS, REALITY, Vision |
| VMess | yes | yes | same transports as VLESS | chunk / packetaddr / xudp | AEAD header; `none` / AES-GCM / ChaCha / `auto` / `zero` |

## Transport and TLS extras

- **VLESS / Trojan / VMess stream transports:** raw TCP, TCP HTTP header camouflage (Xray `tcpSettings.header` type `http`), WebSocket, HTTPUpgrade, HTTP/2, gRPC, XHTTP/SplitHTTP `stream-one`.
- **REALITY:** server ClientHello auth (X25519, AES-GCM session id, short_id, camouflage dest) and a client TLS 1.3 path with a custom ClientHello builder.
- **uTLS helpers:** map mihomo names (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, randomized) to ClientHello profiles. Exact Go uTLS JA3 parity applies to generated raw hellos, not to rustls’ built-in handshake.
- **ECH:** server-side keys when built with the default `server-ech` feature (BoringSSL). Client `echConfigList` is not implemented.
- **Android:** outbound sockets can go through Aerion’s socket-protector hook.

## Protocol notes

### AnyTLS

TLS session with frame multiplexing, SOCKS5 CONNECT / UDP ASSOCIATE, UoT detection, heartbeats, and padding-scheme negotiation. Server accepts a primary password plus optional `users`. Mux streams abort both directions when either side FINs, and the server shuts down the outbound TCP write half so the target does not sit in CLOSE-WAIT. Client idle TLS sessions (30s, pool size 16) are actually closed rather than dropped; a 5s sweeper reaps expired entries. Accepted and dialed TCP sockets use nodelay plus 15s keepalive.

### Hysteria2

QUIC + HTTP/3 `POST https://hysteria/auth`, TCP request id `0x401`, UDP session/packet/fragment fields, Salamander obfs, BBR / NewReno, configurable auth timeout, single password plus extra credentials, HTTP/3 masquerade (proxy/file/string) for unauthenticated requests. TCP relay matches official `copyTwoWay`: the first finished direction closes both the QUIC stream and the outbound TCP.

### Mieru

TCP stream and native UDP packet underlays, Mieru v3 metadata, XChaCha20-Poly1305, password hashing with time-window keys, SOCKS CONNECT and UDP packet-over-stream, traffic-pattern TCP fragmentation and padding. Session heartbeat is 5s ± 1s; write failure closes the session (`closeSessionRequest`). Closed sessions are reaped every 5s, and a TCP underlay with no remaining sessions is shut down on the same interval. SOCKS CONNECT relay closes both the Mieru session and the outbound TCP when either side FINs. Nonzero low-entropy patterns fail explicitly.

### Naive

Local SOCKS CONNECT over HTTPS CONNECT. HTTP/1.1, HTTP/2, and HTTP/3 on both sides. Basic auth, SNI checks, extra headers, optional UoT UDP, randomized padding chunks. CONNECT tunnels stop both directions when either side FINs.

### Shadowsocks

TCP and UDP relay through `shadowsocks-rust` (AEAD, AEAD extra, AEAD-2022, AEAD-2022 extra). Shadowsocks 2022 AES-128/AES-256 supports multiple users over TCP, UDP, and UoT, with per-user accounting and core limits. Server users use `name:base64-key`; clients use `server-key:user-key`. Legacy AEAD (aes-128/256-gcm, chacha20/xchacha20-poly1305) and 2022-blake3-chacha20/chacha8-poly1305 also support multiple users via trial decryption of the first header chunk / UDP packet, with per-user accounting, replay checks and cutoff; duplicate user keys are rejected. Multi-user `none` is explicitly rejected (no wire identity to bill). SIP003 UoT over the TCP stream is implemented; SIP003 *plugins* are not.

### Trojan

TLS or REALITY core, TCP CONNECT, UDP ASSOCIATE over the Trojan stream, multi-user passwords, and the shared VLESS transport set. Unauthenticated REALITY connections (including non-TLS probes) are proxied verbatim to the REALITY dest and never billed; authenticated connections that fail Trojan auth use the Trojan fallback (bidirectional copy with write-half shutdown).

### TUIC

TUIC v5 over QUIC/TLS with `h3` ALPN, exporter token from UUID + password, TCP CONNECT, UDP via datagrams or uni streams, fragmentation, dissociate, heartbeat, Cubic / BBR / NewReno, `ProxyCore` accounting. TCP CONNECT uses the shared first-finisher split relay.

### VLESS

Raw TCP, TLS, or REALITY. TCP / WS / HTTPUpgrade / H2 / gRPC / XHTTP stream-one. TCP command, length-prefixed UDP, Vision (`xtls-rprx-vision`), XUDP on `v1.mux.cool:666`, Mux relay, multi-user UUIDs. Mux `STATUS_END` and Vision TCP close both directions (Xray `Session.Close` / first-finisher).

### VMess

AEAD request/response header, same stream transports as VLESS, TCP with `none` or chunked AES-128-GCM / ChaCha20-Poly1305, UDP including `packetaddr` and `xudp`, multi-user UUIDs. TCP body relay closes both sides when either FINs.
