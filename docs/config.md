# Config

Aerion reads native TOML, mihomo YAML, Xray JSON/JSONC, and sing-box JSON/JSONC. Protocol modules consume the compiled structs; unknown or unsupported fields that carry data fail explicitly instead of being dropped. Empty placeholders (null, empty string, empty list) are treated as absent; an empty object is kept where section presence itself matters, and explicit placeholder containers for users/channels/peers/alpn/allowed_ips and written-but-empty route conditions fail loudly instead of synthesizing defaults (for those fields null counts as absent, while an empty string or empty object written in place of the list fails loudly); explicit `false` and `0` are data and are not ignored, except where they equal a known Xray default placeholder (see the Xray section).

## Native TOML

One file may hold multiple `[[clients]]` or `[[servers]]` profiles. Select with `--profile <name>`.

Single-profile files still accept `mode = "client"` + `[client]` or `mode = "server"` + `[server]`.

Common fields:

| Field | Meaning |
| --- | --- |
| `protocol` | `anytls`, `hysteria2`, `hysteria` (v1 server), `mieru`, `naive`, `naive+quic`, `http`, `https`, `socks5`, `shadowsocks`, `trojan`, `tuic`, `vless`, `vmess`, plus direct/block aliases in compatibility configs |
| `listen` | SOCKS listen (client) or bind address (server) |
| `server` | Upstream `host:port` |
| `password` / `username` / `users` | Credentials. TUIC uses `username` as UUID; extra TUIC users are `uuid:password`. Extra Mieru/Naive users are `username:password`; SOCKS/HTTP server users are `username:password` or bare UUIDs (username == password) |
| `transport` | Mieru `tcp`/`udp`; Naive `tcp`/`quic` |
| `cert` / `key` | Server certificate paths |
| `sni`, `insecure`, `ca_cert_paths` | Client TLS |
| `padding_scheme` | AnyTLS |
| `quic_congestion_control` | Naive HTTP/3: `bbr`, `cubic`, `reno`, `newreno`, `new_reno` (default `bbr`) |

TLS clients accept `ca_cert_paths` and sing-box `tls.certificate_path` custom roots.

## Compatibility profiles

The CLI can run mihomo, Xray, and sing-box client profiles directly. If a file has several proxies/outbounds, pass `--profile`. Built-in direct/block outbounds become local route clients; they do not spawn fake upstream processes.

Config compatibility lives in `src/config_compat/`. Protocol code stays independent of panel or Clash syntax.

### Shared rules

- Unknown proxy / outbound / inbound fields fail. This includes generic dial fields Aerion does not implement (`detour`, `bind_interface`, `routing_mark`, `connect_timeout` in sing-box; `interface-name`, `dialer-proxy`, `routing-mark`, `ip-version`, `tfo` in mihomo): they fail loudly by name rather than being silently ignored, so a migrated config never dials differently than written. Placeholder values (null/empty string/empty container; `routing-mark: 0`) are treated as absent.
- Transport option blocks attached to the wrong `network` fail.
- Nested `ws-opts` / `grpc-opts` / `xhttp-opts` / `http-opts` / `reality-opts` unknown keys fail. `network: http` with `http-opts` is TCP HTTP header camouflage (fake HTTP request head, then raw stream); `network: h2` is HTTP/2. Trojan accepts `reality-opts`.
- Multiplex: mihomo `smux` and sing-box `multiplex` map to sing-mux (VLESS/VMess/Trojan) or native AnyTLS multiplexing; unsupported tuning fields are warned by name, TCP Brutal fails. Native TOML takes `multiplex = true/false` (plus `multiplex_max_streams` for AnyTLS native multiplexing); the table form is only accepted in compat profiles (mihomo `smux` / sing-box `multiplex`).
- Remote HTTP / binary MRS / binary rule-set loading fails.
- `network: icmp` route rules fail; route decisions cover TCP/UDP proxy flows only.
- Local config runner exposes plain no-auth SOCKS (and TUN) inbounds.
- Panel `finalmask` is a NodeRS panel-mode surface (salamander UDP mask maps to Hysteria2 obfs; `quicParams` congestion/brutal copies only warn — the node's own congestion fields win). Standalone/native config has no finalmask field; an unknown `finalmask` key fails loudly instead of being dropped.
- Standalone servers (native TOML, CLI server subcommands, and sing-box/Xray compat inbounds) block private/reserved destinations by default (SSRF guard, including DNS answers that resolve into private space). Native TOML opts out per server with `allow_private_destinations = true`; CLI server subcommands take `--allow-private-destinations`. Compat inbounds have no opt-out field yet.
- TUIC defaults differ by entry point (each follows its upstream): native TOML/CLI heartbeat 30s and congestion `bbr`; sing-box/mihomo compat heartbeat 10s and congestion `cubic`; panel-managed nodes use the panel heartbeat (default 3s). Extra inbound protocols, SOCKS auth, sniffing, LAN filters, and HTTP-only Clash `port` listeners fail.

### Mihomo

Parsed proxies: Shadowsocks, HTTP, SOCKS, VLESS, VMess, Trojan, Hysteria2, AnyTLS, Mieru, Naive, TUIC, Sudoku, Flux, direct, reject, plus static `select` groups. Sudoku/Flux options follow `sudoku.md` / `flux.md`; there is no sing-box/Xray spelling for them.

Routing: exact, suffix, keyword, wildcard, regex, geo, IP CIDR, port, network, match/final, statically representable `OR` / `AND`, and `RULE-SET` from inline or local YAML/text `rule-providers` (`domain`, `ipcidr`, `classical`). Direct geo references without expanded rule-set data fail at compile time. Source / process / inbound / sniffed-metadata matchers and `src` route parameters fail.

`select` groups resolve to the first listed proxy. Health-check / load-balancing / relay groups resolve only when they contain a single explicit candidate.

Top-level runtime options such as `external-controller` fail; upstream-default spellings (`mode: rule`, `log-level: info`, empty placeholders, `redir-port: 0`, `authentication: false`) are accepted as absent. Unsupported nested `dns` / `tun` fields and inapplicable rule-provider fields fail.

### Xray

Parsed inbounds/outbounds: Shadowsocks, HTTP, SOCKS, VLESS, VMess, Trojan, Hysteria2, AnyTLS, Mieru, freedom, blackhole, local TUN inbound. Inbound-only JSON can run AnyTLS, Mieru, Shadowsocks, Hysteria2, Trojan, VLESS, and VMess servers (VLESS raw / TLS / REALITY, Trojan TLS / REALITY).

Routing `domain` entries follow Xray substring, `domain:`, `full:`, `keyword:`, `dotless:`, and regex forms. `balancerTag` resolves only when selectors identify exactly one outbound and no runtime strategy is required. Defaults follow the first outbound (a tagless first outbound must be freedom/blackhole). Setting both `outboundTag` and `balancerTag` is an error. String `ruleTag` is a debug label only. Tags resolve by the outbound's actual protocol, never by name: only `freedom` routes direct and only `blackhole` blocks, and a rule naming an undeclared tag fails at load.

`domainMatcher` accepts `linear` / `hybrid` / `mph` as hints. `domainStrategy` values that require DNS during routing fail. External `ext:` GeoIP files and `!` inverse IP matchers fail.

This is a subset mapper, not a drop-in Xray replacement: a stock 3x-ui/x-ui export does not load unchanged (see `limitations.md`). Unknown `log` / `dns` / `api` / `policy` / `stats` / `observatory`, unknown outbound/settings/stream/REALITY/mux fields, non-default `sockopt`, and KCP/QUIC/domain-socket stream settings with data fail. Values equal to the Xray default count as absent instead: `ocspStapling: 0`, `sockopt: {"mark": 0, "tcpFastOpen": false}`, `userLevel: 0`, `sniffing: {"enabled": false}`, empty route-metadata placeholders, and freedom `domainStrategy: "AsIs"`. TUN `address`/`addresses` are validated and enable IPv6 but cannot be applied (tun2proxy assigns the address); loading warns by name. `tcpSettings.header` with `type: "http"` (TCP HTTP header camouflage) is supported for VLESS/VMess/Trojan inbounds and outbounds; other header types and `acceptProxyProtocol: true` fail. REALITY `minClientVer` / `maxClientVer` / `maxTimeDiff` (milliseconds) and fallback rate limits (`afterBytes` / `bytesPerSec` / `burstBytesPerSec`) are enforced on VLESS and Trojan inbounds; Vision (`xtls-rprx-vision`) over XHTTP/WebSocket/gRPC fails at config load. TLS version/cipher/curve overrides, peer-name verification, unknown-SNI rejection, session resumption, key logging, and unsupported certificate loaders fail until equivalent TLS controls exist.

Server ECH: Xray `echServerKeys` on AnyTLS/VLESS/VMess/Trojan TLS inbounds with the default `server-ech` feature; on any outbound it fails explicitly (Hysteria2/TUIC inbounds wire ECH through QUIC server crypto) instead of being dropped. Client `echConfigList` is unsupported.

### sing-box

Parsed outbounds: Shadowsocks, HTTP, VLESS, VMess, Trojan, Hysteria2, AnyTLS, Mieru, Naive, TUIC, direct, block, local TUN inbound. Inbound-only JSON can run AnyTLS, Mieru, Shadowsocks, Trojan, VMess, Hysteria2, TUIC, Naive, and VLESS servers, including Naive TCP-only / HTTP/3-only networks, VLESS raw / TLS / REALITY, and Trojan TLS / REALITY (with `tls.reality.max_time_difference`).

`selector` outbounds resolve to `default`, or the first listed outbound. `urltest` resolves only with a single explicit candidate. Runtime policy fields (`url`, `interval`, `tolerance`, `idle_timeout`) fail; `interrupt_exist_connections: false` is accepted (it is the only behaviour), `true` fails.

sing-box `network` is a tcp/udp selection only, never a transport kind: `tcp` disables UDP relay where the protocol has a UDP toggle, `udp` (UDP-only) fails loudly where TCP cannot be disabled, and the non-upstream both-spellings (`both`, `tcp+udp`, `tcp,udp`, `tcp_and_udp`) mean tcp+udp everywhere. Naive is the exception: `network: "udp"` selects QUIC/HTTP3 (like `quic`/`h3`), `network: "tcp"` selects HTTP/2, and both-spellings fail because the client is single-transport. Mieru `network` must not contradict `transport` (network tcp + transport udp fails; network udp + transport udp is a legal UDP-only service).

Route rules accept `route` / `reject`, logical rules, inline rule-sets, and local JSON rule-sets that fit the static table. Omitted `final` follows the first tag-addressable outbound (or a tagless direct/block). Route-level interface detection, DNS resolver policies, process/neighbor/DHCP lookup, remote rule-set HTTP clients, legacy geo databases, and unknown route fields fail.

Unknown `log` / `dns` / `experimental` fail. TLS engine/version/cipher/curve overrides, SNI suppression, pinning, mTLS, kernel TLS, handshake timeout, certificate providers, fragmentation/spoofing/ACME, and unknown TLS/uTLS/REALITY nested fields fail. Unknown protocol fields, unsupported VLESS transport fields, Hysteria2 obfs fields, and disabled `multiplex` blocks that still carry settings fail.

Inbound `tls.ech` is supported with `server-ech` for AnyTLS/VLESS/VMess/Trojan; Hysteria2/TUIC inbounds also wire `tls.ech` through QUIC server crypto (explicit failure when the `server-ech` feature is off); on Naive inbounds it fails explicitly instead of being dropped. Local inbounds other than `socks` / `mixed` / `tun`, plus extra `socks` / `mixed` options, fail because the runner exposes a plain SOCKS listener.

## Environment variables

Boolean variables accept `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off` (case-insensitive); empty means unset, unknown values warn and keep the default.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AERION_MAX_CONNECTIONS` | `8192` | Global concurrent server connections (`0` = unlimited) |
| `AERION_MAX_CONNECTIONS_PER_IP` | `1024` | Concurrent server connections per source IP, IPv6 bucketed by /64 (`0` = unlimited) |
| `AERION_MAX_STREAMS` | `32768` | Process-global server stream budget (`0` disables; see `limitations.md`) |
| `AERION_QUIC_MTU_DISCOVERY` | on | `0` pins QUIC datagrams at 1200 bytes |
| `AERION_XHTTP_BIND_SESSION_IP` | on | `0` lets an XHTTP session continue from a different source IP |
| `AERION_RELAY_HALF_CLOSE` | on | `0` restores first-finisher relay teardown |
| `AERION_ALLOW_PUBLIC_DNS_FALLBACK` | off | Opt in to built-in public resolvers when none is configured (see `limitations.md`) |

NodeRS adds `RSNODE_LOG_BLOCKING=1` (synchronous stdout logging; default non-blocking) and `RSNODE_STATE_DIR` (explicit traffic-recovery state directory; when set it is the only directory trusted for recovery state).
