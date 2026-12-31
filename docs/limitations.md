# Limitations

Aerion fails closed: unimplemented capability is an error, not a silent downgrade. This file lists the important gaps so integrators can surface them to users instead of guessing.

## Policy

- No mock success paths. Unknown fields carrying data fail in parsed profiles; empty placeholders (null/empty string/empty list) count as absent (empty objects are kept where section presence matters; explicit users/channels/peers/alpn/allowed_ips placeholder containers and written-but-empty route conditions fail loudly; for those fields null counts as absent, while an empty string or empty object written in place of the list fails loudly), while explicit false/0 count as data except where they equal a known format default (see the Xray subset below).
- Compatibility mappers reject unsupported transports (remote rule-sets, active urltest, and similar) at config compile time; `smux`/`multiplex` are mapped (sing-mux / native AnyTLS), with unsupported tuning fields warned by name.
- Protocol work that is only partially wired must keep failing until the data path matches the option.

## Current gaps

These are also noted in `AGENTS.md` and the protocol modules:

| Area | Status |
| --- | --- |
| VLESS XHTTP / SplitHTTP | `stream-one`, `stream-up`, `packet-up`, and `auto` are implemented (session table + multi-connection upload queue) |
| Mieru traffic patterns | TCP/UDP underlays, v3 frames, session heartbeat, idle underlay/session cleanup, and SOCKS full close exist; low-entropy body mode and some implicit padding/nonce shaping are incomplete. Nonzero low-entropy config fails |
| Shadowsocks SIP003 plugins | Not implemented |
| Client ECH | `echConfigList` unsupported. Server ECH requires the `server-ech` feature |
| Active outbound selection | Multi-candidate urltest / load-balance / relay groups fail. `select` / `selector` are static |
| Remote rule-sets | HTTP and binary MRS / binary sing-box rule-sets fail |
| DNS during routing | Xray `domainStrategy` values that need resolve-on-route fail |
| ICMP routes | `network: icmp` fails |
| Hysteria2 Gecko / Brutal | Explicitly rejected (gecko frame format not in any local reference; xbnode's sing-box supports only salamander). Masquerade proxy/file/string modes are implemented pre-auth (post-auth HTTP/3 requests are not split from proxy streams) |
| Trojan / VLESS HTTPS fallbacks | Xray/sing-box fallback objects fail at config time |
| VLESS Reverse | Not implemented |
| VLESS Encryption (ML-KEM) | Server `decryption` implemented (native/xorpub/random, 0-RTT tickets, relay chains, Vision direct bypass). Client `encryption` is wired into the sing-box VLESS outbound mapper |
| Local Clash/Xray extra inbounds | Runner is SOCKS (and TUN), not a full inbound suite |
| Xray profile subset | Only `inbounds`/`outbounds`/`routing` are read; see below |

## Xray compatibility is a subset, not a drop-in replacement

The Xray mapper reads an Aerion-shaped subset of an Xray profile and fails loudly on the rest; it does not silently ignore fields it cannot honour. In particular:

- Top level: only `inbounds`, `outbounds`, and `routing`. `log`, `api`, `dns`, `policy`, `stats`, and `observatory` blocks with data are rejected, as are inbound `sniffing`/`allocate` blocks that carry data.
- Per-client `email` and other unmodelled client fields are rejected. Unmodelled transport fields are rejected too, e.g. `wsSettings.acceptProxyProtocol`/`maxEarlyData`, `grpcSettings.multiMode`/`idle_timeout`, and most extra `xhttpSettings` fields.
- A stock 3x-ui/x-ui export therefore does **not** load unchanged: remove or translate the unsupported blocks first. This is deliberate — the alternative is running a weaker profile than the operator wrote.
- Default placeholders are the one exception: values equal to the Xray default count as absent, e.g. `ocspStapling: 0`, `sockopt: {"mark": 0, "tcpFastOpen": false}`, `settings.userLevel: 0`, `sniffing: {"enabled": false}`, `level: 0`, empty metadata matchers (`inboundTag: []`), and freedom `domainStrategy: "AsIs"`. Non-default values in those fields still fail.
- Routing tags are resolved by the outbound's actual protocol, never by name: only `freedom` routes direct and only `blackhole` blocks, so a VLESS outbound tagged `direct` still proxies. A rule naming an undeclared outbound tag fails at load.
- TUN `address`/`addresses` are validated and enable IPv6, but tun2proxy assigns the interface address itself, so the configured address is not applied; loading such a profile logs a warning saying so.
- Fields that are written but not consumed fail or warn by name (for example Shadowsocks `settings.network` is honoured, Hysteria `security: "reality"`/`"none"` and HTTP outbound non-TCP `network` fail, and dual spellings of one field with different values fail).

Integrators (RsNode, XBClient) should keep the same fail-closed rule when mapping panel or subscription fields: reject the node rather than starting a weaker protocol.

- Server streams have a process-global budget (default 32768 concurrent streams, `AERION_MAX_STREAMS` env, `0` disables). It covers every server-side entry point that spawns a task or registers a logical stream: QUIC bidi/uni (Hysteria2, TUIC, Hysteria v1), Naive H1/H2/H3 requests, AnyTLS mux streams, sing-mux substreams, VLESS mux substreams, VLESS H2/gRPC requests, XHTTP sessions/handlers/legs, Sudoku mux streams, and Flux logical streams. Streams beyond the budget are refused/reset; the connection stays up. Single-stream-per-connection inbounds (plain VLESS/VMess/Trojan/Shadowsocks/Sudoku/Mieru connections) are bounded by connection admission instead, and client-side stream creation by local client admission/per-pool caps — neither draws on this server budget.
- TCP relays half-close by default: one direction's EOF shuts down only that write half and the survivor drains under a 120s no-progress bound. `AERION_RELAY_HALF_CLOSE=0` restores the old first-finisher teardown as an operational escape hatch.

## Protected DNS (TUN / fake-IP hosts)

When the OS resolver returns fake-IP (or a socket protector / outbound interface is installed), peer names are resolved over a protected UDP socket instead of the OS resolver, so the query neither loops into the TUN nor trusts a synthetic answer.

- Server order: host-injected servers (`set_protected_dns_servers`) first, otherwise the OS-configured list (Windows physical adapters / `/etc/resolv.conf`), at most three, queried sequentially. Configured servers are used exclusively; answers that are fake-IP are discarded.
- Loopback stub/local resolvers are usable and expected: systemd-resolved (`127.0.0.53` / `127.0.0.54`), Docker embedded DNS (`127.0.0.11`), NetworkManager/dnsmasq and local AdGuard/Pi-hole (`127.0.0.1` / `::1`). They are queried over the protected socket without outbound-interface binding. If a stub's upstream is the TUN fake-IP DNS, its fake-IP answers are filtered and resolution moves to the next server.
- IPv6 link-local resolvers advertised by RA (e.g. `fe80::1`) are usable only with a scope: `nameserver fe80::1%eth0` / `fe80::1%3` in resolv.conf, or an injected `[fe80::1%3]:53`. Scopeless link-local entries are ignored. Named scopes resolve on Linux/iOS; other Unix targets accept numeric scopes only.
- Host injection filtering is loud: unspecified, multicast, fake-IP and scopeless link-local injected entries are dropped with a warning naming them.
- Fail-closed default: with no configured/injected resolver, protected resolution fails rather than silently querying hardcoded public resolvers (which would leak every name and break split-horizon answers). The escape hatch is explicit opt-in only: `set_public_dns_fallback_allowed(true)` from the host, or environment `AERION_ALLOW_PUBLIC_DNS_FALLBACK=1` (also `true` / `yes` / `on`, case-insensitive; `0` / `false` / `no` / `off` disable, unknown values warn and keep the default, empty means unset). Opting in queries the built-in public list only when no configured resolver exists.
