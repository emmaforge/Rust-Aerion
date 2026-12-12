//! WireGuard client outbound (xbnode parity: sing-box and xray
//! kernels both accept `wireguard` custom outbounds, including
//! Cloudflare WARP-style peers with `reserved` bytes).
//!
//! Implemented from the WireGuard protocol specification
//! (Noise IKpsk2 handshake, ChaCha20-Poly1305 transport, cookie
//! replies under load, rekey/keepalive timers, replay window)
//! plus a small userspace IP stack (TCP client + UDP) so the
//! tunnel can be exposed as a loopback SOCKS5 listener like every
//! other outbound client in Aerion. Multiple peers are supported
//! with longest-prefix `allowed_ips` routing, matching sing-box
//! endpoint / xray outbound semantics.
//!
//! Domain destinations from SOCKS are resolved with the system
//! resolver before entering the tunnel (a WireGuard outbound has
//! no remote resolver of its own; sing-box likewise resolves via
//! its DNS module, which defaults to local).

mod stack;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use blake2::digest::consts::U32;
use blake2::{Blake2s, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::routing::IpCidr;
use crate::socks::{self, SocksRequest};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

const MSG_INITIATION: u32 = 1;
const MSG_RESPONSE: u32 = 2;
const MSG_COOKIE: u32 = 3;
const MSG_TRANSPORT: u32 = 4;

const INITIATION_LEN: usize = 148;
const RESPONSE_LEN: usize = 92;
const COOKIE_LEN: usize = 64;
const TRANSPORT_HEADER_LEN: usize = 16;

const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
/// Rekey after this many transport messages (spec: 2^60; the
/// counter is u64 and time-based rekey fires long before).
const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

#[derive(Clone)]
pub struct WireGuardPeer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Vec<IpCidr>,
    pub persistent_keepalive: Option<Duration>,
    pub reserved: [u8; 3],
}

impl std::fmt::Debug for WireGuardPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardPeer")
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("allowed_ips", &self.allowed_ips.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct WireGuardClientConfig {
    pub listen: SocketAddr,
    pub private_key: [u8; 32],
    pub local_addresses: Vec<IpAddr>,
    pub peers: Vec<WireGuardPeer>,
    pub mtu: u16,
}

impl std::fmt::Debug for WireGuardClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardClientConfig")
            .field("listen", &self.listen)
            .field("local_addresses", &self.local_addresses)
            .field("peers", &self.peers)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

fn parse_key(value: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = BASE64
        .decode(value.trim())
        .with_context(|| format!("wireguard {field} is not valid base64"))?;
    ensure!(
        bytes.len() == 32,
        "wireguard {field} must decode to 32 bytes, got {}",
        bytes.len()
    );
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn json_str<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| object.get(*key).and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn json_u64(object: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| {
        object.get(*key).and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
        })
    })
}

fn parse_cidr_list(value: Option<&serde_json::Value>, field: &str) -> Result<Vec<IpCidr>> {
    let mut cidrs = Vec::new();
    let Some(value) = value else {
        return Ok(cidrs);
    };
    let items: Vec<&serde_json::Value> = match value {
        serde_json::Value::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    for item in items {
        let text = item
            .as_str()
            .with_context(|| format!("wireguard {field} entries must be strings"))?;
        cidrs.push(
            IpCidr::parse(text.trim())
                .with_context(|| format!("wireguard {field} entry {text:?}"))?,
        );
    }
    Ok(cidrs)
}

fn parse_local_addresses(value: Option<&serde_json::Value>) -> Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    for cidr in parse_cidr_list(value, "local_address")? {
        addresses.push(cidr.network());
    }
    Ok(addresses)
}

fn parse_reserved(value: Option<&serde_json::Value>) -> Result<[u8; 3]> {
    let Some(value) = value else {
        return Ok([0; 3]);
    };
    let items = value
        .as_array()
        .context("wireguard reserved must be a list of 3 bytes")?;
    ensure!(
        items.len() == 3,
        "wireguard reserved must have exactly 3 bytes"
    );
    let mut reserved = [0u8; 3];
    for (index, item) in items.iter().enumerate() {
        let byte = item
            .as_u64()
            .filter(|byte| *byte <= 255)
            .context("wireguard reserved entries must be bytes")?;
        reserved[index] = byte as u8;
    }
    Ok(reserved)
}

fn split_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let endpoint = endpoint.trim();
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = endpoint
        .rsplit_once(':')
        .with_context(|| format!("wireguard endpoint {endpoint:?} must be host:port"))?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    ensure!(!host.is_empty(), "wireguard endpoint host is empty");
    let port: u16 = port
        .trim()
        .parse()
        .with_context(|| format!("wireguard endpoint {endpoint:?} has an invalid port"))?;
    ensure!(port != 0, "wireguard endpoint port must not be 0");
    Ok((host.to_string(), port))
}

impl WireGuardClientConfig {
    /// Parse any of the shapes xbnode accepts for a wireguard
    /// custom outbound, normalized to one config:
    /// - panel structured settings: `{secret_key|private_key,
    ///   peers: [{address|endpoint, port, public_key, ...}],
    ///   local_address|address, mtu}` (also the flat sing-box
    ///   outbound `{server, server_port, peer_public_key, ...}`);
    /// - sing-box endpoint: `{local_address, private_key,
    ///   peers: [{address, port, public_key, allowed_ips, ...}]}`;
    /// - xray settings: `{secretKey, address, peers: [{publicKey,
    ///   endpoint, allowedIPs, keepAlive, preSharedKey}], mtu,
    ///   reserved}`.
    /// Unknown fields fail loudly instead of being ignored.
    pub fn from_json(value: &serde_json::Value, listen: SocketAddr) -> Result<Self> {
        let object = value
            .as_object()
            .context("wireguard outbound must be an object")?;
        const KNOWN: &[&str] = &[
            "type",
            "tag",
            "protocol",
            "settings",
            "private_key",
            "secret_key",
            "privateKey",
            "secretKey",
            "local_address",
            "address",
            "peers",
            "mtu",
            "server",
            "server_port",
            "port",
            "peer_public_key",
            "public_key",
            "pre_shared_key",
            "preshared_key",
            "reserved",
            "system",
            "name",
            "detour",
            "proxy_tag",
            "proxyTag",
            "workers",
            "domainStrategy",
            "noKernelTun",
            "kernelTun",
            "gso",
            "proxySettings",
        ];
        for key in object.keys() {
            ensure!(
                KNOWN.contains(&key.as_str()),
                "wireguard outbound field {key} is not supported"
            );
        }
        if let Some(settings) = object.get("settings") {
            // Structured panel / xray wrapper: recurse into settings.
            let mut merged = settings
                .as_object()
                .context("wireguard settings must be an object")?
                .clone();
            // Chain fields and any top-level config the settings
            // object omits (panel shapes vary) carry over.
            for key in [
                "detour",
                "proxy_tag",
                "proxyTag",
                "proxySettings",
                "mtu",
                "local_address",
                "address",
                "reserved",
                "private_key",
                "secret_key",
                "privateKey",
                "secretKey",
                "server",
                "server_port",
                "port",
            ] {
                if let Some(value) = object.get(key) {
                    merged
                        .entry(key.to_string())
                        .or_insert_with(|| value.clone());
                }
            }
            return Self::from_json(&serde_json::Value::Object(merged), listen);
        }
        ensure!(
            object.get("system").and_then(serde_json::Value::as_bool) != Some(true),
            "wireguard system interface mode is not supported by this build"
        );
        ensure!(
            object.get("kernelTun").and_then(serde_json::Value::as_bool) != Some(true)
                && object
                    .get("noKernelTun")
                    .and_then(serde_json::Value::as_bool)
                    != Some(false),
            "wireguard kernel TUN mode is not supported by this build (userspace stack only)"
        );
        if let Some(strategy) = json_str(object, &["domainStrategy"]) {
            ensure!(
                matches!(strategy, "AsIs" | "UseIP"),
                "wireguard domainStrategy {strategy:?} is not supported (AsIs/UseIP only)"
            );
        }
        // workers/gso are xray performance hints with no wire
        // semantics; accepted and ignored deliberately.
        let private_key = json_str(
            object,
            &["private_key", "secret_key", "privateKey", "secretKey"],
        )
        .context("wireguard private_key is required")?;
        let private_key = parse_key(private_key, "private_key")?;
        let mtu = json_u64(object, &["mtu"]).unwrap_or(1280);
        ensure!(
            (576..=9000).contains(&mtu),
            "wireguard mtu {mtu} is outside 576-9000"
        );
        let mut local_addresses = parse_local_addresses(
            object
                .get("local_address")
                .or_else(|| object.get("address")),
        )?;
        let top_reserved = parse_reserved(object.get("reserved"))?;

        let mut peers = Vec::new();
        if let Some(raw_peers) = object.get("peers") {
            let raw_peers = raw_peers
                .as_array()
                .context("wireguard peers must be a list")?;
            ensure!(!raw_peers.is_empty(), "wireguard peers must not be empty");
            ensure!(raw_peers.len() <= 64, "wireguard has too many peers");
            let fallback_endpoint = json_str(object, &["server"]).map(|server| {
                (
                    server.to_string(),
                    json_u64(object, &["server_port", "port"]).unwrap_or(51820) as u16,
                )
            });
            for (index, raw) in raw_peers.iter().enumerate() {
                peers.push(parse_peer(
                    raw,
                    index,
                    top_reserved,
                    fallback_endpoint.as_ref(),
                )?);
            }
        } else if let Some(server) = json_str(object, &["server"]) {
            // Flat sing-box outbound shape.
            let port = json_u64(object, &["server_port", "port"])
                .context("wireguard server_port is required")?;
            ensure!(
                (1..=65535).contains(&port),
                "wireguard server_port is invalid"
            );
            let public_key = json_str(object, &["peer_public_key", "public_key"])
                .context("wireguard peer_public_key is required")?;
            peers.push(WireGuardPeer {
                public_key: parse_key(public_key, "peer_public_key")?,
                preshared_key: match json_str(object, &["pre_shared_key", "preshared_key"]) {
                    Some(key) => Some(parse_key(key, "pre_shared_key")?),
                    None => None,
                },
                endpoint_host: server.to_string(),
                endpoint_port: port as u16,
                allowed_ips: vec![
                    IpCidr::parse("0.0.0.0/0").expect("static cidr"),
                    IpCidr::parse("::/0").expect("static cidr"),
                ],
                persistent_keepalive: None,
                reserved: top_reserved,
            });
        } else {
            bail!("wireguard outbound needs peers or server/server_port");
        }
        if local_addresses.is_empty() {
            // WARP-style configs sometimes omit the local address in
            // panel settings; sing-box requires it, xray defaults
            // are not defined either — fail loud rather than guess.
            bail!("wireguard local_address is required");
        }
        local_addresses.sort();
        local_addresses.dedup();
        Ok(Self {
            listen,
            private_key,
            local_addresses,
            peers,
            mtu: mtu as u16,
        })
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.peers.is_empty(), "wireguard needs at least one peer");
        ensure!(
            !self.local_addresses.is_empty(),
            "wireguard needs a local address"
        );
        for peer in &self.peers {
            ensure!(
                !peer.endpoint_host.trim().is_empty() && peer.endpoint_port != 0,
                "wireguard peer endpoint is invalid"
            );
        }
        Ok(())
    }
}

fn parse_peer(
    raw: &serde_json::Value,
    index: usize,
    default_reserved: [u8; 3],
    fallback_endpoint: Option<&(String, u16)>,
) -> Result<WireGuardPeer> {
    let object = raw
        .as_object()
        .with_context(|| format!("wireguard peers[{index}] must be an object"))?;
    const KNOWN: &[&str] = &[
        "public_key",
        "publicKey",
        "pre_shared_key",
        "preshared_key",
        "preSharedKey",
        "allowed_ips",
        "allowedIPs",
        "address",
        "port",
        "endpoint",
        "persistent_keepalive_interval",
        "persistentKeepalive",
        "keepAlive",
        "keepalive",
        "reserved",
    ];
    for key in object.keys() {
        ensure!(
            KNOWN.contains(&key.as_str()),
            "wireguard peers[{index}] field {key} is not supported"
        );
    }
    let public_key = json_str(object, &["public_key", "publicKey"])
        .with_context(|| format!("wireguard peers[{index}].public_key is required"))?;
    let (endpoint_host, endpoint_port) = if let Some(endpoint) = json_str(object, &["endpoint"]) {
        split_endpoint(endpoint)?
    } else if let Some(host) = json_str(object, &["address"]) {
        if let Some(port) = json_u64(object, &["port"]) {
            ensure!(
                (1..=65535).contains(&port),
                "wireguard peers[{index}].port is invalid"
            );
            (host.trim_matches(['[', ']']).to_string(), port as u16)
        } else if host.parse::<SocketAddr>().is_ok()
            || host.rsplit_once(':').is_some_and(|(name, port)| {
                !name.contains(':') && port.trim().parse::<u16>().is_ok()
            })
        {
            // Panel shapes sometimes put host:port in address.
            split_endpoint(host)?
        } else {
            (host.trim_matches(['[', ']']).to_string(), 51820)
        }
    } else if let Some((host, port)) = fallback_endpoint {
        (host.clone(), *port)
    } else {
        bail!("wireguard peers[{index}].address is required");
    };
    let mut allowed_ips = parse_cidr_list(
        object
            .get("allowed_ips")
            .or_else(|| object.get("allowedIPs")),
        "allowed_ips",
    )?;
    if allowed_ips.is_empty() {
        allowed_ips = vec![
            IpCidr::parse("0.0.0.0/0").expect("static cidr"),
            IpCidr::parse("::/0").expect("static cidr"),
        ];
    }
    let keepalive = json_u64(
        object,
        &[
            "persistent_keepalive_interval",
            "persistentKeepalive",
            "keepAlive",
            "keepalive",
        ],
    )
    .filter(|secs| *secs > 0)
    .map(Duration::from_secs);
    Ok(WireGuardPeer {
        public_key: parse_key(public_key, "public_key")?,
        preshared_key: match json_str(object, &["pre_shared_key", "preshared_key", "preSharedKey"])
        {
            Some(key) => Some(parse_key(key, "pre_shared_key")?),
            None => None,
        },
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive: keepalive,
        reserved: match object.get("reserved") {
            Some(value) => parse_reserved(Some(value))?,
            None => default_reserved,
        },
    })
}

// ---------------------------------------------------------------------
// Crypto primitives (BLAKE2s hash/HMAC, Noise KDFs, AEAD)
// ---------------------------------------------------------------------

type Blake2s256 = Blake2s<U32>;

fn hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(a);
    hasher.update(b);
    hasher.finalize().into()
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&hash(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Blake2s256::new();
    inner.update(key_block.iter().map(|byte| byte ^ 0x36).collect::<Vec<_>>());
    inner.update(data);
    let inner_hash: [u8; 32] = inner.finalize().into();
    let mut outer = Blake2s256::new();
    outer.update(key_block.iter().map(|byte| byte ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Noise HKDF with BLAKE2s: returns `count` outputs.
fn kdf(chaining_key: &[u8; 32], input: &[u8], count: usize) -> Vec<[u8; 32]> {
    let temp = hmac(chaining_key, input);
    let mut outputs = Vec::with_capacity(count);
    let mut previous: Vec<u8> = Vec::new();
    for index in 1..=count {
        let mut data = previous.clone();
        data.push(index as u8);
        let output = hmac(&temp, &data);
        outputs.push(output);
        previous = output.to_vec();
    }
    outputs
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("chacha20poly1305 seal")
}

fn aead_open(key: &[u8; 32], counter: u64, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("wireguard AEAD open failed"))
}

fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    // WireGuard MAC is *keyed* BLAKE2s with 16-byte output (the key
    // goes in the BLAKE2 parameter block, not prepended to data).
    use blake2::digest::Mac as _;
    let mut mac =
        <blake2::Blake2sMac<blake2::digest::consts::U16> as blake2::digest::Mac>::new_from_slice(
            key,
        )
        .expect("blake2s mac key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() + (1u64 << 62) + 10;
    let nanos = now.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("getrandom");
    bytes
}

// ---------------------------------------------------------------------
// Handshake (Noise IKpsk2)
// ---------------------------------------------------------------------

struct PendingHandshake {
    ephemeral_secret: StaticSecret,
    chaining_key: [u8; 32],
    hash: [u8; 32],
    local_index: u32,
    sent_at: Instant,
    initiation_mac1: [u8; 16],
}

fn initial_chaining_and_hash(responder_static_public: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let chaining_key = hash(CONSTRUCTION);
    let hash_value = hash2(&chaining_key, IDENTIFIER);
    let hash_value = hash2(&hash_value, responder_static_public);
    (chaining_key, hash_value)
}

fn create_initiation(
    static_secret: &StaticSecret,
    peer: &WireGuardPeer,
    local_index: u32,
    cookie: Option<&[u8; 16]>,
) -> (Vec<u8>, PendingHandshake) {
    let peer_public = PublicKey::from(peer.public_key);
    let (mut chaining_key, mut hash_value) = initial_chaining_and_hash(&peer.public_key);
    let ephemeral_secret = StaticSecret::from(random_bytes::<32>());
    let ephemeral_public = PublicKey::from(&ephemeral_secret);

    let mut msg = vec![0u8; INITIATION_LEN];
    msg[0..4].copy_from_slice(&MSG_INITIATION.to_le_bytes());
    msg[4] = peer.reserved[0];
    msg[5] = peer.reserved[1];
    msg[6] = peer.reserved[2];
    msg[7] = 0;
    // WireGuard indices are little-endian u32 after type+reserved
    // packed as one u32: type in low byte. Rebuild header exactly:
    msg[0] = MSG_INITIATION as u8;
    msg[1] = peer.reserved[0];
    msg[2] = peer.reserved[1];
    msg[3] = peer.reserved[2];
    msg[4..8].copy_from_slice(&local_index.to_le_bytes());
    msg[8..40].copy_from_slice(ephemeral_public.as_bytes());
    hash_value = hash2(&hash_value, ephemeral_public.as_bytes());

    let shared = ephemeral_secret.diffie_hellman(&peer_public);
    let outputs = kdf(&chaining_key, shared.as_bytes(), 2);
    chaining_key = outputs[0];
    let static_public = PublicKey::from(static_secret);
    let encrypted_static = aead_seal(&outputs[1], 0, static_public.as_bytes(), &hash_value);
    msg[40..88].copy_from_slice(&encrypted_static);
    hash_value = hash2(&hash_value, &encrypted_static);

    let shared = static_secret.diffie_hellman(&peer_public);
    let outputs = kdf(&chaining_key, shared.as_bytes(), 2);
    chaining_key = outputs[0];
    let encrypted_timestamp = aead_seal(&outputs[1], 0, &tai64n_now(), &hash_value);
    msg[88..116].copy_from_slice(&encrypted_timestamp);
    hash_value = hash2(&hash_value, &encrypted_timestamp);

    let mac1_key = hash2(LABEL_MAC1, &peer.public_key);
    let mac1 = mac(&mac1_key, &msg[..116]);
    msg[116..132].copy_from_slice(&mac1);
    if let Some(cookie) = cookie {
        let mac2 = mac(cookie, &msg[..132]);
        msg[132..148].copy_from_slice(&mac2);
    }
    (
        msg,
        PendingHandshake {
            ephemeral_secret,
            chaining_key,
            hash: hash_value,
            local_index,
            sent_at: Instant::now(),
            initiation_mac1: mac1,
        },
    )
}

struct Session {
    sending_key: [u8; 32],
    receiving_key: [u8; 32],
    remote_index: u32,
    local_index: u32,
    created: Instant,
    send_counter: std::sync::atomic::AtomicU64,
    replay: StdMutex<ReplayWindow>,
    last_received: StdMutex<Instant>,
}

struct ReplayWindow {
    highest: u64,
    bitmap: [u64; 32], // 2048 bits
    seen_any: bool,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0; 32],
            seen_any: false,
        }
    }

    fn check_and_mark(&mut self, counter: u64) -> bool {
        if !self.seen_any {
            self.seen_any = true;
            self.highest = counter;
            self.bitmap[0] = 1;
            return true;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= 2048 {
                self.bitmap = [0; 32];
            } else {
                // Shift bitmap left by `shift` bits.
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut next = [0u64; 32];
                for index in (0..32).rev() {
                    let mut value = 0u64;
                    if index >= word_shift {
                        value = self.bitmap[index - word_shift] << bit_shift;
                        if bit_shift > 0 && index > word_shift {
                            value |= self.bitmap[index - word_shift - 1] >> (64 - bit_shift);
                        }
                    }
                    next[index] = value;
                }
                self.bitmap = next;
            }
            self.highest = counter;
            self.bitmap[0] |= 1;
            return true;
        }
        let offset = self.highest - counter;
        if offset >= 2048 {
            return false;
        }
        let word = (offset / 64) as usize;
        let bit = 1u64 << (offset % 64);
        if self.bitmap[word] & bit != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        true
    }
}

fn consume_response(
    static_secret: &StaticSecret,
    peer: &WireGuardPeer,
    pending: &PendingHandshake,
    msg: &[u8],
) -> Result<Session> {
    ensure!(
        msg.len() == RESPONSE_LEN,
        "wireguard response length invalid"
    );
    ensure!(msg[0] == MSG_RESPONSE as u8, "not a wireguard response");
    let receiver_index = u32::from_le_bytes(msg[8..12].try_into().expect("4 bytes"));
    ensure!(
        receiver_index == pending.local_index,
        "wireguard response index mismatch"
    );
    let remote_index = u32::from_le_bytes(msg[4..8].try_into().expect("4 bytes"));
    // Verify mac1 with our static public key.
    let static_public = PublicKey::from(static_secret);
    let mac1_key = hash2(LABEL_MAC1, static_public.as_bytes());
    ensure!(
        mac(&mac1_key, &msg[..60]) == msg[60..76],
        "wireguard response mac1 mismatch"
    );
    let mut chaining_key = pending.chaining_key;
    let mut hash_value = pending.hash;
    let ephemeral_public_bytes: [u8; 32] = msg[12..44].try_into().expect("32 bytes");
    let ephemeral_public = PublicKey::from(ephemeral_public_bytes);
    hash_value = hash2(&hash_value, &ephemeral_public_bytes);

    let shared = pending.ephemeral_secret.diffie_hellman(&ephemeral_public);
    chaining_key = kdf(&chaining_key, shared.as_bytes(), 1)[0];
    let shared = static_secret.diffie_hellman(&ephemeral_public);
    chaining_key = kdf(&chaining_key, shared.as_bytes(), 1)[0];
    let preshared = peer.preshared_key.unwrap_or([0u8; 32]);
    let outputs = kdf(&chaining_key, &preshared, 3);
    chaining_key = outputs[0];
    hash_value = hash2(&hash_value, &outputs[1]);
    let empty = aead_open(&outputs[2], 0, &msg[44..60], &hash_value)
        .context("wireguard response decrypt failed")?;
    ensure!(empty.is_empty(), "wireguard response payload not empty");

    let keys = kdf(&chaining_key, &[], 2);
    Ok(Session {
        sending_key: keys[0],
        receiving_key: keys[1],
        remote_index,
        local_index: pending.local_index,
        created: Instant::now(),
        send_counter: std::sync::atomic::AtomicU64::new(0),
        replay: StdMutex::new(ReplayWindow::new()),
        last_received: StdMutex::new(Instant::now()),
    })
}

fn consume_cookie(
    peer: &WireGuardPeer,
    pending: &PendingHandshake,
    msg: &[u8],
) -> Result<[u8; 16]> {
    ensure!(msg.len() == COOKIE_LEN, "wireguard cookie length invalid");
    ensure!(msg[0] == MSG_COOKIE as u8, "not a wireguard cookie reply");
    let receiver_index = u32::from_le_bytes(msg[4..8].try_into().expect("4 bytes"));
    ensure!(
        receiver_index == pending.local_index,
        "wireguard cookie index mismatch"
    );
    let key = hash2(LABEL_COOKIE, &peer.public_key);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&msg[8..32]),
            Payload {
                msg: &msg[32..64],
                aad: &pending.initiation_mac1,
            },
        )
        .map_err(|_| anyhow::anyhow!("wireguard cookie decrypt failed"))?;
    ensure!(plaintext.len() == 16, "wireguard cookie size invalid");
    let mut cookie = [0u8; 16];
    cookie.copy_from_slice(&plaintext);
    Ok(cookie)
}

// ---------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------

struct PeerState {
    config: WireGuardPeer,
    socket: Arc<UdpSocket>,
    endpoint: Mutex<Option<SocketAddr>>,
    session: Mutex<Option<Arc<Session>>>,
    previous_session: Mutex<Option<Arc<Session>>>,
    pending: Mutex<Option<PendingHandshake>>,
    cookie: Mutex<Option<([u8; 16], Instant)>>,
    queued_packets: Mutex<Vec<Vec<u8>>>,
    last_sent: StdMutex<Instant>,
    last_handshake_attempt: StdMutex<Option<Instant>>,
}

struct Engine {
    static_secret: StaticSecret,
    peers: Vec<Arc<PeerState>>,
    stack: Arc<stack::Stack>,
    next_index: AtomicU32,
    running: AtomicBool,
}

impl Engine {
    fn peer_for(&self, destination: IpAddr) -> Option<Arc<PeerState>> {
        let mut best: Option<(u8, Arc<PeerState>)> = None;
        for peer in &self.peers {
            for cidr in &peer.config.allowed_ips {
                if cidr.contains(destination) {
                    let prefix = cidr.prefix();
                    if best
                        .as_ref()
                        .is_none_or(|(best_prefix, _)| prefix > *best_prefix)
                    {
                        best = Some((prefix, peer.clone()));
                    }
                }
            }
        }
        best.map(|(_, peer)| peer)
    }

    async fn resolve_endpoint(&self, peer: &PeerState) -> Result<SocketAddr> {
        if let Some(addr) = *peer.endpoint.lock().await {
            return Ok(addr);
        }
        let host = peer.config.endpoint_host.as_str();
        let port = peer.config.endpoint_port;
        let addr = if let Ok(ip) = host.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            tokio::net::lookup_host((host, port))
                .await
                .with_context(|| format!("resolve wireguard endpoint {host}:{port}"))?
                .next()
                .with_context(|| {
                    format!("wireguard endpoint {host}:{port} resolved to no addresses")
                })?
        };
        *peer.endpoint.lock().await = Some(addr);
        Ok(addr)
    }

    async fn initiate_handshake(&self, peer: &Arc<PeerState>) {
        let endpoint = match self.resolve_endpoint(peer).await {
            Ok(addr) => addr,
            Err(error) => {
                tracing::debug!(%error, "wireguard endpoint resolve failed");
                return;
            }
        };
        let cookie = {
            let cookie = peer.cookie.lock().await;
            cookie.and_then(|(cookie, at)| (at.elapsed() < COOKIE_LIFETIME).then_some(cookie))
        };
        let local_index = self.next_index.fetch_add(1, Ordering::Relaxed).max(1);
        let (msg, pending) = create_initiation(
            &self.static_secret,
            &peer.config,
            local_index,
            cookie.as_ref(),
        );
        *peer.pending.lock().await = Some(pending);
        *peer
            .last_handshake_attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
        let dest = crate::socket_protect::dual_stack_dest(
            peer.socket.local_addr().unwrap_or(endpoint),
            endpoint,
        );
        if let Err(error) = peer.socket.send_to(&msg, dest).await {
            tracing::debug!(%error, "wireguard handshake initiation send failed");
        }
    }

    async fn send_ip_packet(&self, packet: Vec<u8>) {
        if packet.is_empty() {
            return;
        }
        let destination = match packet[0] >> 4 {
            4 if packet.len() >= 20 => IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
            6 if packet.len() >= 40 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[24..40]);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => return,
        };
        let Some(peer) = self.peer_for(destination) else {
            tracing::debug!(%destination, "wireguard no peer allows destination");
            return;
        };
        self.send_via_peer(&peer, packet).await;
    }

    async fn send_via_peer(&self, peer: &Arc<PeerState>, packet: Vec<u8>) {
        let session = peer.session.lock().await.clone();
        let Some(session) = session else {
            // Queue while the handshake runs (bounded, IP semantics).
            {
                let mut queue = peer.queued_packets.lock().await;
                if queue.len() < 128 {
                    queue.push(packet);
                }
            }
            let pending = peer.pending.lock().await.is_some();
            if !pending {
                self.initiate_handshake(peer).await;
            }
            return;
        };
        if session.created.elapsed() > REJECT_AFTER_TIME {
            *peer.session.lock().await = None;
            self.initiate_handshake(peer).await;
            return;
        }
        self.send_transport(peer, &session, &packet).await;
        if session.created.elapsed() > REKEY_AFTER_TIME && peer.pending.lock().await.is_none() {
            self.initiate_handshake(peer).await;
        }
    }

    async fn send_transport(&self, peer: &Arc<PeerState>, session: &Session, payload: &[u8]) {
        let endpoint = match self.resolve_endpoint(peer).await {
            Ok(addr) => addr,
            Err(_) => return,
        };
        let counter = session.send_counter.fetch_add(1, Ordering::Relaxed);
        if counter >= REKEY_AFTER_MESSAGES {
            self.initiate_handshake(peer).await;
        }
        let mut plaintext = payload.to_vec();
        if !plaintext.is_empty() {
            let padded = plaintext.len().div_ceil(16) * 16;
            plaintext.resize(padded, 0);
        }
        let ciphertext = aead_seal(&session.sending_key, counter, &plaintext, &[]);
        let mut msg = Vec::with_capacity(TRANSPORT_HEADER_LEN + ciphertext.len());
        msg.push(MSG_TRANSPORT as u8);
        msg.extend_from_slice(&peer.config.reserved);
        msg.extend_from_slice(&session.remote_index.to_le_bytes());
        msg.extend_from_slice(&counter.to_le_bytes());
        msg.extend_from_slice(&ciphertext);
        let dest = crate::socket_protect::dual_stack_dest(
            peer.socket.local_addr().unwrap_or(endpoint),
            endpoint,
        );
        if peer.socket.send_to(&msg, dest).await.is_ok() {
            *peer
                .last_sent
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
        }
    }

    async fn handle_peer_packet(&self, peer: &Arc<PeerState>, msg: &[u8], source: SocketAddr) {
        if msg.is_empty() {
            return;
        }
        match msg[0] as u32 {
            MSG_RESPONSE => {
                let pending = peer.pending.lock().await.take();
                let Some(pending) = pending else {
                    return;
                };
                match consume_response(&self.static_secret, &peer.config, &pending, msg) {
                    Ok(session) => {
                        let session = Arc::new(session);
                        // Endpoint roaming: replies come from the
                        // peer's current address.
                        *peer.endpoint.lock().await =
                            Some(crate::protocol::canonicalize_socket_addr(source));
                        let old = peer.session.lock().await.replace(session.clone());
                        *peer.previous_session.lock().await = old;
                        tracing::debug!("wireguard handshake complete");
                        // Flush queued packets and send a keepalive
                        // so the peer learns our endpoint.
                        let queued: Vec<Vec<u8>> =
                            std::mem::take(&mut *peer.queued_packets.lock().await);
                        if queued.is_empty() {
                            self.send_transport(peer, &session, &[]).await;
                        }
                        for packet in queued {
                            self.send_transport(peer, &session, &packet).await;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "wireguard handshake response rejected");
                    }
                }
            }
            MSG_COOKIE => {
                let consumed = {
                    let pending = peer.pending.lock().await;
                    pending
                        .as_ref()
                        .map(|pending| consume_cookie(&peer.config, pending, msg))
                };
                match consumed {
                    Some(Ok(cookie)) => {
                        *peer.cookie.lock().await = Some((cookie, Instant::now()));
                        *peer.pending.lock().await = None;
                        self.initiate_handshake(peer).await;
                    }
                    Some(Err(error)) => {
                        tracing::debug!(%error, "wireguard cookie reply rejected");
                    }
                    None => {}
                }
            }
            MSG_TRANSPORT => {
                if msg.len() < TRANSPORT_HEADER_LEN + 16 {
                    return;
                }
                let receiver_index = u32::from_le_bytes(msg[4..8].try_into().expect("4 bytes"));
                let counter = u64::from_le_bytes(msg[8..16].try_into().expect("8 bytes"));
                let mut session = None;
                for candidate in [
                    peer.session.lock().await.clone(),
                    peer.previous_session.lock().await.clone(),
                ] {
                    if let Some(candidate) = candidate
                        && candidate.local_index == receiver_index
                    {
                        session = Some(candidate);
                        break;
                    }
                }
                let Some(session) = session else {
                    return;
                };
                if session.created.elapsed() > REJECT_AFTER_TIME {
                    return;
                }
                let Ok(plaintext) = aead_open(&session.receiving_key, counter, &msg[16..], &[])
                else {
                    return;
                };
                {
                    let mut replay = session
                        .replay
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if !replay.check_and_mark(counter) {
                        return;
                    }
                }
                *session
                    .last_received
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
                *peer.endpoint.lock().await =
                    Some(crate::protocol::canonicalize_socket_addr(source));
                if plaintext.is_empty() {
                    return; // keepalive
                }
                // Trim padding using the IP total length.
                let packet_len = match plaintext[0] >> 4 {
                    4 if plaintext.len() >= 4 => {
                        u16::from_be_bytes([plaintext[2], plaintext[3]]) as usize
                    }
                    6 if plaintext.len() >= 6 => {
                        40 + u16::from_be_bytes([plaintext[4], plaintext[5]]) as usize
                    }
                    _ => return,
                };
                if packet_len == 0 || packet_len > plaintext.len() {
                    return;
                }
                self.stack.handle_inbound(&plaintext[..packet_len]);
            }
            _ => {}
        }
    }

    async fn peer_loop(self: Arc<Self>, peer: Arc<PeerState>) {
        let mut buffer = vec![0u8; 65535];
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            if !self.running.load(Ordering::Relaxed) {
                return;
            }
            tokio::select! {
                received = peer.socket.recv_from(&mut buffer) => {
                    match received {
                        Ok((read, source)) => {
                            self.handle_peer_packet(&peer, &buffer[..read], source).await;
                        }
                        Err(error) => {
                            tracing::debug!(%error, "wireguard peer socket receive failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
                _ = timer.tick() => {
                    self.peer_timers(&peer).await;
                }
            }
        }
    }

    async fn peer_timers(&self, peer: &Arc<PeerState>) {
        let now = Instant::now();
        let session = peer.session.lock().await.clone();
        let pending_sent = peer
            .pending
            .lock()
            .await
            .as_ref()
            .map(|pending| pending.sent_at);
        // Handshake retry.
        if let Some(sent_at) = pending_sent
            && now.duration_since(sent_at) > REKEY_TIMEOUT
        {
            self.initiate_handshake(peer).await;
            return;
        }
        match session {
            None => {
                // Initiate when there is queued traffic or a
                // persistent keepalive peer (WARP/NAT traversal).
                let queued = !peer.queued_packets.lock().await.is_empty();
                if (queued || peer.config.persistent_keepalive.is_some()) && pending_sent.is_none()
                {
                    self.initiate_handshake(peer).await;
                }
            }
            Some(session) => {
                if session.created.elapsed() > REJECT_AFTER_TIME {
                    *peer.session.lock().await = None;
                    if peer.config.persistent_keepalive.is_some() {
                        self.initiate_handshake(peer).await;
                    }
                    return;
                }
                if session.created.elapsed() > REKEY_AFTER_TIME && pending_sent.is_none() {
                    self.initiate_handshake(peer).await;
                    return;
                }
                let last_sent = *peer
                    .last_sent
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let last_received = *session
                    .last_received
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let keepalive_due = peer
                    .config
                    .persistent_keepalive
                    .is_some_and(|interval| now.duration_since(last_sent) >= interval);
                // Passive keepalive: we received data but have not
                // sent anything for KEEPALIVE_TIMEOUT.
                let passive_due = now.duration_since(last_received) < KEEPALIVE_TIMEOUT
                    && now.duration_since(last_sent) >= KEEPALIVE_TIMEOUT;
                if keepalive_due || passive_due {
                    self.send_transport(peer, &session, &[]).await;
                }
            }
        }
    }
}

pub async fn run_wireguard_client(config: WireGuardClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind wireguard SOCKS listener on {}", config.listen))?;
    run_wireguard_client_listener(listener, config).await
}

pub async fn run_wireguard_client_listener(
    listener: TcpListener,
    config: WireGuardClientConfig,
) -> Result<()> {
    config.validate()?;
    let static_secret = StaticSecret::from(config.private_key);
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let stack = stack::Stack::new(config.local_addresses.clone(), config.mtu, outbound_tx);
    let mut peers = Vec::new();
    for peer_config in &config.peers {
        let socket = crate::socket_protect::bind_dual_stack_udp()
            .await
            .context("bind wireguard peer UDP socket")?;
        peers.push(Arc::new(PeerState {
            config: peer_config.clone(),
            socket: Arc::new(socket),
            endpoint: Mutex::new(None),
            session: Mutex::new(None),
            previous_session: Mutex::new(None),
            pending: Mutex::new(None),
            cookie: Mutex::new(None),
            queued_packets: Mutex::new(Vec::new()),
            last_sent: StdMutex::new(Instant::now()),
            last_handshake_attempt: StdMutex::new(None),
        }));
    }
    let engine = Arc::new(Engine {
        static_secret,
        peers,
        stack: stack.clone(),
        next_index: AtomicU32::new(1),
        running: AtomicBool::new(true),
    });
    for peer in &engine.peers {
        {
            let engine = engine.clone();
            let peer = peer.clone();
            tokio::spawn(async move {
                engine.peer_loop(peer).await;
            });
        }
        // Persistent-keepalive peers handshake immediately so NAT
        // mappings exist before the first packet.
        if peer.config.persistent_keepalive.is_some() {
            engine.initiate_handshake(peer).await;
        }
    }
    {
        let engine = engine.clone();
        tokio::spawn(async move {
            while let Some(packet) = outbound_rx.recv().await {
                engine.send_ip_packet(packet).await;
            }
        });
    }
    loop {
        let (local, _peer) = listener
            .accept()
            .await
            .context("accept wireguard SOCKS connection")?;
        let stack = stack.clone();
        tokio::spawn(async move {
            let result = async {
                match socks::handle_socks_greeting(local).await? {
                    (SocksRequest::Connect(target), mut local) => {
                        let mut remote = match stack.connect(&target).await {
                            Ok(remote) => remote,
                            Err(error) => {
                                let _ = socks::write_reply(
                                    &mut local,
                                    socks::reply_code_for_error(&error),
                                )
                                .await;
                                return Err(error);
                            }
                        };
                        socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
                        tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
                        Ok(())
                    }
                    (SocksRequest::UdpAssociate, local) => stack.udp_associate(local).await,
                }
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "wireguard SOCKS connection failed");
            }
        });
    }
}

#[cfg(test)]
mod tests;
