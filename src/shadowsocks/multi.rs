//! Multi-user Shadowsocks for ciphers without an identity header:
//! legacy AEAD (aes-128/256-gcm, chacha20/xchacha20-poly1305) and
//! 2022-blake3-chacha20/chacha8-poly1305.
//!
//! sing-box serves these with a multi-user service that trial-
//! decrypts each connection/packet against every user's key; xray
//! rejects chacha multi-user outright. We do the same trial
//! decryption, but only to *identify* the user from the first
//! header chunk: the full stream is then handed to the shadowsocks
//! crate's `ProxyServerStream` with that user's key, so timestamp,
//! replay and framing validation stay in the audited crate code.
//! UDP has no such injection point, so UDP packets are decrypted,
//! relayed and re-encrypted here with the same wire formats,
//! including timestamp and replay checks for 2022.
//!
//! `none` multi-user is rejected explicitly: with no encryption
//! there is nothing on the wire to attribute traffic to a user, and
//! sing-box rejects it too (its multi inbound has no `none` case).
//! Billing attribution must never be guessed.

use anyhow::{Context, Result, bail, ensure};
use shadowsocks::crypto::CipherKind;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};

use super::ShadowsocksServerRuntime;
use crate::core::CoreSession;
use crate::protocol::{ProxyTarget, validate_domain_target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MultiKind {
    Legacy,
    Chacha2022,
}

#[derive(Clone)]
pub(super) struct MultiUser {
    pub name: String,
    /// Core credential this user's traffic bills to.
    pub credential: String,
    /// Master key bytes (legacy: EVP-derived; 2022: decoded PSK).
    pub key: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct MultiRuntime {
    pub kind: MultiKind,
    pub users: Vec<MultiUser>,
}
impl std::fmt::Debug for MultiUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: credential and master key must never be logged.
        f.debug_struct("MultiUser").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for MultiRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiRuntime")
            .field("kind", &self.kind)
            .field("users", &self.users.len())
            .finish()
    }
}

/// Decide whether `method` with multiple users goes through trial
/// decryption. `Ok(None)` = the crate's EIH path (2022 AES).
pub(super) fn multi_kind(method: CipherKind) -> Result<Option<MultiKind>> {
    match method {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
            Ok(None)
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        | CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => Ok(Some(MultiKind::Chacha2022)),
        CipherKind::AES_128_GCM
        | CipherKind::AES_256_GCM
        | CipherKind::CHACHA20_POLY1305
        | CipherKind::XCHACHA20_POLY1305 => Ok(Some(MultiKind::Legacy)),
        CipherKind::NONE => bail!(
            "Shadowsocks multi-user with method none is impossible: unencrypted traffic \
             carries no user identity to bill (sing-box rejects it too); use a single user \
             or an AEAD cipher"
        ),
        other => bail!(
            "Shadowsocks multi-user is not implemented for cipher {other}; \
             supported multi-user ciphers are aes-128-gcm, aes-256-gcm, \
             chacha20-ietf-poly1305, xchacha20-ietf-poly1305, \
             2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, \
             2022-blake3-chacha20-poly1305 and 2022-blake3-chacha8-poly1305"
        ),
    }
}

/// Bytes needed from the start of a TCP stream to identify the user.
pub(super) fn tcp_prefix_len(method: CipherKind, kind: MultiKind) -> usize {
    match kind {
        // salt + AEAD(2-byte length)
        MultiKind::Legacy => method.salt_len() + 2 + method.tag_len(),
        // salt(32) + AEAD(type + timestamp + header length = 11)
        MultiKind::Chacha2022 => method.salt_len() + 11 + method.tag_len(),
    }
}

/// Trial-decrypt the first header chunk against every user.
/// Returns the matching user index. AEAD tag verification makes a
/// false positive cryptographically negligible; we still sanity-
/// check the plaintext shape.
pub(super) fn trial_tcp_user(
    method: CipherKind,
    kind: MultiKind,
    users: &[MultiUser],
    prefix: &[u8],
) -> Option<usize> {
    let salt_len = method.salt_len();
    if prefix.len() < tcp_prefix_len(method, kind) {
        return None;
    }
    let (salt, chunk) = prefix.split_at(salt_len);
    // No early exit: response timing must not reveal the matching
    // user's position in the table (per-connection cost is fine;
    // the per-packet UDP path keeps its hint fast path instead).
    let mut matched = None;
    for (index, user) in users.iter().enumerate() {
        let plain = match kind {
            MultiKind::Legacy => {
                let (subkey, len) = legacy_subkey(&user.key, salt);
                aead_decrypt(method, &subkey[..len], zero_nonce(method), chunk)
            }
            MultiKind::Chacha2022 => {
                let (subkey, len) = session_subkey(&user.key, salt);
                aead_decrypt(method, &subkey[..len], zero_nonce(method), chunk)
            }
        };
        let Some(plain) = plain else { continue };
        let sane = match kind {
            MultiKind::Legacy => {
                plain.len() == 2 && usize::from(u16::from_be_bytes([plain[0], plain[1]])) <= 0x3fff
            }
            MultiKind::Chacha2022 => plain.len() == 11 && plain[0] == 0,
        };
        if sane && matched.is_none() {
            matched = Some(index);
        }
    }
    matched
}

fn zero_nonce(method: CipherKind) -> &'static [u8] {
    // Trial decryption runs per user per packet; the zero nonce
    // never needed a heap allocation.
    static ZERO: [u8; 24] = [0u8; 24];
    &ZERO[..nonce_len(method)]
}

fn nonce_len(method: CipherKind) -> usize {
    match method {
        CipherKind::XCHACHA20_POLY1305 => 24,
        _ => 12,
    }
}

/// Subkey on the stack (keys are at most 32 bytes): trial
/// decryption derives one per candidate user per packet.
fn legacy_subkey(master_key: &[u8], salt: &[u8]) -> ([u8; 32], usize) {
    let hkdf = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master_key);
    let mut subkey = [0u8; 32];
    hkdf.expand(b"ss-subkey", &mut subkey[..master_key.len()])
        .expect("HKDF-SHA1 expand within length limits");
    (subkey, master_key.len())
}

fn session_subkey(psk: &[u8], salt: &[u8]) -> ([u8; 32], usize) {
    // blake3 derive_key needs contiguous material; psk+salt is
    // at most 64 bytes, so stack it instead of allocating.
    let mut material = [0u8; 64];
    material[..psk.len()].copy_from_slice(psk);
    material[psk.len()..psk.len() + salt.len()].copy_from_slice(salt);
    (
        blake3::derive_key(
            "shadowsocks 2022 session subkey",
            &material[..psk.len() + salt.len()],
        ),
        32,
    )
}

fn aead_decrypt(
    method: CipherKind,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit as _};
    match method {
        CipherKind::AES_128_GCM => aes_gcm::Aes128Gcm::new_from_slice(key)
            .ok()?
            .decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext)
            .ok(),
        CipherKind::AES_256_GCM => aes_gcm::Aes256Gcm::new_from_slice(key)
            .ok()?
            .decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext)
            .ok(),
        CipherKind::CHACHA20_POLY1305 | CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .ok()?
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
                .ok()
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
            chacha20poly1305::ChaCha8Poly1305::new_from_slice(key)
                .ok()?
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
                .ok()
        }
        CipherKind::XCHACHA20_POLY1305 => chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
            .ok()?
            .decrypt(chacha20poly1305::XNonce::from_slice(nonce), ciphertext)
            .ok(),
        _ => None,
    }
}

fn aead_encrypt(method: CipherKind, key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit as _};
    match method {
        CipherKind::AES_128_GCM => aes_gcm::Aes128Gcm::new_from_slice(key)
            .ok()?
            .encrypt(aes_gcm::Nonce::from_slice(nonce), plaintext)
            .ok(),
        CipherKind::AES_256_GCM => aes_gcm::Aes256Gcm::new_from_slice(key)
            .ok()?
            .encrypt(aes_gcm::Nonce::from_slice(nonce), plaintext)
            .ok(),
        CipherKind::CHACHA20_POLY1305 | CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .ok()?
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext)
                .ok()
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
            chacha20poly1305::ChaCha8Poly1305::new_from_slice(key)
                .ok()?
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext)
                .ok()
        }
        CipherKind::XCHACHA20_POLY1305 => chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
            .ok()?
            .encrypt(chacha20poly1305::XNonce::from_slice(nonce), plaintext)
            .ok(),
        _ => None,
    }
}

// ------------------------------------------------------------ UDP relay

const MAX_UDP_NAT: usize = 1024;
/// Per-user NAT quota: one authenticated user must not fill the
/// shared NAT table and lock every other user out of UDP.
const MAX_UDP_NAT_PER_USER: usize = 256;
/// Concurrent packet handlers. Each handler trial-decrypts
/// against O(users) keys, so an unauthenticated flood must not
/// spawn unbounded tasks (memory + CPU): excess packets are
/// dropped at receive time, which UDP clients already tolerate.
/// The per-IP sub-limit keeps one flooding source from taking
/// every slot; 128 concurrent handlers per source IP is far
/// above any legitimate burst (handlers live ~milliseconds).
const MAX_CONCURRENT_UDP_PACKETS: usize = 512;
const MAX_CONCURRENT_UDP_PACKETS_PER_IP: usize = 128;
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const TIMESTAMP_MAX_DIFF_SECS: u64 = 30;

struct NatEntry {
    /// Cached session (see SsUdpNat::session): trial decryption
    /// already proved the credential; revocation cancels this
    /// session and the next packet re-authenticates.
    session: CoreSession,
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    server_session_id: u64,
    packet_id: std::sync::atomic::AtomicU64,
    /// Monotonic millis of last activity (atomic, no per-packet lock).
    last_seen_ms: std::sync::atomic::AtomicU64,
    /// Ordered uplink queue, mirroring the single-user path
    /// (`SsUdpNat::uplink`): packet handlers used to send
    /// directly from their per-packet tasks, so parallel
    /// routing/limiter/send work reordered a flow. One worker
    /// per NAT session sends in enqueue order; the queue is
    /// bounded by packet count and bytes and drops on overflow
    /// (never billed — recording is in the worker's send path).
    /// Enqueue order is decode-completion order: trial
    /// decryption stays concurrent (it is the unauthenticated
    /// CPU surface and must not serialize the receive loop),
    /// so this removes send-path reordering, which was the
    /// measured bulk of it, without claiming wire order. The
    /// queue restarts its worker on the next packet if it
    /// panicked, instead of blackholing the session until the
    /// idle reaper; socket/downlink/session id survive.
    uplink: crate::io_util::RestartableQueue<MultiUdpUplink>,
    queued_bytes: Arc<AtomicUsize>,
    drops: crate::io_util::DropCounter,
}

struct MultiUdpUplink {
    target: ProxyTarget,
    payload: Vec<u8>,
    /// Dual (per-session + runtime-global) byte reservation;
    /// released on worker dequeue, or on drop if the packet
    /// never gets sent (try_send failure, dead worker's queue).
    reservation: crate::io_util::QueuedBytesReservation,
}

type NatTable = Arc<Mutex<HashMap<(usize, SocketAddr, u64), Arc<NatEntry>>>>;

fn now_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

impl NatEntry {
    fn touch(&self) {
        self.last_seen_ms
            .store(now_ms(), std::sync::atomic::Ordering::Relaxed);
    }
}

/// Replay protection, partitioned per user.
///
/// The previous single FIFO cache (8192 entries shared by all
/// users) could be flushed by anyone holding one valid account:
/// send 8192 own packets, the victim's entry is evicted, then
/// replay a captured victim packet and have it relayed/billed
/// as the victim. Partitioning makes cross-user flushing
/// impossible — a user's packets only ever cycle their own
/// partition, and replaying your own evicted packet gains
/// nothing you could not send fresh with your own key.
///
/// Partitions are still FIFO (not fail-closed): legacy packets
/// carry no timestamp, so a TTL would guarantee replayability
/// after expiry, and a fail-closed cap would throttle a
/// legitimate high-pps UDP user (QUIC-over-SS) to cap/TTL.
/// Instead the window is made large: a total budget of
/// ~1M entries split across users, clamped per user. A
/// captured legacy packet only becomes replayable after the
/// victim themselves sends a full partition of newer packets
/// (up to 262144); 2022 packets additionally die with their
/// ±30s timestamp window. This mirrors upstream practice
/// (shadowsocks-libev's ~1M-entry ping-pong bloom filter).
/// Keys are u128 (exact 2022 pair / 128-bit salt hash): false
/// rejects from collision are negligible, and crafted
/// collisions can only ever hit the crafter's own partition.
const REPLAY_TOTAL_BUDGET: usize = 1_048_576;
/// Floor must keep shrinking with the user count, otherwise the
/// aggregate budget is blown at scale (10k users x 4096 = 40M
/// entries). 16 keeps the worst case near the total budget while
/// a partition still exists for every user.
const REPLAY_PER_USER_MIN: usize = 16;
const REPLAY_PER_USER_MAX: usize = 262_144;

fn replay_cap_per_user(users: usize) -> usize {
    (REPLAY_TOTAL_BUDGET / users.max(1)).clamp(REPLAY_PER_USER_MIN, REPLAY_PER_USER_MAX)
}

#[derive(Default)]
struct ReplayPartition {
    seen: HashSet<u128>,
    order: VecDeque<u128>,
}

struct ReplayCache {
    partitions: Vec<std::sync::Mutex<ReplayPartition>>,
    per_user_cap: usize,
}

impl ReplayCache {
    fn new(users: usize) -> Self {
        Self::with_cap(users, replay_cap_per_user(users))
    }

    fn with_cap(users: usize, per_user_cap: usize) -> Self {
        Self {
            partitions: (0..users.max(1))
                .map(|_| std::sync::Mutex::new(ReplayPartition::default()))
                .collect(),
            per_user_cap: per_user_cap.max(1),
        }
    }

    /// Returns false when this packet was already seen.
    fn check_and_insert(&self, user_index: usize, key: u128) -> bool {
        let Some(partition) = self.partitions.get(user_index) else {
            return false;
        };
        let mut partition = partition
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if partition.seen.contains(&key) {
            return false;
        }
        if partition.order.len() >= self.per_user_cap
            && let Some(oldest) = partition.order.pop_front()
        {
            partition.seen.remove(&oldest);
        }
        partition.seen.insert(key);
        partition.order.push_back(key);
        true
    }

    /// Roll back a reservation whose packet was dropped before
    /// queueing (NAT capacity / auth / uplink queue full): the
    /// client's retransmission of the same packet must not be
    /// rejected as a replay of a packet we never relayed.
    fn remove(&self, user_index: usize, key: u128) {
        let Some(partition) = self.partitions.get(user_index) else {
            return;
        };
        let mut partition = partition
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if partition.seen.remove(&key)
            && let Some(position) = partition.order.iter().position(|seen| *seen == key)
        {
            partition.order.remove(position);
        }
    }
}

/// SplitMix64 finalizer: strong avalanche for combining the
/// 2022 (session_id, packet_id) pair into one replay key.
fn mix64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn replay_key_2022(session_id: u64, packet_id: u64) -> u128 {
    // Exact pair, no hash collision surface.
    (u128::from(session_id) << 64) | u128::from(packet_id)
}

/// Smallest packet that can possibly authenticate; anything
/// shorter is dropped in the receive loop without spawning.
fn min_udp_packet_len(method: CipherKind, kind: MultiKind) -> usize {
    match kind {
        MultiKind::Legacy => method.salt_len() + method.tag_len() + 1,
        // 24-byte nonce + tag + at least one plaintext byte.
        MultiKind::Chacha2022 => 24 + 16 + 1,
    }
}

/// Last user index that successfully decrypted a packet from
/// each peer. Trial decryption is O(users) AEAD attempts per
/// packet; a peer's packets overwhelmingly belong to one user,
/// so trying that user first makes the common case one attempt.
/// This is only an ordering hint — every candidate is still
/// AEAD-verified, a shared NAT peer simply misses the hint and
/// falls through to the full scan, and billing attribution
/// still comes from the key that actually decrypts. Bounded:
/// the map clears rather than growing without limit.
#[derive(Default)]
struct PeerUserHint {
    map: std::sync::Mutex<HashMap<SocketAddr, usize>>,
}

const PEER_HINT_CAP: usize = 4096;

impl PeerUserHint {
    fn get(&self, peer: SocketAddr, users: usize) -> Option<usize> {
        self.map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&peer)
            .copied()
            .filter(|index| *index < users)
    }

    fn put(&self, peer: SocketAddr, index: usize) {
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map.len() >= PEER_HINT_CAP && !map.contains_key(&peer) {
            map.clear();
        }
        map.insert(peer, index);
    }
}

/// Candidate order: hinted user first, then everyone else in
/// table order.
fn candidate_order(hint: Option<usize>, users: usize) -> impl Iterator<Item = usize> {
    hint.into_iter()
        .chain((0..users).filter(move |index| Some(*index) != hint))
}

struct DecodedUdp {
    user_index: usize,
    client_session_id: u64,
    target: ProxyTarget,
    payload: Vec<u8>,
    /// Replay reservation made at decode time; rolled back by
    /// the caller if the packet is dropped before queueing.
    replay_key: u128,
}

pub(super) async fn run_multi_udp_server(runtime: ShadowsocksServerRuntime) -> Result<()> {
    let multi = runtime
        .multi
        .clone()
        .context("multi-user UDP server requires multi runtime")?;
    let socket = Arc::new(UdpSocket::bind(runtime.listen).await.with_context(|| {
        format!(
            "bind Shadowsocks multi-user UDP socket on {}",
            runtime.listen
        )
    })?);
    tracing::info!(
        "Shadowsocks multi-user UDP server listening on {}",
        socket.local_addr()?
    );
    let nat: NatTable = Arc::new(Mutex::new(HashMap::new()));
    let replay = Arc::new(ReplayCache::new(multi.users.len()));
    let hint = Arc::new(PeerUserHint::default());
    // Local admission pool (not the process-wide connection
    // pool, which a UDP flood must not starve for TCP).
    let packet_admission =
        crate::admission::AdmissionControl::new(crate::admission::AdmissionLimits {
            global: MAX_CONCURRENT_UDP_PACKETS,
            per_ip: MAX_CONCURRENT_UDP_PACKETS_PER_IP,
        });
    let min_packet_len = min_udp_packet_len(runtime.method, multi.kind);
    let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 1024);
    loop {
        let (read, peer) = socket
            .recv_from(&mut buffer)
            .await
            .context("receive Shadowsocks multi-user UDP packet")?;
        if read < min_packet_len {
            continue;
        }
        let Some(packet_permit) = packet_admission.try_admit(peer) else {
            // Handler pool saturated (flood): drop rather than
            // queue unbounded trial-decryption work.
            continue;
        };
        let packet = buffer[..read].to_vec();
        let runtime = runtime.clone();
        let multi = multi.clone();
        let socket = socket.clone();
        let nat = nat.clone();
        let replay = replay.clone();
        let hint = hint.clone();
        tokio::spawn(async move {
            let _packet_permit = packet_permit;
            if let Err(error) =
                handle_multi_udp_packet(runtime, multi, socket, nat, replay, hint, peer, packet)
                    .await
            {
                tracing::debug!(?error, %peer, "discard Shadowsocks multi-user UDP packet");
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_multi_udp_packet(
    runtime: ShadowsocksServerRuntime,
    multi: MultiRuntime,
    socket: Arc<UdpSocket>,
    nat: NatTable,
    replay: Arc<ReplayCache>,
    hint: Arc<PeerUserHint>,
    peer: SocketAddr,
    packet: Vec<u8>,
) -> Result<()> {
    let decoded = decode_udp_packet(runtime.method, &multi, peer, &packet, &replay, &hint)?;
    let (replay_user, replay_key) = (decoded.user_index, decoded.replay_key);
    let result = handle_decoded_udp_packet(runtime, multi, socket, nat, peer, decoded).await;
    if result.is_err() {
        // Dropped before queueing (auth/NAT capacity/queue
        // full): release the replay reservation so a client
        // retransmission is relayed instead of rejected.
        replay.remove(replay_user, replay_key);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn handle_decoded_udp_packet(
    runtime: ShadowsocksServerRuntime,
    multi: MultiRuntime,
    socket: Arc<UdpSocket>,
    nat: NatTable,
    peer: SocketAddr,
    decoded: DecodedUdp,
) -> Result<()> {
    let key = (decoded.user_index, peer, decoded.client_session_id);
    let cached = {
        let table = nat.lock().await;
        table
            .get(&key)
            .filter(|entry| !entry.session.is_cancelled())
            .cloned()
    };
    let entry = match cached {
        Some(entry) => entry,
        None => {
            let user = &multi.users[decoded.user_index];
            let session = runtime
                .core
                .authenticate_from(&user.credential, peer)
                .await?;
            get_or_create_nat(
                &runtime,
                &multi,
                nat,
                socket,
                decoded.user_index,
                peer,
                decoded.client_session_id,
                session,
            )
            .await?
        }
    };
    entry.touch();
    let payload_len = decoded.payload.len();
    // Dual reserve (session + runtime-global, shared with the
    // single-user path) with rollback; on try_send failure the
    // packet in the error is dropped and its reservation
    // releases both budgets. A dropped packet is never billed
    // (recording is in the worker). sender() also restarts a
    // panicked uplink worker here, on the lookup hit.
    let queued = crate::io_util::QueuedBytesReservation::try_new(
        &entry.queued_bytes,
        super::SS_UDP_UPLINK_QUEUE_BYTES,
        &runtime.udp_queued_bytes,
        super::SS_UDP_GLOBAL_QUEUE_BYTES,
        payload_len,
    )
    .is_some_and(|reservation| {
        entry
            .uplink
            .sender()
            .try_send(MultiUdpUplink {
                target: decoded.target,
                payload: decoded.payload,
                reservation,
            })
            .is_ok()
    });
    if !queued {
        if let Some(total) = entry.drops.record() {
            tracing::debug!(
                total,
                %peer,
                "Shadowsocks multi-user UDP uplink queue full; dropping packets"
            );
        }
        // Signal the caller to roll back the replay reservation.
        bail!("Shadowsocks multi-user UDP uplink queue full");
    }
    Ok(())
}

fn decode_udp_packet(
    method: CipherKind,
    multi: &MultiRuntime,
    peer: SocketAddr,
    packet: &[u8],
    replay: &ReplayCache,
    hint: &PeerUserHint,
) -> Result<DecodedUdp> {
    let hinted = hint.get(peer, multi.users.len());
    match multi.kind {
        MultiKind::Legacy => {
            let salt_len = method.salt_len();
            ensure!(
                packet.len() > salt_len + method.tag_len(),
                "Shadowsocks UDP packet too short"
            );
            let (salt, ciphertext) = packet.split_at(salt_len);
            for index in candidate_order(hinted, multi.users.len()) {
                let user = &multi.users[index];
                let (subkey, len) = legacy_subkey(&user.key, salt);
                let Some(plain) =
                    aead_decrypt(method, &subkey[..len], zero_nonce(method), ciphertext)
                else {
                    continue;
                };
                let (target, payload) = parse_socks_address(&plain)?;
                // Replay: same user + salt must not bill twice.
                let salt_key = hash_bytes(salt);
                if !replay.check_and_insert(index, salt_key) {
                    bail!("replayed Shadowsocks UDP packet");
                }
                hint.put(peer, index);
                return Ok(DecodedUdp {
                    user_index: index,
                    client_session_id: 0,
                    target,
                    payload: payload.to_vec(),
                    replay_key: salt_key,
                });
            }
            bail!("Shadowsocks UDP packet matches no user")
        }
        MultiKind::Chacha2022 => {
            // [24-byte XChaCha nonce][AEAD(plaintext)]
            ensure!(
                packet.len() > 24 + 16,
                "Shadowsocks 2022 UDP packet too short"
            );
            let (nonce, ciphertext) = packet.split_at(24);
            for index in candidate_order(hinted, multi.users.len()) {
                let user = &multi.users[index];
                let plain: Option<Vec<u8>> = match method {
                    CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
                        use chacha20poly1305::aead::{Aead, KeyInit as _};
                        chacha20poly1305::XChaCha8Poly1305::new_from_slice(&user.key)
                            .ok()
                            .and_then(|cipher| {
                                cipher
                                    .decrypt(
                                        chacha20poly1305::XNonce::from_slice(nonce),
                                        ciphertext,
                                    )
                                    .ok()
                            })
                    }
                    _ => {
                        use chacha20poly1305::aead::{Aead, KeyInit as _};
                        chacha20poly1305::XChaCha20Poly1305::new_from_slice(&user.key)
                            .ok()
                            .and_then(|cipher| {
                                cipher
                                    .decrypt(
                                        chacha20poly1305::XNonce::from_slice(nonce),
                                        ciphertext,
                                    )
                                    .ok()
                            })
                    }
                };
                let Some(plain) = plain else { continue };
                // Hint only after the packet fully validates, so
                // a crafted decryptable-but-invalid packet cannot
                // poison the peer's candidate order.
                let decoded = parse_2022_udp_plain(index, &plain, replay)?;
                hint.put(peer, index);
                return Ok(decoded);
            }
            bail!("Shadowsocks 2022 UDP packet matches no user")
        }
    }
}

fn parse_2022_udp_plain(
    user_index: usize,
    plain: &[u8],
    replay: &ReplayCache,
) -> Result<DecodedUdp> {
    // session_id u64 + packet_id u64 + type u8 + timestamp u64 +
    // padding_len u16 + padding + address + payload
    ensure!(
        plain.len() >= 8 + 8 + 1 + 8 + 2,
        "Shadowsocks 2022 UDP plaintext too short"
    );
    let client_session_id = u64::from_be_bytes(plain[0..8].try_into().expect("8 bytes"));
    let packet_id = u64::from_be_bytes(plain[8..16].try_into().expect("8 bytes"));
    ensure!(
        plain[16] == 0,
        "Shadowsocks 2022 UDP packet is not a client packet"
    );
    let timestamp = u64::from_be_bytes(plain[17..25].try_into().expect("8 bytes"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    ensure!(
        now.abs_diff(timestamp) <= TIMESTAMP_MAX_DIFF_SECS,
        "Shadowsocks 2022 UDP timestamp out of range"
    );
    let padding_len = usize::from(u16::from_be_bytes([plain[25], plain[26]]));
    let rest = plain
        .get(27 + padding_len..)
        .context("Shadowsocks 2022 UDP padding overruns packet")?;
    let (target, payload) = parse_socks_address(rest)?;
    // Insert only after the packet fully validates: a malformed
    // packet must not burn its (session, packet) replay slot.
    let replay_key = replay_key_2022(client_session_id, packet_id);
    if !replay.check_and_insert(user_index, replay_key) {
        bail!("replayed Shadowsocks 2022 UDP packet");
    }
    Ok(DecodedUdp {
        user_index,
        client_session_id,
        target,
        payload: payload.to_vec(),
        replay_key,
    })
}

fn hash_bytes(bytes: &[u8]) -> u128 {
    // Two independent FNV-1a lanes; only a replay-cache key, not
    // a security primitive (the AEAD tag already authenticated
    // the packet). 128 bits makes false-reject collisions
    // negligible at partition scale.
    let mut hi = 0xcbf29ce484222325u64;
    let mut lo = 0x84222325cbf29ce4u64;
    for byte in bytes {
        hi ^= u64::from(*byte);
        hi = hi.wrapping_mul(0x100000001b3);
        lo = lo.wrapping_mul(0x100000001b3);
        lo ^= u64::from(*byte).rotate_left(17);
    }
    (u128::from(mix64(hi)) << 64) | u128::from(mix64(lo))
}

/// Global + per-user NAT capacity. The per-user count scans
/// the table, but only on session creation (table ≤1024),
/// never per packet.
fn ensure_nat_capacity(
    table: &HashMap<(usize, SocketAddr, u64), Arc<NatEntry>>,
    user_index: usize,
) -> Result<()> {
    ensure!(
        table.len() < MAX_UDP_NAT,
        "Shadowsocks UDP NAT table exceeds {MAX_UDP_NAT} sessions"
    );
    let user_sessions = table
        .keys()
        .filter(|(user, _, _)| *user == user_index)
        .count();
    ensure!(
        user_sessions < MAX_UDP_NAT_PER_USER,
        "Shadowsocks UDP NAT per-user limit exceeds {MAX_UDP_NAT_PER_USER} sessions"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn get_or_create_nat(
    runtime: &ShadowsocksServerRuntime,
    multi: &MultiRuntime,
    nat: NatTable,
    inbound: Arc<UdpSocket>,
    user_index: usize,
    peer: SocketAddr,
    client_session_id: u64,
    session: CoreSession,
) -> Result<Arc<NatEntry>> {
    let key = (user_index, peer, client_session_id);
    {
        let mut table = nat.lock().await;
        table.retain(|_, entry| !entry.session.is_cancelled());
        if let Some(entry) = table.get(&key) {
            return Ok(entry.clone());
        }
        ensure_nat_capacity(&table, user_index)?;
    }
    let outbound = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Shadowsocks UDP NAT socket")?,
    );
    let mut session_id_buf = [0u8; 8];
    getrandom::fill(&mut session_id_buf).context("generate Shadowsocks UDP server session id")?;
    // Uplink worker: sole sender for this NAT session, in
    // queue order. Holds the socket, not the entry, so the
    // channel closes when the table drops the entry and
    // in-flight clones are gone; queued packets then drain.
    // If it panics, the next packet restarts it in place (see
    // RestartableQueue), preserving socket/downlink/session id.
    let uplink_socket = outbound.clone();
    let uplink_session = session.clone();
    let uplink = crate::io_util::RestartableQueue::new(
        super::SS_UDP_UPLINK_QUEUE,
        move |mut uplink_rx: mpsc::Receiver<MultiUdpUplink>| {
            let uplink_socket = uplink_socket.clone();
            let session = uplink_session.clone();
            tokio::spawn(async move {
                while let Some(packet) = uplink_rx.recv().await {
                    let MultiUdpUplink {
                        target,
                        payload,
                        reservation,
                    } = packet;
                    reservation.release();
                    if let Err(error) = uplink_socket
                        .send_routed_counted(&session, &target, &payload)
                        .await
                    {
                        tracing::debug!(?error, "send Shadowsocks multi-user UDP payload failed");
                    }
                }
            })
        },
    );
    let entry = Arc::new(NatEntry {
        session: session.clone(),
        socket: outbound.clone(),
        server_session_id: u64::from_be_bytes(session_id_buf),
        packet_id: std::sync::atomic::AtomicU64::new(0),
        last_seen_ms: std::sync::atomic::AtomicU64::new(now_ms()),
        uplink,
        queued_bytes: Arc::new(AtomicUsize::new(0)),
        drops: crate::io_util::DropCounter::new(),
    });
    {
        let mut table = nat.lock().await;
        table.retain(|_, entry| !entry.session.is_cancelled());
        if let Some(existing) = table.get(&key) {
            return Ok(existing.clone());
        }
        // Re-check under the insert lock: concurrent creators
        // all passed the pre-bind check while the table was
        // below the cap, so without this the cap is advisory.
        ensure_nat_capacity(&table, user_index)?;
        table.insert(key, entry.clone());
    }
    let method = runtime.method;
    let user = multi.users[user_index].clone();
    let kind = multi.kind;
    let response_entry = entry.clone();
    tokio::spawn(async move {
        if let Err(error) = relay_multi_udp_responses(
            method,
            kind,
            user,
            inbound,
            peer,
            client_session_id,
            session,
            response_entry.clone(),
        )
        .await
        {
            tracing::debug!(?error, %peer, "Shadowsocks multi-user UDP NAT closed");
        }
        let mut table = nat.lock().await;
        if table
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, &response_entry))
        {
            table.remove(&key);
        }
    });
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
async fn relay_multi_udp_responses(
    method: CipherKind,
    kind: MultiKind,
    user: MultiUser,
    inbound: Arc<UdpSocket>,
    peer: SocketAddr,
    client_session_id: u64,
    session: CoreSession,
    entry: Arc<NatEntry>,
) -> Result<()> {
    loop {
        let idle_for = Duration::from_millis(
            now_ms().saturating_sub(
                entry
                    .last_seen_ms
                    .load(std::sync::atomic::Ordering::Relaxed),
            ),
        );
        if idle_for >= UDP_SESSION_TIMEOUT {
            return Ok(());
        }
        let (source, payload) = tokio::select! {
            _ = session.cancelled() => return Ok(()),
            result = tokio::time::timeout(UDP_SESSION_TIMEOUT - idle_for, entry.socket.recv()) => {
                match result {
                    Ok(result) => result.context("receive Shadowsocks UDP response")?,
                    Err(_) => continue,
                }
            }
        };
        let read = payload.len();
        entry.touch();
        let source = match source {
            ProxyTarget::Ip(addr) => {
                ProxyTarget::Ip(crate::protocol::canonicalize_socket_addr(addr))
            }
            domain => domain,
        };
        let packet = match encode_udp_response(
            method,
            kind,
            &user,
            &entry,
            client_session_id,
            &source,
            &payload,
        ) {
            Ok(packet) => packet,
            Err(error) => {
                tracing::debug!(?error, %peer, "encode Shadowsocks UDP response failed; dropping");
                continue;
            }
        };
        session.record_download(read).await?;
        if let Err(error) = inbound.send_to(&packet, peer).await {
            // Transient send failure must not kill the NAT session.
            session.unrecord_download(read);
            tracing::debug!(?error, %peer, "send Shadowsocks UDP response failed");
        }
    }
}

fn encode_udp_response(
    method: CipherKind,
    kind: MultiKind,
    user: &MultiUser,
    entry: &NatEntry,
    client_session_id: u64,
    source: &ProxyTarget,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let address = encode_socks_address(source)?;
    match kind {
        MultiKind::Legacy => {
            let mut salt = vec![0u8; method.salt_len()];
            getrandom::fill(&mut salt).context("generate Shadowsocks UDP salt")?;
            let (subkey, len) = legacy_subkey(&user.key, &salt);
            let mut plain = address;
            plain.extend_from_slice(payload);
            let ciphertext = aead_encrypt(method, &subkey[..len], zero_nonce(method), &plain)
                .context("encrypt Shadowsocks UDP response")?;
            let mut packet = salt;
            packet.extend_from_slice(&ciphertext);
            Ok(packet)
        }
        MultiKind::Chacha2022 => {
            let packet_id = entry
                .packet_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let mut plain =
                Vec::with_capacity(8 + 8 + 1 + 8 + 8 + 2 + address.len() + payload.len());
            plain.extend_from_slice(&entry.server_session_id.to_be_bytes());
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.push(1); // server packet
            plain.extend_from_slice(&now.to_be_bytes());
            plain.extend_from_slice(&client_session_id.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes()); // padding
            plain.extend_from_slice(&address);
            plain.extend_from_slice(payload);
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut nonce).context("generate Shadowsocks 2022 UDP nonce")?;
            use chacha20poly1305::aead::{Aead, KeyInit as _};
            let ciphertext = match method {
                CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
                    chacha20poly1305::XChaCha8Poly1305::new_from_slice(&user.key)
                        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks user key length"))?
                        .encrypt(
                            chacha20poly1305::XNonce::from_slice(&nonce),
                            plain.as_slice(),
                        )
                }
                _ => chacha20poly1305::XChaCha20Poly1305::new_from_slice(&user.key)
                    .map_err(|_| anyhow::anyhow!("invalid Shadowsocks user key length"))?
                    .encrypt(
                        chacha20poly1305::XNonce::from_slice(&nonce),
                        plain.as_slice(),
                    ),
            }
            .map_err(|_| anyhow::anyhow!("encrypt Shadowsocks 2022 UDP response failed"))?;
            let mut packet = nonce.to_vec();
            packet.extend_from_slice(&ciphertext);
            Ok(packet)
        }
    }
}

pub(super) fn parse_socks_address(bytes: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    let (target, tail) = parse_socks_address_unchecked(bytes)?;
    target.validate()?;
    Ok((target.canonicalized(), tail))
}

fn parse_socks_address_unchecked(bytes: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    ensure!(!bytes.is_empty(), "Shadowsocks address is empty");
    match bytes[0] {
        0x01 => {
            ensure!(bytes.len() >= 7, "Shadowsocks IPv4 address truncated");
            let ip = Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]);
            let port = u16::from_be_bytes([bytes[5], bytes[6]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                &bytes[7..],
            ))
        }
        0x03 => {
            ensure!(bytes.len() >= 2, "Shadowsocks domain address truncated");
            let len = usize::from(bytes[1]);
            ensure!(
                len > 0 && bytes.len() >= 2 + len + 2,
                "Shadowsocks domain address truncated"
            );
            let host = std::str::from_utf8(&bytes[2..2 + len])
                .context("decode Shadowsocks domain address")?
                .to_string();
            let port = u16::from_be_bytes([bytes[2 + len], bytes[3 + len]]);
            Ok((ProxyTarget::Domain(host, port), &bytes[4 + len..]))
        }
        0x04 => {
            ensure!(bytes.len() >= 19, "Shadowsocks IPv6 address truncated");
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&bytes[1..17]);
            let port = u16::from_be_bytes([bytes[17], bytes[18]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)),
                &bytes[19..],
            ))
        }
        other => bail!("unsupported Shadowsocks address type {other}"),
    }
}

pub(super) fn encode_socks_address(target: &ProxyTarget) -> Result<Vec<u8>> {
    Ok(match target {
        ProxyTarget::Ip(SocketAddr::V4(addr)) => {
            let mut bytes = vec![0x01];
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes
        }
        ProxyTarget::Ip(SocketAddr::V6(addr)) => {
            let mut bytes = vec![0x04];
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes
        }
        ProxyTarget::Domain(host, port) => {
            validate_domain_target(host)?;
            ensure!(
                host.len() <= u8::MAX as usize,
                "Shadowsocks domain too long"
            );
            let mut bytes = vec![0x03, host.len() as u8];
            bytes.extend_from_slice(host.as_bytes());
            bytes.extend_from_slice(&port.to_be_bytes());
            bytes
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_user(password: &str) -> MultiUser {
        // EVP_BytesToKey equivalent is exercised through the crate
        // in integration tests; here derive a fixed 32-byte key.
        let mut key = vec![0u8; 32];
        key[..password.len().min(32)]
            .copy_from_slice(&password.as_bytes()[..password.len().min(32)]);
        MultiUser {
            name: password.into(),
            credential: password.into(),
            key,
        }
    }

    #[test]
    fn replay_reservation_rolls_back_for_retransmission() {
        let cache = ReplayCache::with_cap(2, 4);
        assert!(cache.check_and_insert(0, 42));
        assert!(!cache.check_and_insert(0, 42), "duplicate is replay");
        // Packet dropped before queueing: reservation released,
        // the retransmission is accepted exactly once more.
        cache.remove(0, 42);
        assert!(cache.check_and_insert(0, 42));
        assert!(!cache.check_and_insert(0, 42));
        // Rollback is per-user and idempotent.
        cache.remove(1, 42);
        cache.remove(0, 999);
        assert!(!cache.check_and_insert(0, 42));
    }

    #[test]
    fn peer_hint_orders_candidates_and_stays_bounded() {
        assert_eq!(candidate_order(None, 3).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(
            candidate_order(Some(2), 3).collect::<Vec<_>>(),
            vec![2, 0, 1]
        );
        assert_eq!(candidate_order(Some(0), 1).collect::<Vec<_>>(), vec![0]);
        let hint = PeerUserHint::default();
        let peer: SocketAddr = "127.0.0.1:53".parse().unwrap();
        assert_eq!(hint.get(peer, 3), None);
        hint.put(peer, 2);
        assert_eq!(hint.get(peer, 3), Some(2));
        // Stale index past a shrunk user table is ignored.
        assert_eq!(hint.get(peer, 2), None);
    }

    #[test]
    fn multi_kind_matrix() {
        assert_eq!(
            multi_kind(CipherKind::AES_256_GCM).unwrap(),
            Some(MultiKind::Legacy)
        );
        assert_eq!(
            multi_kind(CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305).unwrap(),
            Some(MultiKind::Chacha2022)
        );
        assert_eq!(
            multi_kind(CipherKind::AEAD2022_BLAKE3_AES_256_GCM).unwrap(),
            None
        );
        assert!(multi_kind(CipherKind::NONE).is_err());
    }

    #[test]
    fn trial_tcp_identifies_legacy_user() {
        let method = CipherKind::CHACHA20_POLY1305;
        let users = vec![legacy_user("alice"), legacy_user("bob")];
        let salt = [9u8; 32];
        let (subkey, len) = legacy_subkey(&users[1].key, &salt);
        let chunk = aead_encrypt(
            method,
            &subkey[..len],
            zero_nonce(method),
            &42u16.to_be_bytes(),
        )
        .expect("encrypt");
        let mut prefix = salt.to_vec();
        prefix.extend_from_slice(&chunk);
        assert_eq!(
            trial_tcp_user(method, MultiKind::Legacy, &users, &prefix),
            Some(1)
        );
        prefix[40] ^= 1;
        assert_eq!(
            trial_tcp_user(method, MultiKind::Legacy, &users, &prefix),
            None
        );
    }

    #[test]
    fn replay_cache_dedups_per_user() {
        let cache = ReplayCache::with_cap(2, 4);
        assert!(cache.check_and_insert(0, 1));
        assert!(!cache.check_and_insert(0, 1));
        // Same key under another user is a different packet.
        assert!(cache.check_and_insert(1, 1));
        // Unknown user index never authenticates a packet.
        assert!(!cache.check_and_insert(2, 1));
    }

    #[test]
    fn replay_cache_cannot_be_flushed_by_another_user() {
        // Regression: the old shared 8192-entry FIFO let one
        // account evict a victim's entry with its own packets
        // and then replay a captured victim packet.
        let cache = ReplayCache::with_cap(2, 4);
        assert!(cache.check_and_insert(0, 42));
        for key in 0..100 {
            assert!(cache.check_and_insert(1, key));
        }
        assert!(
            !cache.check_and_insert(0, 42),
            "victim entry must survive another user's flood"
        );
    }

    #[test]
    fn replay_cache_evicts_only_own_oldest() {
        let cache = ReplayCache::with_cap(1, 3);
        for key in 1..=3 {
            assert!(cache.check_and_insert(0, key));
        }
        assert!(cache.check_and_insert(0, 4));
        // 1 was evicted by the same user's newer packets; the
        // rest of the window is still protected.
        assert!(cache.check_and_insert(0, 1));
        assert!(!cache.check_and_insert(0, 3));
        assert!(!cache.check_and_insert(0, 4));
    }

    #[test]
    fn replay_cap_scales_with_user_count() {
        assert_eq!(replay_cap_per_user(1), REPLAY_PER_USER_MAX);
        assert_eq!(replay_cap_per_user(4), REPLAY_PER_USER_MAX);
        assert_eq!(replay_cap_per_user(32), 32_768);
        assert_eq!(replay_cap_per_user(128), 8192);
        assert_eq!(replay_cap_per_user(10_000), 104);
        assert_eq!(replay_cap_per_user(0), REPLAY_PER_USER_MAX);
    }

    #[test]
    fn replay_key_2022_distinguishes_session_and_packet() {
        assert_ne!(replay_key_2022(1, 2), replay_key_2022(2, 1));
        assert_ne!(replay_key_2022(1, 1), replay_key_2022(1, 2));
        assert_ne!(replay_key_2022(1, 1), replay_key_2022(2, 1));
        assert_eq!(replay_key_2022(7, 9), replay_key_2022(7, 9));
    }

    #[test]
    fn replay_cap_respects_total_budget() {
        // The per-user floor must not multiply past the total
        // budget at large user counts.
        assert!(replay_cap_per_user(10_000) * 10_000 <= REPLAY_TOTAL_BUDGET + 10_000);
        assert_eq!(replay_cap_per_user(1), REPLAY_PER_USER_MAX);
        assert!(replay_cap_per_user(100_000) >= 1);
    }
}
