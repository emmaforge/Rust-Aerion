use super::crypto::{MieruCipher, check_user_from_hint, mieru_keys_for_password};
use super::pattern::{MieruTrafficPattern, random_padding};
use super::{AEAD_OVERHEAD, MieruUserSecret, NONCE_LEN};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

const METADATA_LEN: usize = 32;
pub(super) const PACKET_METADATA_LEN: usize = NONCE_LEN + METADATA_LEN + AEAD_OVERHEAD;
const REPLAY_CACHE_TTL: Duration = Duration::from_secs(6 * 60);
const REPLAY_CACHE_MAX: usize = 65_536;

pub(super) const MAX_PDU: usize = 32 * 1024;
pub(super) const MAX_SESSION_OPEN_PAYLOAD: usize = 1024;
pub(super) const PACKET_OVERHEAD: usize = PACKET_METADATA_LEN + AEAD_OVERHEAD;
pub(super) const ACK_WINDOW_SIZE: u16 = super::MAX_PENDING_SEGMENTS as u16;
pub(super) const PACKET_RETRANSMIT_INTERVAL_MS: u64 = 250;

pub(super) const CLOSE_CONN_REQUEST: u8 = 0;
pub(super) const CLOSE_CONN_RESPONSE: u8 = 1;
pub(super) const OPEN_SESSION_REQUEST: u8 = 2;
pub(super) const OPEN_SESSION_RESPONSE: u8 = 3;
pub(super) const CLOSE_SESSION_REQUEST: u8 = 4;
pub(super) const CLOSE_SESSION_RESPONSE: u8 = 5;
pub(super) const DATA_CLIENT_TO_SERVER: u8 = 6;
pub(super) const DATA_SERVER_TO_CLIENT: u8 = 7;
pub(super) const ACK_CLIENT_TO_SERVER: u8 = 8;
pub(super) const ACK_SERVER_TO_CLIENT: u8 = 9;
pub(super) const STATUS_OK: u8 = 0;

/// Replay cache partitioned by authenticated user: one user
/// minting first-segments/closes cannot fill the global table
/// and lock every other user out for the TTL.
pub(super) struct MieruReplayCache {
    inner: Mutex<MieruReplayInner>,
}

#[derive(Default)]
struct MieruReplayInner {
    entries: HashMap<([u8; 32], [u8; 32]), Instant>,
    per_user: HashMap<[u8; 32], usize>,
    /// Last expired-entry prune; bounds the O(n) retain/recount
    /// to once a second even under a flood at the quota cap.
    last_prune: Option<Instant>,
}

const REPLAY_CACHE_PER_USER_MAX: usize = 8192;

impl MieruReplayCache {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(MieruReplayInner::default()),
        }
    }

    pub(super) fn check_and_store(&self, user: &[u8; 32], ciphertext: &[u8]) -> Result<()> {
        let digest: [u8; 32] = Sha256::digest(ciphertext).into();
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stored_at) = inner.entries.get(&(*user, digest))
            && now.saturating_duration_since(*stored_at) < REPLAY_CACHE_TTL
        {
            bail!("Mieru first-segment replay detected");
        }
        // Prune expired entries (and recount per-user from what
        // remains) not only when the global table is full but
        // also when this user is at its quota: otherwise a user
        // reconnecting over days, whose entries all expired long
        // ago, stays quota-blocked until the global table fills.
        let at_quota = inner
            .per_user
            .get(user)
            .is_some_and(|count| *count >= REPLAY_CACHE_PER_USER_MAX);
        let prune_due = inner
            .last_prune
            .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(1));
        if (inner.entries.len() >= REPLAY_CACHE_MAX || at_quota) && prune_due {
            inner.last_prune = Some(now);
            inner
                .entries
                .retain(|_, at| now.saturating_duration_since(*at) < REPLAY_CACHE_TTL);
            inner.per_user.clear();
            let owners: Vec<_> = inner.entries.keys().map(|(owner, _)| *owner).collect();
            for owner in owners {
                *inner.per_user.entry(owner).or_default() += 1;
            }
        }
        ensure!(
            inner.entries.len() < REPLAY_CACHE_MAX,
            "Mieru replay cache is full"
        );
        let count = inner.per_user.entry(*user).or_default();
        ensure!(
            *count < REPLAY_CACHE_PER_USER_MAX,
            "Mieru replay cache user quota exceeded"
        );
        *count += 1;
        // Replacing an expired entry for the same segment must
        // not double-count this user.
        if inner.entries.insert((*user, digest), now).is_some()
            && let Some(count) = inner.per_user.get_mut(user)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.per_user.remove(user);
            }
        }
        Ok(())
    }
}

/// Protocols whose exact packet must never be accepted twice:
/// OPEN (session creation) and the CLOSE requests (a replayed
/// close would kill a successor session reusing the ID). DATA
/// duplicates are deduped by sequence and retransmits are
/// re-encrypted with fresh nonces, so they need no entry.
pub(super) fn replay_checked_protocol(protocol: u8) -> bool {
    matches!(
        protocol,
        OPEN_SESSION_REQUEST | CLOSE_SESSION_REQUEST | CLOSE_CONN_REQUEST
    )
}

#[derive(Clone, Debug)]
pub(super) struct MieruSegment {
    pub(super) metadata: MieruMetadata,
    pub(super) payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(super) enum MieruMetadata {
    Session(MieruSessionMetadata),
    DataAck(MieruDataAckMetadata),
}

#[derive(Clone, Debug)]
pub(super) struct MieruSessionMetadata {
    pub(super) protocol: u8,
    pub(super) session_id: u32,
    pub(super) seq: u32,
    pub(super) status_code: u8,
    pub(super) payload_len: u16,
    pub(super) suffix_len: u8,
}

#[derive(Clone, Debug)]
pub(super) struct MieruDataAckMetadata {
    pub(super) protocol: u8,
    pub(super) session_id: u32,
    pub(super) seq: u32,
    pub(super) un_ack_seq: u32,
    pub(super) window_size: u16,
    pub(super) fragment: u8,
    pub(super) prefix_len: u8,
    pub(super) payload_len: u16,
    pub(super) suffix_len: u8,
}

impl MieruMetadata {
    pub(super) fn protocol(&self) -> u8 {
        match self {
            Self::Session(metadata) => metadata.protocol,
            Self::DataAck(metadata) => metadata.protocol,
        }
    }

    pub(super) fn session_id(&self) -> u32 {
        match self {
            Self::Session(metadata) => metadata.session_id,
            Self::DataAck(metadata) => metadata.session_id,
        }
    }

    pub(super) fn seq(&self) -> u32 {
        match self {
            Self::Session(metadata) => metadata.seq,
            Self::DataAck(metadata) => metadata.seq,
        }
    }

    pub(super) fn un_ack_seq(&self) -> Option<u32> {
        match self {
            Self::DataAck(metadata) => Some(metadata.un_ack_seq),
            Self::Session(_) => None,
        }
    }

    pub(super) fn window_size(&self) -> u16 {
        match self {
            Self::DataAck(metadata) => metadata.window_size,
            Self::Session(_) => ACK_WINDOW_SIZE,
        }
    }

    pub(super) fn marshal(&self) -> Result<[u8; METADATA_LEN]> {
        let mut bytes = [0u8; METADATA_LEN];
        let timestamp = unix_minutes()?;
        match self {
            Self::Session(metadata) => {
                bytes[0] = metadata.protocol;
                bytes[2..6].copy_from_slice(&timestamp.to_be_bytes());
                bytes[6..10].copy_from_slice(&metadata.session_id.to_be_bytes());
                bytes[10..14].copy_from_slice(&metadata.seq.to_be_bytes());
                bytes[14] = metadata.status_code;
                bytes[15..17].copy_from_slice(&metadata.payload_len.to_be_bytes());
                bytes[17] = metadata.suffix_len;
            }
            Self::DataAck(metadata) => {
                bytes[0] = metadata.protocol;
                bytes[2..6].copy_from_slice(&timestamp.to_be_bytes());
                bytes[6..10].copy_from_slice(&metadata.session_id.to_be_bytes());
                bytes[10..14].copy_from_slice(&metadata.seq.to_be_bytes());
                bytes[14..18].copy_from_slice(&metadata.un_ack_seq.to_be_bytes());
                bytes[18..20].copy_from_slice(&metadata.window_size.to_be_bytes());
                bytes[20] = metadata.fragment;
                bytes[21] = metadata.prefix_len;
                bytes[22..24].copy_from_slice(&metadata.payload_len.to_be_bytes());
                bytes[24] = metadata.suffix_len;
            }
        }
        Ok(bytes)
    }

    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == METADATA_LEN, "invalid Mieru metadata length");
        let timestamp = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let now = unix_minutes()?;
        ensure!(
            now.abs_diff(timestamp) <= 1,
            "Mieru metadata timestamp is outside accepted window"
        );
        match bytes[0] {
            OPEN_SESSION_REQUEST
            | OPEN_SESSION_RESPONSE
            | CLOSE_SESSION_REQUEST
            | CLOSE_SESSION_RESPONSE
            | CLOSE_CONN_REQUEST
            | CLOSE_CONN_RESPONSE => {
                let payload_len = u16::from_be_bytes([bytes[15], bytes[16]]);
                ensure!(
                    payload_len as usize <= MAX_SESSION_OPEN_PAYLOAD
                        || bytes[0] != OPEN_SESSION_REQUEST,
                    "Mieru open-session payload is too large"
                );
                Ok(Self::Session(MieruSessionMetadata {
                    protocol: bytes[0],
                    session_id: u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
                    seq: u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
                    status_code: bytes[14],
                    payload_len,
                    suffix_len: bytes[17],
                }))
            }
            DATA_CLIENT_TO_SERVER
            | DATA_SERVER_TO_CLIENT
            | ACK_CLIENT_TO_SERVER
            | ACK_SERVER_TO_CLIENT => Ok(Self::DataAck(MieruDataAckMetadata {
                protocol: bytes[0],
                session_id: u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
                seq: u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
                un_ack_seq: u32::from_be_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]),
                window_size: u16::from_be_bytes([bytes[18], bytes[19]]),
                fragment: bytes[20],
                prefix_len: bytes[21],
                payload_len: u16::from_be_bytes([bytes[22], bytes[23]]),
                suffix_len: bytes[24],
            })),
            other => bail!("unsupported Mieru metadata protocol {other}"),
        }
    }
}

pub(super) async fn read_first_server_segment<R>(
    reader: &mut R,
    users: &[MieruUserSecret],
    user_hint_mandatory: bool,
    traffic_pattern: Option<&MieruTrafficPattern>,
    replay: &MieruReplayCache,
) -> Result<(MieruCipher, MieruUserSecret, MieruSegment)>
where
    R: AsyncRead + Unpin,
{
    let mut encrypted_metadata = vec![0u8; NONCE_LEN + METADATA_LEN + AEAD_OVERHEAD];
    reader
        .read_exact(&mut encrypted_metadata)
        .await
        .context("read first Mieru metadata")?;
    let nonce = &encrypted_metadata[..NONCE_LEN];
    let candidates = authentication_candidates(users, nonce, user_hint_mandatory);
    if candidates.is_empty() && user_hint_mandatory {
        bail!("Mieru user hint did not match any configured user");
    }
    for user in candidates {
        for key in mieru_keys_for_password(&user.hashed_password)? {
            let mut stateless =
                MieruCipher::new(key, false, user.username.clone(), traffic_pattern);
            if stateless.decrypt(&encrypted_metadata).is_err() {
                continue;
            }
            let mut stateful = MieruCipher::new(key, true, user.username.clone(), traffic_pattern);
            let plain = stateful.decrypt(&encrypted_metadata)?;
            let metadata = MieruMetadata::parse(&plain)?;
            replay.check_and_store(&user.hashed_password, &encrypted_metadata)?;
            let payload = read_mieru_payload(reader, &metadata, &mut stateful).await?;
            return Ok((stateful, user.clone(), MieruSegment { metadata, payload }));
        }
    }
    bail!("Mieru authentication failed")
}

pub(super) async fn read_mieru_segment<R>(
    reader: &mut R,
    cipher: &mut MieruCipher,
    first_read: bool,
) -> Result<MieruSegment>
where
    R: AsyncRead + Unpin,
{
    let read_len = METADATA_LEN + AEAD_OVERHEAD + if first_read { NONCE_LEN } else { 0 };
    let mut encrypted_metadata = vec![0u8; read_len];
    reader
        .read_exact(&mut encrypted_metadata)
        .await
        .context("read Mieru encrypted metadata")?;
    let plain = cipher.decrypt(&encrypted_metadata)?;
    let metadata = MieruMetadata::parse(&plain)?;
    let payload = read_mieru_payload(reader, &metadata, cipher).await?;
    Ok(MieruSegment { metadata, payload })
}

async fn read_mieru_payload<R>(
    reader: &mut R,
    metadata: &MieruMetadata,
    cipher: &mut MieruCipher,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    match metadata {
        MieruMetadata::Session(metadata) => {
            let mut payload = Vec::new();
            if metadata.payload_len > 0 {
                let mut encrypted_payload =
                    vec![0u8; metadata.payload_len as usize + AEAD_OVERHEAD];
                reader
                    .read_exact(&mut encrypted_payload)
                    .await
                    .context("read Mieru session payload")?;
                cipher.decrypt_in_place(&mut encrypted_payload)?;
                payload = encrypted_payload;
            }
            if metadata.suffix_len > 0 {
                let mut padding = vec![0u8; metadata.suffix_len as usize];
                reader
                    .read_exact(&mut padding)
                    .await
                    .context("read Mieru session suffix padding")?;
            }
            Ok(payload)
        }
        MieruMetadata::DataAck(metadata) => {
            if metadata.prefix_len > 0 {
                let mut padding = vec![0u8; metadata.prefix_len as usize];
                reader
                    .read_exact(&mut padding)
                    .await
                    .context("read Mieru data prefix padding")?;
            }
            let mut payload = Vec::new();
            if metadata.payload_len > 0 {
                let mut encrypted_payload =
                    vec![0u8; metadata.payload_len as usize + AEAD_OVERHEAD];
                reader
                    .read_exact(&mut encrypted_payload)
                    .await
                    .context("read Mieru data payload")?;
                cipher.decrypt_in_place(&mut encrypted_payload)?;
                payload = encrypted_payload;
            }
            if metadata.suffix_len > 0 {
                let mut padding = vec![0u8; metadata.suffix_len as usize];
                reader
                    .read_exact(&mut padding)
                    .await
                    .context("read Mieru data suffix padding")?;
            }
            Ok(payload)
        }
    }
}

pub(super) fn encode_mieru_packet_segment(
    cipher: &mut MieruCipher,
    mut segment: MieruSegment,
    mtu: usize,
    traffic_pattern: Option<&MieruTrafficPattern>,
) -> Result<Vec<u8>> {
    let payload_wire_len = if segment.payload.is_empty() {
        0
    } else {
        segment.payload.len() + AEAD_OVERHEAD
    };
    ensure!(
        PACKET_METADATA_LEN + payload_wire_len <= mtu,
        "Mieru UDP packet payload exceeds MTU {mtu}"
    );
    let padding = traffic_pattern.and_then(|pattern| pattern.padding.as_ref());
    let max_middle_padding_len = padding
        .and_then(|padding| padding.max_middle_padding_len)
        .unwrap_or(255)
        .clamp(0, 255) as usize;
    let max_end_padding_len = padding
        .and_then(|padding| padding.max_end_padding_len)
        .unwrap_or(255)
        .clamp(0, 255) as usize;
    let available_padding = mtu - PACKET_METADATA_LEN - payload_wire_len;
    let prefix_padding;
    let suffix_padding;
    match &mut segment.metadata {
        MieruMetadata::Session(metadata) => {
            ensure!(
                segment.payload.len() <= u16::MAX as usize,
                "Mieru session payload is too large"
            );
            prefix_padding = Vec::new();
            suffix_padding = random_padding(max_end_padding_len.min(available_padding))?;
            metadata.payload_len = segment.payload.len() as u16;
            metadata.suffix_len = suffix_padding.len() as u8;
        }
        MieruMetadata::DataAck(metadata) => {
            ensure!(
                segment.payload.len() <= u16::MAX as usize,
                "Mieru data payload is too large"
            );
            prefix_padding = random_padding(max_middle_padding_len.min(available_padding))?;
            suffix_padding =
                random_padding(max_end_padding_len.min(available_padding - prefix_padding.len()))?;
            metadata.payload_len = segment.payload.len() as u16;
            metadata.prefix_len = prefix_padding.len() as u8;
            metadata.suffix_len = suffix_padding.len() as u8;
        }
    }
    let encrypted_metadata = cipher.encrypt(&segment.metadata.marshal()?)?;
    ensure!(
        encrypted_metadata.len() == PACKET_METADATA_LEN,
        "invalid Mieru encrypted packet metadata length"
    );
    let nonce: [u8; NONCE_LEN] = encrypted_metadata[..NONCE_LEN].try_into()?;
    let mut packet = encrypted_metadata;
    packet.extend_from_slice(&prefix_padding);
    if !segment.payload.is_empty() {
        let encrypted_payload = cipher.encrypt_with_nonce(&segment.payload, &nonce)?;
        packet.extend_from_slice(&encrypted_payload);
    }
    packet.extend_from_slice(&suffix_padding);
    ensure!(
        packet.len() <= mtu,
        "Mieru UDP packet length {} exceeds MTU {}",
        packet.len(),
        mtu
    );
    Ok(packet)
}

pub(super) fn decode_mieru_packet_segment(
    cipher: &mut MieruCipher,
    packet: &[u8],
) -> Result<MieruSegment> {
    ensure!(
        packet.len() >= PACKET_METADATA_LEN,
        "Mieru UDP packet is shorter than encrypted metadata"
    );
    let encrypted_metadata = &packet[..PACKET_METADATA_LEN];
    let nonce = &encrypted_metadata[..NONCE_LEN];
    let plain = cipher.decrypt(encrypted_metadata)?;
    let metadata = MieruMetadata::parse(&plain)?;
    let payload =
        decode_mieru_packet_payload(cipher, &metadata, nonce, &packet[PACKET_METADATA_LEN..])?;
    Ok(MieruSegment { metadata, payload })
}

pub(super) fn decode_mieru_packet_segment_for_server(
    packet: &[u8],
    users: &[MieruUserSecret],
    user_hint_mandatory: bool,
    traffic_pattern: Option<&MieruTrafficPattern>,
    replay: &MieruReplayCache,
) -> Result<(MieruSegment, MieruUserSecret, MieruCipher)> {
    ensure!(
        packet.len() >= PACKET_METADATA_LEN,
        "Mieru UDP packet is shorter than encrypted metadata"
    );
    let nonce = &packet[..NONCE_LEN];
    let candidates = authentication_candidates(users, nonce, user_hint_mandatory);
    if candidates.is_empty() && user_hint_mandatory {
        bail!("Mieru UDP user hint did not match any configured user");
    }
    for user in candidates {
        for key in mieru_keys_for_password(&user.hashed_password)? {
            let mut cipher = MieruCipher::new(key, false, user.username.clone(), traffic_pattern);
            if let Ok(segment) = decode_mieru_packet_segment(&mut cipher, packet) {
                if replay_checked_protocol(segment.metadata.protocol()) {
                    replay
                        .check_and_store(&user.hashed_password, &packet[..PACKET_METADATA_LEN])?;
                }
                return Ok((segment, user.clone(), cipher));
            }
        }
    }
    bail!("Mieru UDP authentication failed")
}

pub(super) fn authentication_candidates<'a>(
    users: &'a [MieruUserSecret],
    nonce: &[u8],
    mandatory: bool,
) -> Vec<&'a MieruUserSecret> {
    // Senders always embed the hint for a non-empty username
    // (it overwrites the nonce pattern), so when any user
    // hint-matches, trial-decrypting every other user too only
    // amplifies unauthenticated work by the user count. Fall
    // back to all users only when no hint matches (legacy
    // clients without hints), unless hints are mandatory.
    let hinted: Vec<&MieruUserSecret> = users
        .iter()
        .filter(|user| check_user_from_hint(user.username.as_bytes(), nonce))
        .collect();
    if !hinted.is_empty() || mandatory {
        return hinted;
    }
    users.iter().collect()
}

fn decode_mieru_packet_payload(
    cipher: &MieruCipher,
    metadata: &MieruMetadata,
    nonce: &[u8],
    mut remaining: &[u8],
) -> Result<Vec<u8>> {
    match metadata {
        MieruMetadata::Session(metadata) => {
            let mut payload = Vec::new();
            if metadata.payload_len > 0 {
                let encrypted_len = metadata.payload_len as usize + AEAD_OVERHEAD;
                ensure!(
                    remaining.len() >= encrypted_len,
                    "Mieru UDP session payload is incomplete"
                );
                payload = cipher.decrypt_with_nonce(&remaining[..encrypted_len], nonce)?;
                remaining = &remaining[encrypted_len..];
            }
            ensure!(
                remaining.len() == metadata.suffix_len as usize,
                "Mieru UDP session padding size mismatch"
            );
            Ok(payload)
        }
        MieruMetadata::DataAck(metadata) => {
            ensure!(
                remaining.len() >= metadata.prefix_len as usize,
                "Mieru UDP data prefix padding is incomplete"
            );
            remaining = &remaining[metadata.prefix_len as usize..];
            let mut payload = Vec::new();
            if metadata.payload_len > 0 {
                let encrypted_len = metadata.payload_len as usize + AEAD_OVERHEAD;
                ensure!(
                    remaining.len() >= encrypted_len,
                    "Mieru UDP data payload is incomplete"
                );
                payload = cipher.decrypt_with_nonce(&remaining[..encrypted_len], nonce)?;
                remaining = &remaining[encrypted_len..];
            }
            ensure!(
                remaining.len() == metadata.suffix_len as usize,
                "Mieru UDP data padding size mismatch"
            );
            Ok(payload)
        }
    }
}

fn unix_minutes() -> Result<u32> {
    Ok((SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / 60) as u32)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod replay_count_tests {
    use super::*;

    #[test]
    fn expired_entries_do_not_block_long_term_reconnects() -> Result<()> {
        // Simulate days of reconnects: the per-user count sits
        // at the cap but every entry behind it has expired.
        let cache = MieruReplayCache::new();
        let user = [7u8; 32];
        {
            let mut inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            let old = Instant::now() - REPLAY_CACHE_TTL - Duration::from_secs(60);
            for i in 0..3u8 {
                inner.entries.insert((user, [i; 32]), old);
            }
            inner.per_user.insert(user, REPLAY_CACHE_PER_USER_MAX);
        }
        cache.check_and_store(&user, b"fresh-segment")?;
        let inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(inner.per_user.get(&user), Some(&1));
        assert_eq!(inner.entries.len(), 1);
        Ok(())
    }

    #[test]
    fn replacing_expired_entry_does_not_double_count() -> Result<()> {
        let cache = MieruReplayCache::new();
        let user = [8u8; 32];
        cache.check_and_store(&user, b"segment")?;
        for _ in 0..3 {
            {
                let mut inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
                let old = Instant::now() - REPLAY_CACHE_TTL - Duration::from_secs(60);
                for at in inner.entries.values_mut() {
                    *at = old;
                }
            }
            cache.check_and_store(&user, b"segment")?;
            let inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(inner.per_user.get(&user), Some(&1));
        }
        Ok(())
    }
}
