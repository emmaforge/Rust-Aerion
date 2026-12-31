use crate::task_abort::TaskAbort;
use anyhow::{Result, ensure};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::mpsc;

pub use crate::relay::{relay_bidirectional_counted, relay_split_counted, relay_tcp_counted};

mod events;
mod limiter;

use events::CoreEventBus;
pub use events::{
    EVENT_FILTER_ALL, EVENT_FILTER_SESSIONS, EVENT_FILTER_TRAFFIC, EVENT_FILTER_USERS,
};
use limiter::ByteRateLimiter;

#[derive(Clone, Eq, PartialEq)]
pub struct CoreUser {
    pub id: String,
    pub credential: String,
    /// Shared per-user speed limit (bytes/sec) applied to upload and
    /// download combined through one token bucket — xbnode semantics
    /// for the panel `speed_limit` (Mbps). When set, it takes
    /// precedence over the directional limits below.
    pub speed_limit_bps: Option<u64>,
    pub upload_limit_bps: Option<u64>,
    pub download_limit_bps: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub max_online_sessions: Option<u64>,
    pub max_online_ips: Option<u64>,
}
impl std::fmt::Debug for CoreUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("CoreUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreUserLimits {
    pub speed_limit_bps: Option<u64>,
    pub upload_limit_bps: Option<u64>,
    pub download_limit_bps: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub max_online_sessions: Option<u64>,
    pub max_online_ips: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrafficSnapshot {
    pub user_id: String,
    /// True for the final counters of a removed user state.
    /// A billing consumer must settle a retired entry against
    /// its baseline and then clear that baseline: the same uid
    /// may reappear in the same snapshot as a fresh state whose
    /// cumulative counters start from zero, and guessing from
    /// counter movement undercounts whenever the fresh total
    /// already exceeds the retired final total.
    pub retired: bool,
    /// Identity of the user state these counters belong to.
    /// Every newly created state (remove + re-add) gets a fresh
    /// generation, so a consumer can tell "same state, diff
    /// against baseline" from "new state, whole cumulative
    /// value is new traffic" without comparing magnitudes, and
    /// can recognise a retired generation it already settled
    /// if a snapshot is ever accounted twice. Zero only for
    /// manually constructed snapshots.
    pub generation: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub online_sessions: u64,
    pub online_ips: u64,
    pub online_ip_list: Vec<String>,
    pub quota_bytes: Option<u64>,
    pub quota_remaining_bytes: Option<u64>,
    pub max_online_sessions: Option<u64>,
    pub max_online_ips: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrafficDirection {
    Upload,
    Download,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreEvent {
    UsersReplaced {
        user_ids: Vec<String>,
    },
    SessionOpened {
        user_id: String,
        session_id: u64,
        source_ip: Option<String>,
    },
    SessionClosed {
        user_id: String,
        session_id: u64,
        source_ip: Option<String>,
    },
    SessionCancelled {
        user_id: String,
        session_id: u64,
        source_ip: Option<String>,
    },
    TrafficRecorded {
        user_id: String,
        session_id: u64,
        direction: TrafficDirection,
        bytes: u64,
        upload_bytes: u64,
        download_bytes: u64,
    },
}

/// Bound on retired states awaiting the traffic flush. Each is
/// small, but a panel flapping users while the flush is stalled
/// must not grow memory without limit; past the cap the oldest
/// final counters are dropped with a warning (bounded billing
/// loss beats OOM).
const MAX_RETIRED_STATES: usize = 100_000;

fn push_retired(inner: &CoreInner, states: Vec<Arc<UserState>>) {
    let mut retired = inner.retired.lock().unwrap_or_else(|e| e.into_inner());
    retired.extend(states);
    if retired.len() > MAX_RETIRED_STATES {
        let excess = retired.len() - MAX_RETIRED_STATES;
        tracing::warn!(
            excess,
            "retired user states exceed cap; dropping oldest unflushed counters"
        );
        retired.drain(..excess);
    }
}

#[derive(Clone, Debug)]
pub struct ProxyCore {
    inner: Arc<CoreInner>,
}

struct CoreInner {
    users: RwLock<HashMap<String, Arc<UserState>>>,
    credentials: RwLock<CredentialIndex>,
    session_seq: AtomicU64,
    events: Arc<CoreEventBus>,
    /// Server-side routing for this node instance, when the
    /// embedding application (RsNode) configured one. Shared by all
    /// protocol handlers serving this core; hot-swappable so geo
    /// rule-set refreshes do not need a listener restart.
    server_router: RwLock<Option<Arc<crate::server_routing::ServerRouter>>>,
    /// A server on this shared core declared
    /// allow_private_destinations=true (audit14 L-07 conflict
    /// detection for later blocking servers).
    saw_allow_private: std::sync::atomic::AtomicBool,
    /// Panel-aggregated cross-node device state (`sync.devices`):
    /// user id -> normalized device IPs seen on any node. Merged
    /// with local sessions at the device-limit gate while fresh
    /// (<= 60s, xbnode semantics); cleared on WS disconnect.
    global_devices: RwLock<GlobalDevices>,
    /// States of users removed since the last snapshot. Their final
    /// counters (including any chunk recorded by a relay racing the
    /// removal) are reported once by the next `snapshot()` and then
    /// dropped, so traffic forwarded just before cutoff is still
    /// billed instead of vanishing with the user.
    retired: Mutex<Vec<Arc<UserState>>>,
    device_limit_events: AtomicU64,
    /// Serializes `replace_users`/`revoke_users` so two concurrent
    /// replacements cannot interleave index swaps and session
    /// revocation into a resurrected removed user.
    replace_lock: Mutex<()>,
}
impl std::fmt::Debug for CoreInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("CoreInner").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct GlobalDevices {
    /// Pre-parsed, normalized device IPs per user. Parsing at
    /// ingest (once per panel push) instead of in the device
    /// gate keeps string parsing out of the session-registry
    /// lock on the per-packet UDP open path. Unparseable panel
    /// entries are dropped here: the gate ignored them anyway
    /// (they can never match a real source address).
    users: HashMap<String, HashSet<IpAddr>>,
    updated_at: Option<std::time::Instant>,
}
impl std::fmt::Debug for GlobalDevices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("GlobalDevices").finish_non_exhaustive()
    }
}

/// How long panel global device state stays authoritative for the
/// device-limit gate before falling back to local-only counting.
pub const GLOBAL_DEVICES_FRESHNESS: std::time::Duration = std::time::Duration::from_secs(60);

/// Precomputed UUID bytes -> credential map for VLESS.
pub(crate) type UuidCredentials = Arc<HashMap<[u8; 16], Arc<str>>>;
/// Precomputed Trojan SHA224 hex -> credential map.
pub(crate) type TrojanCredentials = Arc<HashMap<[u8; 56], Arc<str>>>;

struct CredentialIndex {
    /// Credential (interned, so a session can hold it as an Arc
    /// clone instead of a fresh String allocation per connection
    /// — and per UDP packet on the Shadowsocks path) -> user id.
    users: HashMap<Arc<str>, String>,
    password_hashes: HashMap<[u8; 32], String>,
    /// Trimmed form -> stored credential, for credentials stored
    /// with surrounding whitespace (a config copy-paste artefact):
    /// presenting the clean form still authenticates. Only built
    /// when exactly one credential claims the trimmed form — if
    /// two distinct credentials trim to the same string, mapping
    /// the clean form to either would mis-bill the other, so no
    /// alias is offered and only the exact raw forms authenticate.
    /// Exact matches always win over this alias.
    trimmed_alias: HashMap<Arc<str>, Arc<str>>,
    /// Cached credential list for `known_credentials`: protocol
    /// servers ask for it per unauthenticated connection (Hy2/Hy1
    /// accept path), so it must be an Arc clone, not a full
    /// Vec<String> rebuild an attacker can amplify. Rebuilt
    /// whenever `users` changes.
    snapshot: Arc<[String]>,
    /// Derived per-credential forms, rebuilt with the snapshot:
    /// VLESS UUID bytes and Trojan SHA224 hex, as hash maps so
    /// the accept path is O(1) instead of an O(users) scan an
    /// unauthenticated client could amplify (and whose
    /// short-circuit timing leaked the matching user's position
    /// in the table). Timing: the map keys are fixed-size
    /// derived forms — a UUID, or a hash of the password — and
    /// HashMap's per-instance random hash seed prevents
    /// precomputed collision attacks; a lookup's timing can at
    /// most reveal whether the presented credential exists,
    /// which the auth success/failure response already reveals.
    /// UUID-shaped credentials only. A non-UUID credential (a
    /// password-type user sharing the core) is simply absent —
    /// it can never authenticate to VLESS, but must not disable
    /// VLESS for every UUID user. A UUID claimed by two distinct
    /// credentials (e.g. hyphen placement variants, which
    /// `parse_uuid` treats as equal) is excluded entirely:
    /// mapping it to either user would mis-bill the other.
    uuid_snapshot: Result<UuidCredentials, Arc<str>>,
    trojan_snapshot: TrojanCredentials,
}
impl std::fmt::Debug for CredentialIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("CredentialIndex").finish_non_exhaustive()
    }
}

impl Default for CredentialIndex {
    fn default() -> Self {
        Self {
            users: HashMap::new(),
            password_hashes: HashMap::new(),
            trimmed_alias: HashMap::new(),
            snapshot: Arc::from([]),
            uuid_snapshot: Ok(Arc::new(HashMap::new())),
            trojan_snapshot: Arc::new(HashMap::new()),
        }
    }
}

impl CredentialIndex {
    fn refresh_snapshot(&mut self) {
        self.snapshot = self
            .users
            .keys()
            .map(|credential| credential.to_string())
            .collect::<Vec<_>>()
            .into();
        let mut uuids = HashMap::with_capacity(self.users.len());
        let mut ambiguous_uuids = HashSet::new();
        let mut trojan = HashMap::with_capacity(self.users.len());
        for credential in self.users.keys() {
            if let Ok(uuid) = crate::protocol::parse_uuid(credential) {
                match uuids.get(&uuid) {
                    Some(existing) if existing != credential => {
                        ambiguous_uuids.insert(uuid);
                    }
                    _ => {
                        uuids.insert(uuid, credential.clone());
                    }
                }
            }
            trojan.insert(
                crate::protocol::trojan_auth_hex(credential),
                credential.clone(),
            );
        }
        if !ambiguous_uuids.is_empty() {
            tracing::warn!(
                count = ambiguous_uuids.len(),
                "excluding UUIDs claimed by multiple credentials from VLESS auth"
            );
            uuids.retain(|uuid, _| !ambiguous_uuids.contains(uuid));
        }
        // Trimmed-form aliases (see `trimmed_alias`): a padded
        // stored credential is reachable by its clean form only
        // when no other credential trims to the same string.
        let mut trimmed_claims: HashMap<&str, Option<&Arc<str>>> =
            HashMap::with_capacity(self.users.len());
        for credential in self.users.keys() {
            trimmed_claims
                .entry(credential.trim())
                .and_modify(|claim| *claim = None)
                .or_insert(Some(credential));
        }
        self.trimmed_alias = trimmed_claims
            .into_iter()
            .filter_map(|(trimmed, claim)| {
                let credential = claim?;
                (!trimmed.is_empty() && trimmed != &**credential)
                    .then(|| (Arc::from(trimmed), credential.clone()))
            })
            .collect();
        self.uuid_snapshot = Ok(Arc::new(uuids));
        self.trojan_snapshot = Arc::new(trojan);
    }
}

/// Encode `limits.quota_bytes` for the atomic mirror (see the
/// `quota_bytes` field): 0 = unlimited, `Some(q)` = `q + 1`
/// saturating at `u64::MAX`.
fn encode_quota(quota: Option<u64>) -> u64 {
    quota.map_or(0, |quota| quota.saturating_add(1))
}

fn decode_quota(encoded: u64) -> Option<u64> {
    encoded.checked_sub(1)
}

struct UserState {
    id: String,
    /// See `TrafficSnapshot::generation`.
    generation: u64,
    credentials: RwLock<HashSet<Arc<str>>>,
    upload: AtomicU64,
    download: AtomicU64,
    total: AtomicU64,
    /// High-water marks already handed to the traffic flush
    /// (`take_traffic_snapshot`). The consumer diffs cumulative
    /// counters and reads any decrease as a counter reset
    /// (remove + re-add), re-billing the whole current value —
    /// so a write-failure refund (`unrecord_traffic`) must never
    /// push a counter below what was already reported. A chunk
    /// recorded before a flush but refunded after it is simply
    /// billed (bounded by one chunk, the pre-refund behaviour);
    /// a refund before the flush still un-bills exactly.
    /// `accounting_lock` serializes flush-snapshot vs refund so
    /// the watermark store and the clamp cannot interleave.
    /// Recording takes the read side (parallel across sessions)
    /// around the counter advance; a flush sealing a retired
    /// state takes the write side, so a chunk either lands
    /// before the final read (billed) or observes `sealed`
    /// after it (rejected, not forwarded).
    reported_upload: AtomicU64,
    reported_download: AtomicU64,
    accounting_lock: RwLock<()>,
    sealed: std::sync::atomic::AtomicBool,
    online: AtomicU64,
    online_ips: AtomicU64,
    limits: RwLock<CoreUserLimits>,
    /// Atomic mirror of `limits.quota_bytes` for the per-chunk
    /// accounting hot path: taking the limits RwLock twice per
    /// relay chunk contended every session of the user on one
    /// cache line. Encoded by `encode_quota`: 0 means unlimited,
    /// `Some(q)` is stored as `q + 1` (saturating), so a finite
    /// quota of exactly `u64::MAX` is no longer indistinguishable
    /// from unlimited — it is enforced as `u64::MAX - 1`, the
    /// one value the encoding cannot tell apart from a quota of
    /// `u64::MAX - 1`. One atomic, one load: a chunk racing a
    /// hot update is charged under either the old or the new
    /// quota; at most one in-flight chunk per session can
    /// overshoot a just-lowered quota. (A separate present-flag
    /// would race: flag read before removal, value read after
    /// it was zeroed.)
    quota_bytes: AtomicU64,
    /// One bucket shared across directions for `speed_limit_bps`.
    shared_limiter: ByteRateLimiter,
    upload_limiter: ByteRateLimiter,
    download_limiter: ByteRateLimiter,
    /// Back-reference for the global device gate; weak so the core
    /// can drop without a cycle.
    core: Weak<CoreInner>,
    sessions: Mutex<SessionRegistry>,
    events: Arc<CoreEventBus>,
    /// Deadline of the single coalesced delayed quota-cancel
    /// task, if one is running. Every quota-exhausted chunk used
    /// to spawn its own 5s task; now chunks only extend this
    /// deadline and one task per user performs the cancel.
    quota_cancel_deadline: Mutex<Option<std::time::Instant>>,
    /// Latch so publish_limits cancels sessions once per
    /// quota-exhausted transition, not on every panel sync.
    quota_cancel_latched: std::sync::atomic::AtomicBool,
}
impl std::fmt::Debug for UserState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("UserState").finish_non_exhaustive()
    }
}

/// Live sessions plus the revocation latch. `revoked` is set when the
/// user is removed from the core (quota exhausted / expired / banned
/// at the panel): it is checked under the same lock that registers a
/// session, so an authentication that looked the credential up just
/// before removal cannot slip a new session in after the removal
/// drained the existing ones.
#[derive(Debug, Default)]
struct SessionRegistry {
    sessions: HashMap<u64, SessionSlot>,
    /// Distinct source-IP refcounts, maintained incrementally so
    /// online counts are O(1) per open/close instead of a full
    /// registry scan under the lock (churn was O(n^2)).
    ip_counts: HashMap<IpAddr, usize>,
    revoked: bool,
}

impl SessionRegistry {
    fn insert(&mut self, session_id: u64, slot: SessionSlot) {
        if let Some(ip) = slot.source_ip {
            *self.ip_counts.entry(ip).or_insert(0) += 1;
        }
        if let Some(old) = self.sessions.insert(session_id, slot)
            && let Some(ip) = old.source_ip
        {
            self.dec_ip(ip);
        }
    }

    fn remove(&mut self, session_id: &u64) -> Option<SessionSlot> {
        let slot = self.sessions.remove(session_id)?;
        if let Some(ip) = slot.source_ip {
            self.dec_ip(ip);
        }
        Some(slot)
    }

    fn drain(&mut self) -> Vec<(u64, SessionSlot)> {
        self.ip_counts.clear();
        self.sessions.drain().collect()
    }

    fn dec_ip(&mut self, ip: IpAddr) {
        if let Some(count) = self.ip_counts.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.ip_counts.remove(&ip);
            }
        }
    }
}

#[derive(Debug)]
struct ActiveSession {
    user: Arc<UserState>,
    session_id: u64,
    control: Arc<SessionControl>,
    core: Weak<CoreInner>,
    source: Option<SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct CoreSession {
    inner: Option<Arc<ActiveSession>>,
    /// Core back-reference for unauthenticated (disabled)
    /// sessions that still serve a node instance: routing /
    /// private-destination blocking must apply to them exactly
    /// as to authenticated sessions (audit13 M-C). Billing and
    /// cancellation stay disabled (no user). `None` for purely
    /// local client-side disabled sessions.
    router_core: Option<Weak<CoreInner>>,
}

struct SessionControl {
    abort: TaskAbort,
}

#[derive(Clone)]
struct SessionSlot {
    control: Arc<SessionControl>,
    /// Normalized device address (IPv6 collapsed to /64). Stored
    /// as an address, not a String: session open/close runs per
    /// UDP packet on the Shadowsocks path and must not allocate.
    source_ip: Option<IpAddr>,
    /// Credential this session authenticated with, when known.
    /// Credential rotation cancels only sessions whose credential is
    /// no longer in the user's set, so a session opened with the new
    /// credential racing the rotation survives.
    credential: Option<Arc<str>>,
}
impl std::fmt::Debug for SessionSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SessionSlot").finish_non_exhaustive()
    }
}

impl Default for CoreInner {
    fn default() -> Self {
        Self {
            users: RwLock::new(HashMap::new()),
            credentials: RwLock::new(CredentialIndex::default()),
            session_seq: AtomicU64::new(0),
            events: Arc::new(CoreEventBus::default()),
            server_router: RwLock::new(None),
            saw_allow_private: std::sync::atomic::AtomicBool::new(false),
            global_devices: RwLock::new(GlobalDevices::default()),
            retired: Mutex::new(Vec::new()),
            device_limit_events: AtomicU64::new(0),
            replace_lock: Mutex::new(()),
        }
    }
}

/// Stable non-reversible user id for a bare credential: snapshots,
/// events and logs carry user ids, so the id must never be the
/// credential itself.
pub fn credential_user_id(credential: &str) -> String {
    let hash = crate::protocol::password_hash(credential);
    let mut id = String::with_capacity(37);
    id.push_str("cred-");
    // 16 bytes (128-bit): 8 bytes put birthday collisions within
    // reach of a large credential set, merging two users' billing.
    for byte in &hash[..16] {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

impl CoreUser {
    pub fn password(id: impl Into<String>, credential: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            credential: credential.into(),
            speed_limit_bps: None,
            upload_limit_bps: None,
            download_limit_bps: None,
            quota_bytes: None,
            max_online_sessions: None,
            max_online_ips: None,
        }
    }

    fn limits(&self) -> CoreUserLimits {
        CoreUserLimits {
            speed_limit_bps: self.speed_limit_bps,
            upload_limit_bps: self.upload_limit_bps,
            download_limit_bps: self.download_limit_bps,
            quota_bytes: self.quota_bytes,
            max_online_sessions: self.max_online_sessions,
            max_online_ips: self.max_online_ips,
        }
    }
}

impl ProxyCore {
    pub fn new(users: Vec<CoreUser>) -> Result<Self> {
        let core = Self {
            inner: Arc::new(CoreInner::default()),
        };
        core.replace_users(users)?;
        Ok(core)
    }

    pub fn from_credentials(password: &str, users: &[String]) -> Self {
        Self::from_credentials_with_limits(password, users, CoreUserLimits::default())
    }

    pub fn from_credentials_with_limits(
        password: &str,
        users: &[String],
        limits: CoreUserLimits,
    ) -> Self {
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        if !password.trim().is_empty() && seen.insert(password.to_string()) {
            let mut user = CoreUser::password("default", password);
            user.speed_limit_bps = limits.speed_limit_bps;
            user.upload_limit_bps = limits.upload_limit_bps;
            user.download_limit_bps = limits.download_limit_bps;
            user.quota_bytes = limits.quota_bytes;
            user.max_online_sessions = limits.max_online_sessions;
            user.max_online_ips = limits.max_online_ips;
            entries.push(user);
        }
        for user in users {
            let credential = user.as_str();
            if credential.trim().is_empty() || !seen.insert(credential.to_string()) {
                continue;
            }
            let mut entry = CoreUser::password(credential_user_id(credential), credential);
            entry.speed_limit_bps = limits.speed_limit_bps;
            entry.upload_limit_bps = limits.upload_limit_bps;
            entry.download_limit_bps = limits.download_limit_bps;
            entry.quota_bytes = limits.quota_bytes;
            entry.max_online_sessions = limits.max_online_sessions;
            entry.max_online_ips = limits.max_online_ips;
            entries.push(entry);
        }
        Self::new(entries).expect("deduplicated core credentials must be valid")
    }

    pub fn empty() -> Self {
        Self {
            inner: Arc::new(CoreInner::default()),
        }
    }

    pub fn replace_users(&self, users: Vec<CoreUser>) -> Result<()> {
        let _replace_guard = self
            .inner
            .replace_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut credentials = HashSet::new();
        let mut users_by_id: HashMap<String, CoreUser> = HashMap::new();
        let mut credentials_by_id = HashMap::<String, HashSet<Arc<str>>>::new();
        let mut credential_map = HashMap::new();
        let mut password_hashes = HashMap::new();
        let mut event_user_ids = Vec::new();
        for mut user in users {
            user.id = user.id.trim().to_string();
            // The credential is stored raw, never trimmed: it is
            // a protocol password (Trojan hashes its exact bytes,
            // Shadowsocks derives keys from them), so trimming
            // would silently change the password and conflate
            // distinct credentials that differ only in padding.
            // A padded stored credential stays reachable by its
            // clean form through `trimmed_alias` instead.
            ensure!(!user.id.is_empty(), "core user id is empty");
            // Whitespace-only credentials are rejected too
            // (audit14 L-06): their trimmed alias would be the
            // empty string, letting an empty presented
            // credential authenticate.
            ensure!(
                !user.credential.trim().is_empty(),
                "core user credential is empty"
            );
            ensure!(
                credentials.insert(user.credential.clone()),
                "duplicate core credential for user {}",
                user.id
            );
            let credential: Arc<str> = Arc::from(user.credential.as_str());
            credential_map.insert(credential.clone(), user.id.clone());
            // Trojan authenticates by password hash alone: a hash
            // collision between distinct credentials would bill
            // one user's traffic to the other. Fail loud instead
            // of silently overwriting the earlier entry.
            let hash = crate::protocol::password_hash(&user.credential);
            if let Some(existing) = password_hashes.insert(hash, user.credential.clone()) {
                ensure!(
                    existing == user.credential,
                    "core credential password-hash collision for user {}",
                    user.id
                );
            }
            credentials_by_id
                .entry(user.id.clone())
                .or_default()
                .insert(credential);
            if let Some(existing) = users_by_id.get(&user.id) {
                ensure!(
                    existing.limits() == user.limits(),
                    "conflicting core limits for user {}",
                    user.id
                );
            } else {
                event_user_ids.push(user.id.clone());
                users_by_id.insert(user.id.clone(), user);
            }
        }

        let current_users = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut user_map = HashMap::new();
        let active_ids = users_by_id.keys().cloned().collect::<HashSet<_>>();
        let mut retained_updates = Vec::new();
        for (id, user) in users_by_id {
            let credentials = credentials_by_id
                .remove(&id)
                .expect("core user credentials must be grouped");
            let state = if let Some(existing) = current_users.get(&user.id) {
                retained_updates.push((existing.clone(), user.clone(), credentials));
                existing.clone()
            } else {
                Arc::new(UserState::new(
                    &user,
                    credentials,
                    self.inner.events.clone(),
                    Arc::downgrade(&self.inner),
                ))
            };
            user_map.insert(user.id.clone(), state);
        }
        let removed_states = current_users
            .into_iter()
            .filter(|(id, _)| !active_ids.contains(id))
            .map(|(_, state)| state)
            .collect::<Vec<_>>();

        // Swap the lookup indexes BEFORE cancelling anything. From
        // this point a removed/rotated credential no longer resolves,
        // and the revocation latch (set in `revoke_sessions` below,
        // under the session-registry lock) rejects an authentication
        // that resolved the old credential just before the swap but
        // registers its session after the drain. Cancelling first
        // would leave exactly that window open.
        // Both indexes swap under both write locks so a
        // concurrent authentication never resolves a credential
        // against a mismatched user map.
        {
            let mut users = self.inner.users.write().unwrap_or_else(|e| e.into_inner());
            let mut credentials = self
                .inner
                .credentials
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *users = user_map;
            *credentials = {
                let mut index = CredentialIndex {
                    users: credential_map,
                    password_hashes,
                    ..CredentialIndex::default()
                };
                index.refresh_snapshot();
                index
            };
        }
        for (state, user, credentials) in retained_updates {
            state.apply_user_update(&user, credentials);
        }
        for state in &removed_states {
            state.revoke_sessions();
        }
        if !removed_states.is_empty() {
            push_retired(&self.inner, removed_states);
        }
        self.inner.events.send(CoreEvent::UsersReplaced {
            user_ids: event_user_ids,
        });
        Ok(())
    }

    pub async fn authenticate(&self, credential: &str) -> Result<CoreSession> {
        self.authenticate_with_source(credential, None).await
    }

    pub async fn authenticate_from(
        &self,
        credential: &str,
        source: SocketAddr,
    ) -> Result<CoreSession> {
        self.authenticate_with_source(credential, Some(source))
            .await
    }

    async fn authenticate_with_source(
        &self,
        credential: &str,
        source: Option<SocketAddr>,
    ) -> Result<CoreSession> {
        // Exact raw match first: credentials differing only in
        // surrounding whitespace are distinct passwords and must
        // bill distinct users. Only on an exact miss fall back to
        // the trimmed presented form, then to the unambiguous
        // trimmed alias of a padded stored credential — both
        // tolerate copy-paste padding without conflating users.
        let (credential, user_id) = {
            let index = self
                .inner
                .credentials
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let trimmed = credential.trim();
            index
                .users
                .get_key_value(credential)
                .or_else(|| index.users.get_key_value(trimmed))
                .or_else(|| {
                    index
                        .trimmed_alias
                        .get(trimmed)
                        .and_then(|stored| index.users.get_key_value(&**stored))
                })
                .map(|(credential, user_id)| (credential.clone(), user_id.clone()))
                .ok_or_else(|| anyhow::anyhow!("core authentication failed"))?
        };
        self.open_session_with_credential(&user_id, source, Some(credential))
            .await
    }

    pub(crate) fn validate_password_hash(&self, hash: &[u8; 32]) -> Result<()> {
        ensure!(
            self.inner
                .credentials
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .password_hashes
                .contains_key(hash),
            "authentication failed"
        );
        Ok(())
    }

    pub(crate) async fn authenticate_password_hash_from(
        &self,
        hash: &[u8; 32],
        source: SocketAddr,
    ) -> Result<CoreSession> {
        let credential = self
            .inner
            .credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .password_hashes
            .get(hash)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("authentication failed"))?;
        self.authenticate_from(&credential, source).await
    }

    pub async fn open_session(&self, user_id: &str) -> Result<CoreSession> {
        self.open_session_with_source(user_id, None).await
    }

    pub async fn open_session_from(
        &self,
        user_id: &str,
        source: SocketAddr,
    ) -> Result<CoreSession> {
        self.open_session_with_source(user_id, Some(source)).await
    }

    /// All live credentials as a shared snapshot (Arc clone;
    /// safe to call per unauthenticated connection).
    pub fn known_credentials(&self) -> Arc<[String]> {
        self.inner
            .credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot
            .clone()
    }

    /// Precomputed VLESS UUID table (Arc clone; safe per
    /// connection). Non-UUID credentials are absent from it.
    pub(crate) fn uuid_credentials(&self) -> Result<UuidCredentials> {
        self.inner
            .credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .uuid_snapshot
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    /// Precomputed Trojan SHA224-hex table (Arc clone; safe per
    /// connection).
    pub(crate) fn trojan_credentials(&self) -> TrojanCredentials {
        self.inner
            .credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .trojan_snapshot
            .clone()
    }

    async fn open_session_with_source(
        &self,
        user_id: &str,
        source: Option<SocketAddr>,
    ) -> Result<CoreSession> {
        self.open_session_with_credential(user_id, source, None)
            .await
    }

    async fn open_session_with_credential(
        &self,
        user_id: &str,
        source: Option<SocketAddr>,
        credential: Option<Arc<str>>,
    ) -> Result<CoreSession> {
        let user = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("core user not found: {user_id}"))?;
        // Relaxed: uniqueness comes from the RMW itself; no
        // ordering with other data is required.
        let session_id = self.inner.session_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let control = user.open_session(session_id, source.map(|addr| addr.ip()), credential)?;
        Ok(CoreSession {
            router_core: None,
            inner: Some(Arc::new(ActiveSession {
                user,
                session_id,
                control,
                core: Arc::downgrade(&self.inner),
                source,
            })),
        })
    }

    pub fn cancel_user_sessions(&self, user_id: &str) -> Result<()> {
        let user = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("core user not found: {user_id}"))?;
        user.cancel_sessions();
        Ok(())
    }

    /// Remove users from the core and terminate their live sessions,
    /// without touching anyone else. Fail-closed path for callers
    /// whose full user-set replacement failed validation: a user the
    /// panel removed (quota/expire/ban) must not stay usable just
    /// because some other entry in the new set was malformed.
    /// Returns how many of `user_ids` were present.
    pub fn revoke_users(&self, user_ids: &[String]) -> usize {
        if user_ids.is_empty() {
            return 0;
        }
        let _replace_guard = self
            .inner
            .replace_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let remove: HashSet<&str> = user_ids.iter().map(String::as_str).collect();
        let removed = {
            let mut users = self.inner.users.write().unwrap_or_else(|e| e.into_inner());
            remove
                .iter()
                .filter_map(|id| users.remove(*id))
                .collect::<Vec<_>>()
        };
        if removed.is_empty() {
            return 0;
        }
        {
            let mut index = self
                .inner
                .credentials
                .write()
                .unwrap_or_else(|e| e.into_inner());
            index.users.retain(|_, id| !remove.contains(id.as_str()));
            let live_credentials = index
                .users
                .keys()
                .map(|credential| credential.to_string())
                .collect::<HashSet<_>>();
            index
                .password_hashes
                .retain(|_, credential| live_credentials.contains(credential));
            index.refresh_snapshot();
        }
        let count = removed.len();
        for state in &removed {
            state.revoke_sessions();
        }
        push_retired(&self.inner, removed);
        count
    }

    pub fn cancel_all_sessions(&self) {
        let users = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for user in users {
            user.cancel_sessions();
        }
    }

    pub async fn set_limits(&self, user_id: &str, limits: CoreUserLimits) -> Result<()> {
        let user = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("core user not found: {user_id}"))?;
        user.publish_limits(limits);
        Ok(())
    }

    /// Non-consuming snapshot for alive/metrics readers. Retired
    /// (removed) users are included but NOT drained: only the
    /// traffic flush may consume their final counters, otherwise
    /// an alive snapshot between removal and flush would silently
    /// eat billed traffic.
    pub async fn snapshot(&self) -> Vec<TrafficSnapshot> {
        self.snapshot_inner(false)
    }

    /// Traffic-flush snapshot: drains retired users so their final
    /// cumulative counters are reported exactly once. Retired
    /// entries sort before a re-added user with the same id, so a
    /// consumer diffing cumulative counters sees the old final
    /// total before the new state's (reset) counters.
    pub async fn take_traffic_snapshot(&self) -> Vec<TrafficSnapshot> {
        self.snapshot_inner(true)
    }

    fn snapshot_inner(&self, take_retired: bool) -> Vec<TrafficSnapshot> {
        let users = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let retired = {
            let mut guard = self.inner.retired.lock().unwrap_or_else(|e| e.into_inner());
            if take_retired {
                std::mem::take(&mut *guard)
            } else {
                guard.clone()
            }
        };
        // A replace racing the two clones above can put the same
        // state in both lists (cloned as live, then removed and
        // retired before the retired clone). Report it once, as
        // retired (sealed at flush), never twice in one snapshot:
        // a consumer diffing cumulative counters would double-count.
        // Index retired pointers once: the naive
        // users x retired scan is quadratic at the 100k retired
        // cap and runs on every alive/flush snapshot.
        let retired_ptrs: HashSet<usize> = retired
            .iter()
            .map(|old| Arc::as_ptr(old) as usize)
            .collect();
        let users: Vec<_> = users
            .into_iter()
            .filter(|user| !retired_ptrs.contains(&(Arc::as_ptr(user) as usize)))
            .collect();
        let mut snapshots = Vec::with_capacity(users.len() + retired.len());
        for user in &retired {
            // Sealing a retired state at flush time closes the
            // race where a chunk recorded concurrently with the
            // snapshot landed after the counters were read and
            // was never reported: a record that loses the race
            // now fails (chunk not forwarded, not billed) instead
            // of vanishing into the drained state.
            snapshots.push(user.snapshot(take_retired, true));
        }
        for user in &users {
            snapshots.push(user.snapshot(take_retired, false));
        }
        // Retired entries first within one uid (stable sort
        // already preserved insertion order; make it explicit
        // so a billing consumer settling retired-then-fresh
        // never depends on sort stability).
        snapshots.sort_by(|left, right| {
            left.user_id
                .cmp(&right.user_id)
                .then(right.retired.cmp(&left.retired))
        });
        snapshots
    }

    /// Total sessions ever opened on this core (metrics
    /// `total_connections`).
    pub fn total_sessions(&self) -> u64 {
        self.inner.session_seq.load(Ordering::Relaxed)
    }

    /// Device-limit gate rejections since start (metrics
    /// `limits.device_limit_events`).
    pub fn device_limit_events(&self) -> u64 {
        self.inner.device_limit_events.load(Ordering::Relaxed)
    }

    pub fn set_server_router(&self, router: Option<Arc<crate::server_routing::ServerRouter>>) {
        *self
            .inner
            .server_router
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = router;
    }

    pub fn server_router(&self) -> Option<Arc<crate::server_routing::ServerRouter>> {
        self.inner
            .server_router
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn note_allow_private_intent(&self) {
        self.inner
            .saw_allow_private
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn saw_allow_private_intent(&self) -> bool {
        self.inner
            .saw_allow_private
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Replace the panel-aggregated cross-node device state from a
    /// `sync.devices` push. IPs are normalized on ingest (IPv6 to
    /// its /64, IPv4-mapped to IPv4) so state reported by older
    /// nodes still merges with local keys instead of double
    /// counting (xbnode `UpdateGlobalDevices`).
    pub fn update_global_devices(&self, users: HashMap<String, Vec<String>>) {
        self.update_global_devices_at(users, std::time::Instant::now());
    }

    pub(crate) fn update_global_devices_at(
        &self,
        users: HashMap<String, Vec<String>>,
        at: std::time::Instant,
    ) {
        // Bound panel-pushed state: a buggy/hostile push must not
        // inflate memory without limit. Caps are far above any
        // real node (100k users x 1024 devices, 1M entries total).
        const MAX_GLOBAL_DEVICE_USERS: usize = 100_000;
        const MAX_GLOBAL_DEVICES_PER_USER: usize = 1024;
        const MAX_GLOBAL_DEVICE_ENTRIES: usize = 1_000_000;
        let mut entries = 0usize;
        let mut truncated = false;
        // Deterministic truncation: HashMap iteration order made
        // *which* users/devices survived the caps random per push.
        // Sort user ids and normalized IPs so the same push always
        // truncates the same way.
        let mut users: Vec<_> = users.into_iter().collect();
        users.sort_by(|a, b| a.0.cmp(&b.0));
        if users.len() > MAX_GLOBAL_DEVICE_USERS {
            truncated = true;
            users.truncate(MAX_GLOBAL_DEVICE_USERS);
        }
        let normalized = users
            .into_iter()
            .map(|(uid, ips)| {
                // Sort the normalized string form first so which
                // devices survive the caps stays deterministic,
                // then store the parsed address.
                let mut normalized_ips: Vec<String> =
                    ips.iter().map(|ip| normalize_device_ip_str(ip)).collect();
                normalized_ips.sort_unstable();
                normalized_ips.dedup();
                let mut set = HashSet::new();
                for ip in normalized_ips {
                    let Ok(ip) = ip.parse::<IpAddr>() else {
                        continue;
                    };
                    if set.len() >= MAX_GLOBAL_DEVICES_PER_USER
                        || entries >= MAX_GLOBAL_DEVICE_ENTRIES
                    {
                        truncated = true;
                        break;
                    }
                    if set.insert(normalize_device_addr(ip)) {
                        entries += 1;
                    }
                }
                (uid, set)
            })
            .collect();
        if truncated {
            tracing::warn!("global device state truncated at safety caps");
        }
        let mut global = self
            .inner
            .global_devices
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        global.users = normalized;
        global.updated_at = Some(at);
    }

    /// Drop cross-node device state (WS disconnect): the gate falls
    /// back to local-only counting until the panel pushes fresh
    /// state (xbnode `ClearGlobalDevices`).
    pub fn clear_global_devices(&self) {
        let mut global = self
            .inner
            .global_devices
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        global.users.clear();
        global.updated_at = None;
    }

    /// Subscribe to core events. Each subscriber has a bounded
    /// queue (1024); a subscriber that falls a full queue
    /// behind is evicted — its receiver drains the queued
    /// events and then closes — rather than pinning unbounded
    /// memory or silently missing critical events. On close,
    /// resync from `snapshot()` and resubscribe.
    pub fn subscribe_events(&self) -> mpsc::Receiver<CoreEvent> {
        self.inner.events.subscribe()
    }

    /// Subscribe to a subset of event kinds (`EVENT_FILTER_*`
    /// bits). A lifecycle-only subscriber should pass
    /// `EVENT_FILTER_SESSIONS | EVENT_FILTER_USERS` so per-chunk
    /// traffic events cannot fill its queue and evict it.
    pub fn subscribe_events_filtered(&self, filter: u8) -> mpsc::Receiver<CoreEvent> {
        self.inner.events.subscribe_filtered(filter)
    }

    /// Event subscribers evicted so far for falling behind.
    pub fn evicted_event_subscribers(&self) -> u64 {
        self.inner.events.evicted()
    }
}

impl CoreSession {
    pub fn disabled() -> Self {
        Self {
            inner: None,
            router_core: None,
        }
    }

    /// Unauthenticated session bound to a node core: no user,
    /// no billing, but `server_router()` resolves so private-
    /// destination blocking and routing apply (audit13 M-C).
    pub fn disabled_with_core(core: &ProxyCore) -> Self {
        Self {
            inner: None,
            router_core: Some(Arc::downgrade(&core.inner)),
        }
    }

    /// Client source address captured at authentication, when known.
    pub fn source(&self) -> Option<SocketAddr> {
        self.inner.as_ref().and_then(|inner| inner.source)
    }

    /// The node instance's server router, when one is attached.
    pub fn server_router(&self) -> Option<Arc<crate::server_routing::ServerRouter>> {
        let weak = match &self.inner {
            Some(inner) => &inner.core,
            None => self.router_core.as_ref()?,
        };
        let core = weak.upgrade()?;
        core.server_router
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn user_id(&self) -> &str {
        match &self.inner {
            Some(inner) => &inner.user.id,
            None => "disabled",
        }
    }

    pub fn session_id(&self) -> u64 {
        match &self.inner {
            Some(inner) => inner.session_id,
            None => 0,
        }
    }

    pub fn is_cancelled(&self) -> bool {
        match &self.inner {
            Some(inner) => inner.control.is_cancelled(),
            None => false,
        }
    }

    pub async fn cancelled(&self) {
        match &self.inner {
            Some(inner) => inner.control.cancelled().await,
            None => std::future::pending().await,
        }
    }

    /// Whether recording in this direction may wait on a rate
    /// limiter. The relay uses this to decide whether a flush may
    /// be deferred past a full chunk: deferred bytes must never
    /// sit in a buffered writer while the next chunk waits for
    /// tokens.
    pub(crate) fn rate_limited(&self, upload: bool) -> bool {
        match &self.inner {
            Some(inner) => {
                inner.user.shared_limiter.is_enabled()
                    || if upload {
                        inner.user.upload_limiter.is_enabled()
                    } else {
                        inner.user.download_limiter.is_enabled()
                    }
            }
            None => false,
        }
    }

    pub async fn record_upload(&self, bytes: usize) -> Result<()> {
        match &self.inner {
            Some(inner) => {
                inner
                    .user
                    .record_traffic(
                        TrafficDirection::Upload,
                        bytes,
                        inner.session_id,
                        &inner.control,
                    )
                    .await
            }
            None => Ok(()),
        }
    }

    pub async fn record_download(&self, bytes: usize) -> Result<()> {
        match &self.inner {
            Some(inner) => {
                inner
                    .user
                    .record_traffic(
                        TrafficDirection::Download,
                        bytes,
                        inner.session_id,
                        &inner.control,
                    )
                    .await
            }
            None => Ok(()),
        }
    }

    /// Wait for download rate-limit tokens without billing or
    /// quota accounting (audit14 M-J): retransmitted bytes
    /// whose first charge stands must still pass the limiter,
    /// or a peer can replay them at line rate for free.
    pub async fn throttle_download(&self, bytes: usize) -> Result<()> {
        match &self.inner {
            Some(inner) => {
                inner
                    .user
                    .throttle_traffic(TrafficDirection::Download, bytes, &inner.control)
                    .await
            }
            None => Ok(()),
        }
    }

    /// Refund previously recorded bytes that turned out not to be
    /// delivered (write failure after recording). Billing counts
    /// delivered payload, so the relay records before writing
    /// (quota/limiter gate) and refunds the unwritten remainder.
    pub fn unrecord_upload(&self, bytes: usize) {
        if let Some(inner) = &self.inner {
            inner.user.unrecord_traffic(TrafficDirection::Upload, bytes);
        }
    }

    pub fn unrecord_download(&self, bytes: usize) {
        if let Some(inner) = &self.inner {
            inner
                .user
                .unrecord_traffic(TrafficDirection::Download, bytes);
        }
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.user.close_session(self.session_id);
    }
}

impl UserState {
    fn new(
        user: &CoreUser,
        credentials: HashSet<Arc<str>>,
        events: Arc<CoreEventBus>,
        core: Weak<CoreInner>,
    ) -> Self {
        // Process-wide monotonic generation: unique per state
        // across cores, never zero (zero is the manually
        // constructed snapshot marker). Wrapping after 2^64
        // states is not a reachable concern.
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        Self {
            id: user.id.clone(),
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            credentials: RwLock::new(credentials),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            total: AtomicU64::new(0),
            reported_upload: AtomicU64::new(0),
            reported_download: AtomicU64::new(0),
            accounting_lock: RwLock::new(()),
            sealed: std::sync::atomic::AtomicBool::new(false),
            online: AtomicU64::new(0),
            online_ips: AtomicU64::new(0),
            limits: RwLock::new(user.limits()),
            quota_bytes: AtomicU64::new(encode_quota(user.quota_bytes)),
            shared_limiter: ByteRateLimiter::new(user.speed_limit_bps),
            upload_limiter: ByteRateLimiter::new(user.upload_limit_bps),
            download_limiter: ByteRateLimiter::new(user.download_limit_bps),
            sessions: Mutex::new(SessionRegistry::default()),
            events,
            quota_cancel_deadline: Mutex::new(None),
            quota_cancel_latched: std::sync::atomic::AtomicBool::new(false),
            core,
        }
    }

    fn apply_user_update(&self, user: &CoreUser, credentials: HashSet<Arc<str>>) {
        // The user survived the replacement: clear any revocation
        // latch a previous removal set on this state, then cancel
        // only the sessions whose credential is no longer valid.
        // Sessions opened with a still-valid (or the new) credential
        // racing this update are kept.
        let stale = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard.revoked = false;
            let stale_ids = guard
                .sessions
                .iter()
                .filter(|(_, slot)| {
                    slot.credential
                        .as_ref()
                        .is_none_or(|credential| !credentials.contains(&**credential))
                })
                .map(|(session_id, _)| *session_id)
                .collect::<Vec<_>>();
            // A session without a recorded credential (opened by id
            // internally) is only stale when the credential set
            // actually changed; with an unchanged set it is a
            // legitimate live session of a retained user.
            let credentials_changed =
                *self.credentials.read().unwrap_or_else(|e| e.into_inner()) != credentials;
            let mut stale = Vec::new();
            for session_id in stale_ids {
                let credential_known = guard
                    .sessions
                    .get(&session_id)
                    .is_some_and(|slot| slot.credential.is_some());
                if (credentials_changed || credential_known)
                    && let Some(slot) = guard.remove(&session_id)
                {
                    stale.push((session_id, slot));
                }
            }
            self.update_online_counts(&guard);
            // Publish the new credential set while still holding
            // the registry lock: `open_session` revalidates its
            // credential under the same lock, so a registration
            // racing this rotation either lands before the sweep
            // (and is cancelled as stale) or observes the new set
            // (and is rejected). Publishing after unlocking left
            // a window where a pre-rotation authentication could
            // register a session that survived the rotation.
            *self.credentials.write().unwrap_or_else(|e| e.into_inner()) = credentials;
            stale
        };
        self.notify_cancelled(stale);
        self.publish_limits(user.limits());
    }

    /// Publish new limits to every reader: atomic quota mirror
    /// first (a lowered quota starts rejecting chunks
    /// immediately), then the locked copy and limiter rates.
    /// Every limits writer must go through here or the mirror
    /// goes stale.
    fn publish_limits(&self, limits: CoreUserLimits) {
        self.quota_bytes
            .store(encode_quota(limits.quota_bytes), Ordering::Relaxed);
        *self.limits.write().unwrap_or_else(|e| e.into_inner()) = limits;
        self.shared_limiter.set_rate(limits.speed_limit_bps);
        self.upload_limiter.set_rate(limits.upload_limit_bps);
        self.download_limiter.set_rate(limits.download_limit_bps);
        let exhausted = limits
            .quota_bytes
            .is_some_and(|quota| self.total.load(Ordering::Relaxed) >= quota);
        if exhausted {
            if !self.quota_cancel_latched.swap(true, Ordering::Relaxed) {
                // Quota lowered to/below what was already used:
                // cut live sessions now instead of at their
                // next byte (once per transition).
                self.cancel_sessions();
            }
        } else {
            self.quota_cancel_latched.store(false, Ordering::Relaxed);
        }
    }

    fn open_session(
        &self,
        session_id: u64,
        source_ip: Option<IpAddr>,
        credential: Option<Arc<str>>,
    ) -> Result<Arc<SessionControl>> {
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(!guard.revoked, "core user {} has been removed", self.id);
        // Revalidate the credential against the state's current
        // set under the registry lock. Authentication resolves the
        // credential through the core index first; if a rotation
        // lands between that lookup and this registration, the
        // stale sweep in `apply_user_update` has already passed
        // and only this check prevents a session opened with the
        // rotated-out credential from surviving. (Sessions opened
        // by id carry no credential and are internal.)
        if let Some(credential) = &credential {
            ensure!(
                self.credentials
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&**credential),
                "core credential for user {} is no longer valid",
                self.id
            );
        }
        // Limits are read under the registry lock so a quota lowered
        // by a concurrent replacement is honoured by this open
        // instead of admitting a session that dies on its first
        // byte (or lingers idle). No path holds the limits lock
        // while taking the registry lock, so this cannot deadlock.
        let limits = *self.limits.read().unwrap_or_else(|e| e.into_inner());
        // A locally-enforced quota that is already exhausted rejects
        // new sessions outright. (Panel-driven cutoff is user
        // removal, which revokes; see `revoke_sessions`.)
        if let Some(quota) = limits.quota_bytes {
            ensure!(
                self.total.load(Ordering::Relaxed) < quota,
                "traffic quota exceeded for user {}",
                self.id
            );
        }
        if let Some(limit) = limits.max_online_sessions.filter(|limit| *limit > 0) {
            ensure!(
                (guard.sessions.len() as u64) < limit,
                "online session limit exceeded for user {}",
                self.id
            );
        }
        let source_ip = source_ip.map(normalize_device_addr);
        // Fail closed: a device-limited user opened without a
        // source address would silently bypass max_online_ips.
        // Every production path passes the peer address; a
        // missing one is a caller bug, not a free pass.
        ensure!(
            limits.max_online_ips.is_none_or(|limit| limit == 0) || source_ip.is_some(),
            "online IP limit set for user {} but session has no source address",
            self.id
        );
        if let (Some(limit), Some(source_ip)) =
            (limits.max_online_ips.filter(|limit| *limit > 0), source_ip)
            && !self.device_gate_admits(&guard, source_ip, limit)
        {
            if let Some(core) = self.core.upgrade() {
                core.device_limit_events.fetch_add(1, Ordering::Relaxed);
            }
            anyhow::bail!("online IP limit exceeded for user {}", self.id);
        }
        let control = Arc::new(SessionControl::new());
        guard.insert(
            session_id,
            SessionSlot {
                control: control.clone(),
                source_ip,
                credential,
            },
        );
        self.update_online_counts(&guard);
        // Lazy: no event (and no id/IP String clones) when nobody
        // subscribes — session open is a per-packet path for UDP.
        self.events.dispatch(|| CoreEvent::SessionOpened {
            user_id: self.id.clone(),
            session_id,
            source_ip: source_ip.map(|ip| ip.to_string()),
        });
        Ok(control)
    }

    /// Device-limit gate with xbnode semantics: merge local
    /// sessions with fresh (< =60s) panel global state; stale or
    /// missing global state means local-only. An IP already known
    /// locally or globally is always admitted. A new address is
    /// admitted iff the dual-stack paired device count (v4/v6
    /// addresses pair one-to-one, count = max(v4, v6)) with it
    /// stays within the limit — the same rule the panel uses.
    fn device_gate_admits(
        &self,
        registry: &SessionRegistry,
        source_ip: IpAddr,
        limit: u64,
    ) -> bool {
        // Known-IP fast path is O(1) against the registry's
        // incremental ip_counts: session open runs per UDP packet
        // on some paths, and building a merged HashSet of every
        // local + global device under the registry lock for an
        // already-known address was pure overhead. The merged
        // set is never materialized at all now — a genuinely new
        // address only needs the dual-stack counts, computed by
        // walking the distinct local IPs and the (pre-parsed)
        // global set without allocating.
        if registry.ip_counts.contains_key(&source_ip) {
            return true;
        }
        let mut v4 = 0u64;
        let mut v6 = 0u64;
        for ip in registry.ip_counts.keys() {
            match ip {
                IpAddr::V4(_) => v4 += 1,
                IpAddr::V6(_) => v6 += 1,
            }
        }
        if let Some(core) = self.core.upgrade() {
            let global = core
                .global_devices
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let fresh = global
                .updated_at
                .is_some_and(|at| at.elapsed() <= GLOBAL_DEVICES_FRESHNESS);
            if fresh && let Some(ips) = global.users.get(&self.id) {
                if ips.contains(&source_ip) {
                    return true;
                }
                for ip in ips {
                    // Already counted locally: merging must not
                    // double-count one device seen on both.
                    if registry.ip_counts.contains_key(ip) {
                        continue;
                    }
                    match ip {
                        IpAddr::V4(_) => v4 += 1,
                        IpAddr::V6(_) => v6 += 1,
                    }
                }
            }
        }
        // Dual-stack pairing admission: one device's v4+v6 pair
        // counts once (max of the two stack counts), matching the
        // panel's online_count rule and xbnode. The candidate
        // address itself joins its stack's count.
        match source_ip {
            IpAddr::V4(_) => v4 += 1,
            IpAddr::V6(_) => v6 += 1,
        }
        v4.max(v6) <= limit
    }

    fn close_session(&self, session_id: u64) {
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard.remove(&session_id);
        self.update_online_counts(&guard);
        if let Some(slot) = slot {
            self.events.dispatch(|| CoreEvent::SessionClosed {
                user_id: self.id.clone(),
                session_id,
                source_ip: slot.source_ip.map(|ip| ip.to_string()),
            });
        }
    }

    /// Cancel every live session. New sessions may still open
    /// afterwards (this is not a ban); removal uses
    /// `revoke_sessions`.
    fn cancel_sessions(&self) {
        let drained = self.drain_sessions();
        self.notify_cancelled(drained);
    }

    /// Remove every live session from the registry without
    /// notifying yet. Split from `cancel_sessions` so the
    /// delayed quota-cancel can drain while holding the
    /// grace-deadline lock (making claim + drain atomic
    /// against grace registration) and notify after releasing
    /// it.
    fn drain_sessions(&self) -> Vec<(u64, SessionSlot)> {
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let drained = guard.drain();
        self.update_online_counts(&guard);
        drained
    }

    /// Cancel every live session except `keep` (the session whose
    /// chunk just exhausted the quota: that chunk is recorded and
    /// must still be delivered by its relay before teardown).
    fn cancel_sessions_except(&self, keep: u64) {
        let drained = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<u64> = guard
                .sessions
                .keys()
                .copied()
                .filter(|id| *id != keep)
                .collect();
            let drained: Vec<_> = ids
                .iter()
                .filter_map(|id| guard.remove(id).map(|slot| (*id, slot)))
                .collect();
            self.update_online_counts(&guard);
            drained
        };
        self.notify_cancelled(drained);
    }

    /// Cancel every live session AND latch the state revoked, so a
    /// session registration racing the removal is rejected instead
    /// of surviving it. The latch clears if the user is retained by
    /// a later `replace_users` on this same state.
    fn revoke_sessions(&self) {
        let drained = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard.revoked = true;
            let drained = guard.drain();
            self.update_online_counts(&guard);
            drained
        };
        self.notify_cancelled(drained);
    }

    fn notify_cancelled(&self, cancelled: Vec<(u64, SessionSlot)>) {
        for (session_id, slot) in cancelled {
            self.events.dispatch(|| CoreEvent::SessionCancelled {
                user_id: self.id.clone(),
                session_id,
                source_ip: slot.source_ip.map(|ip| ip.to_string()),
            });
            slot.control.cancel();
        }
    }

    fn update_online_counts(&self, registry: &SessionRegistry) {
        self.online
            .store(registry.sessions.len() as u64, Ordering::Relaxed);
        self.online_ips
            .store(registry.ip_counts.len() as u64, Ordering::Relaxed);
    }

    async fn record_traffic(
        self: &Arc<Self>,
        direction: TrafficDirection,
        bytes: usize,
        session_id: u64,
        control: &SessionControl,
    ) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        control.ensure_active()?;
        // Quota pre-check BEFORE the rate-limit wait: an
        // already-exhausted (or straddling) chunk used to sleep
        // out its full limiter wait and consume tokens/debt
        // shared with the user's other sessions, only to be
        // rejected by the quota CAS afterwards — teardown
        // delayed and sibling sessions throttled for a chunk
        // that was never going to be recorded. This is only a
        // pre-check: the CAS reservation below remains the
        // authoritative gate against concurrent chunks, so a
        // chunk that passes here can still be rejected there
        // (bounded token cost, unchanged semantics). A top-up
        // landing during what would have been the wait no
        // longer rescues this chunk; it is rejected against the
        // quota as of record time, like a new session open.
        let quota = decode_quota(self.quota_bytes.load(Ordering::Relaxed));
        if let Some(quota) = quota
            && self
                .total
                .load(Ordering::Relaxed)
                .checked_add(bytes as u64)
                .is_none_or(|next| next > quota)
        {
            anyhow::bail!("traffic quota exceeded for user {}", self.id);
        }
        // xbnode panel speed_limit is ONE bucket shared by both
        // directions; directional limits remain for embedders that
        // configure them explicitly without a shared limit.
        // Selection is by the wait() charge result itself, not an
        // is_enabled pre-check: set_rate landing between check and
        // wait could otherwise skip throttling entirely (shared
        // cancelled + directional imposed) or charge neither.
        // Remember exactly which limiter charged this chunk: any
        // failure after the wait (cancelled / sealed / quota CAS)
        // must refund that same bucket, or the debt keeps
        // throttling the user's other sessions for a chunk that
        // was never forwarded or billed (M-01).
        let charged: Option<&ByteRateLimiter> =
            if self.shared_limiter.wait(bytes as u64, control).await? {
                Some(&self.shared_limiter)
            } else {
                let limiter = match direction {
                    TrafficDirection::Upload => &self.upload_limiter,
                    TrafficDirection::Download => &self.download_limiter,
                };
                if limiter.wait(bytes as u64, control).await? {
                    Some(limiter)
                } else {
                    None
                }
            };
        let refund_charge = |charged: Option<&ByteRateLimiter>| {
            if let Some(limiter) = charged {
                // False only when the limit was cancelled in the
                // meantime, which already forgave the debt.
                let _ = limiter.refund(bytes as u64);
            }
        };
        // Unconditional: a session cancelled while this chunk was
        // in flight must not record or forward it.
        if let Err(error) = control.ensure_active() {
            refund_charge(charged);
            return Err(error);
        }
        // Read side of the accounting lock: parallel with other
        // records, exclusive against a flush sealing this state.
        let accounting_guard = self
            .accounting_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.sealed.load(Ordering::Relaxed) {
            // Final counters already flushed for a removed user:
            // reject so the chunk is neither forwarded nor billed,
            // instead of recording into a drained state.
            refund_charge(charged);
            anyhow::bail!("core session cancelled");
        }
        // Reserve both directions against one counter after the
        // rate-limit wait (the pre-check above only fast-paths
        // the already-exhausted case). Quota comes from the
        // atomic mirror: no
        // limits lock on the per-chunk path. Unlimited users take
        // a plain fetch_add; quota users keep the checked CAS
        // reservation so concurrent chunks cannot overshoot.
        let bytes_u64 = bytes as u64;
        let quota = decode_quota(self.quota_bytes.load(Ordering::Relaxed));
        let total_after = if let Some(quota) = quota {
            // try_update returns the previous total.
            let reserved =
                match self
                    .total
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                        used.checked_add(bytes_u64).filter(|next| *next <= quota)
                    }) {
                    Ok(reserved) => reserved,
                    Err(_) => {
                        refund_charge(charged);
                        anyhow::bail!("traffic quota exceeded for user {}", self.id);
                    }
                };
            reserved + bytes_u64
        } else {
            let previous = self.total.fetch_add(bytes_u64, Ordering::Relaxed);
            if previous > u64::MAX - bytes_u64 {
                // Counter overflow: roll back and reject, matching
                // the checked reservation's behaviour.
                self.total.fetch_sub(bytes_u64, Ordering::Relaxed);
                refund_charge(charged);
                anyhow::bail!("traffic quota exceeded for user {}", self.id);
            }
            previous + bytes_u64
        };
        // Judge exhaustion against the quota as of AFTER the
        // reservation, not the snapshot loaded before it: a panel
        // top-up/renewal landing in between must not get its
        // sessions cancelled by a chunk that merely reached the
        // old quota, and a quota lowered in between must cancel
        // now instead of lingering until the next byte.
        let current_quota = decode_quota(self.quota_bytes.load(Ordering::Relaxed));
        let quota_exhausted = current_quota.is_some_and(|quota| total_after >= quota);
        // Directional counters always advance (snapshot reads
        // them); the opposite direction is only loaded when an
        // event subscriber will actually see it.
        let recorded = match direction {
            TrafficDirection::Upload => {
                self.upload.fetch_add(bytes_u64, Ordering::Relaxed) + bytes_u64
            }
            TrafficDirection::Download => {
                self.download.fetch_add(bytes_u64, Ordering::Relaxed) + bytes_u64
            }
        };
        drop(accounting_guard);
        if self.events.has_traffic_subscribers() {
            let (upload, download) = match direction {
                TrafficDirection::Upload => (recorded, self.download.load(Ordering::Relaxed)),
                TrafficDirection::Download => (self.upload.load(Ordering::Relaxed), recorded),
            };
            self.events.dispatch(|| CoreEvent::TrafficRecorded {
                user_id: self.id.clone(),
                session_id,
                direction,
                bytes: bytes_u64,
                upload_bytes: upload,
                download_bytes: download,
            });
        }
        if quota_exhausted {
            // The quota just ran out: terminate the user's other
            // sessions now, including idle ones. This session is
            // spared for a grace period so the chunk that reached
            // the quota — already recorded — is actually delivered
            // by its relay instead of being dropped by the
            // cancellation racing the write (up to 512 KiB on the
            // splice path). Its next record fails the quota CAS,
            // and the delayed cancel cuts it if it goes idle;
            // a top-up landing inside the grace window spares it.
            // Register the grace deadline BEFORE cancelling the
            // other sessions, and coalesce the delayed cancel:
            // one task per user, deadline extended by later
            // exhausted chunks (full grace from the last chunk),
            // instead of one spawned task per chunk. The task
            // claims and drains under this same lock (below), so
            // a chunk registering here either lands before the
            // claim — the task sees the future deadline and
            // defers — or after the drain, in which case it
            // spawns a fresh task. It can no longer register a
            // fresh grace that the old task then ignores while
            // cancelling immediately.
            let spawn = {
                let mut deadline = self
                    .quota_cancel_deadline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let was_none = deadline.is_none();
                *deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(5));
                was_none
            };
            self.cancel_sessions_except(session_id);
            if spawn {
                let state = self.clone();
                tokio::spawn(async move {
                    loop {
                        let sleep_for = {
                            let mut guard = state
                                .quota_cancel_deadline
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            match *guard {
                                None => return,
                                Some(deadline) => {
                                    let now = std::time::Instant::now();
                                    if deadline > now {
                                        deadline - now
                                    } else {
                                        // Claim + drain atomically
                                        // against grace
                                        // registration: hold the
                                        // deadline lock across the
                                        // drain so an exhausted
                                        // chunk cannot slip a new
                                        // registration between the
                                        // claim and the drain (the
                                        // old clear-then-cancel let
                                        // it spawn a fresh task
                                        // whose grace this cancel
                                        // then ate). Lock order is
                                        // deadline -> sessions; the
                                        // record path never nests
                                        // them the other way (it
                                        // registers, releases, then
                                        // cancels the others).
                                        // Notify after releasing.
                                        *guard = None;
                                        let quota =
                                            decode_quota(state.quota_bytes.load(Ordering::Relaxed));
                                        let drained = if quota.is_some_and(|quota| {
                                            state.total.load(Ordering::Relaxed) >= quota
                                        }) {
                                            // Grace elapsed and still
                                            // exhausted: cancel every
                                            // remaining session (the
                                            // spared keeper included).
                                            state.drain_sessions()
                                        } else {
                                            Vec::new()
                                        };
                                        drop(guard);
                                        state.notify_cancelled(drained);
                                        return;
                                    }
                                }
                            }
                        };
                        tokio::time::sleep(sleep_for).await;
                    }
                });
            }
        }
        Ok(())
    }

    async fn throttle_traffic(
        self: &Arc<Self>,
        direction: TrafficDirection,
        bytes: usize,
        control: &SessionControl,
    ) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        control.ensure_active()?;
        // Same shared-then-directional selection as record_traffic.
        if !self.shared_limiter.wait(bytes as u64, control).await? {
            let limiter = match direction {
                TrafficDirection::Upload => &self.upload_limiter,
                TrafficDirection::Download => &self.download_limiter,
            };
            let _ = limiter.wait(bytes as u64, control).await?;
        }
        control.ensure_active()
    }

    fn unrecord_traffic(&self, direction: TrafficDirection, bytes: usize) {
        let bytes = bytes as u64;
        // Clamp at the reported watermark (see field docs): the
        // refundable part is only what no flush has seen yet.
        // Total is refunded by the same actual amount so quota
        // accounting stays consistent with billed bytes.
        let refunded = {
            let _guard = self
                .accounting_lock
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (counter, reported) = match direction {
                TrafficDirection::Upload => (&self.upload, &self.reported_upload),
                TrafficDirection::Download => (&self.download, &self.reported_download),
            };
            let floor = reported.load(Ordering::Relaxed);
            let mut refunded = 0u64;
            let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                let next = used.saturating_sub(bytes).max(floor.min(used));
                refunded = used - next;
                Some(next)
            });
            if refunded > 0 {
                let _ = self
                    .total
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                        Some(used.saturating_sub(refunded))
                    });
            }
            refunded
        };
        // Refund the rate limiter too: the chunk waited for
        // tokens but was never delivered, so keeping the debt
        // throttles the user's next chunk for nothing. Same
        // limiter selection as record_traffic: refund() reports
        // under its bucket lock whether it took the refund, so a
        // set_rate racing the selection cannot silently drop it.
        // (A panel flip between shared and directional limits
        // between record and refund can still refund the other
        // bucket, bounded by this chunk; threading a charge
        // handle through every relay would be needed to close
        // that, and panel limits are shared-only.)
        if refunded > 0 && !self.shared_limiter.refund(refunded) {
            let limiter = match direction {
                TrafficDirection::Upload => &self.upload_limiter,
                TrafficDirection::Download => &self.download_limiter,
            };
            limiter.refund(refunded);
        }
    }

    fn snapshot(&self, for_flush: bool, retired: bool) -> TrafficSnapshot {
        // For a flush, read + watermark under the accounting lock
        // so a concurrent refund either lands before the read
        // (snapshot shows the refunded value) or after the
        // watermark store (refund clamps at it). Non-flush
        // snapshots must not move the watermark: alive/metrics
        // readers do not bill, and blocking refunds for them
        // would reintroduce over-billing undelivered bytes.
        let (upload, download) = if for_flush {
            let _guard = self
                .accounting_lock
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if retired {
                self.sealed.store(true, Ordering::Relaxed);
            }
            let upload = self.upload.load(Ordering::Relaxed);
            let download = self.download.load(Ordering::Relaxed);
            self.reported_upload.store(upload, Ordering::Relaxed);
            self.reported_download.store(download, Ordering::Relaxed);
            (upload, download)
        } else {
            (
                self.upload.load(Ordering::Relaxed),
                self.download.load(Ordering::Relaxed),
            )
        };
        let limits = *self.limits.read().unwrap_or_else(|e| e.into_inner());
        let online_ip_list = self.online_ip_list();
        TrafficSnapshot {
            user_id: self.id.clone(),
            retired,
            generation: self.generation,
            upload_bytes: upload,
            download_bytes: download,
            online_sessions: self.online.load(Ordering::Relaxed),
            online_ips: self.online_ips.load(Ordering::Relaxed),
            online_ip_list,
            quota_bytes: limits.quota_bytes,
            quota_remaining_bytes: limits
                .quota_bytes
                .map(|quota| quota.saturating_sub(self.total.load(Ordering::Relaxed))),
            max_online_sessions: limits.max_online_sessions,
            max_online_ips: limits.max_online_ips,
        }
    }

    fn online_ip_list(&self) -> Vec<String> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut ips = guard
            .sessions
            .values()
            .filter_map(|slot| slot.source_ip)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        // Numeric order (v4 before v6), not lexicographic.
        ips.sort_by_key(|ip| match ip {
            IpAddr::V4(v4) => (0u8, u128::from(u32::from(*v4))),
            IpAddr::V6(v6) => (1u8, u128::from(*v6)),
        });
        ips.into_iter().map(|ip| ip.to_string()).collect()
    }
}

impl SessionControl {
    fn new() -> Self {
        Self {
            abort: TaskAbort::new(),
        }
    }

    fn cancel(&self) {
        self.abort.trigger();
    }

    fn is_cancelled(&self) -> bool {
        self.abort.is_triggered()
    }

    async fn cancelled(&self) {
        self.abort.cancelled().await;
    }

    fn ensure_active(&self) -> Result<()> {
        ensure!(!self.is_cancelled(), "core session cancelled");
        Ok(())
    }
}

impl std::fmt::Debug for SessionControl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionControl")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Canonical device identity for counting/reporting (xbnode
/// `NormalizeDeviceIP`): IPv4 unchanged, IPv4-mapped IPv6 folded to
/// IPv4, other IPv6 collapsed to its /64 network address so privacy
/// extension address rotation counts as one device.
pub fn normalize_device_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_string()
        }
    }
}

/// String form of [`normalize_device_ip`]; unparseable input is
/// returned trimmed but otherwise unchanged so callers never lose
/// the original value.
pub fn normalize_device_ip_str(value: &str) -> String {
    let trimmed = value.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => normalize_device_ip(ip),
        Err(_) => trimmed.to_string(),
    }
}

/// Address form of [`normalize_device_ip`] (no String alloc).
fn normalize_device_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
    }
}

#[cfg(test)]
mod tests;
