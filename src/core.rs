use crate::task_abort::TaskAbort;
use anyhow::{Result, ensure};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::mpsc;

pub use crate::relay::{relay_bidirectional_counted, relay_split_counted};

mod events;
mod limiter;

use events::CoreEventBus;
use limiter::ByteRateLimiter;

#[derive(Clone, Debug, Eq, PartialEq)]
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

#[derive(Clone, Debug)]
pub struct ProxyCore {
    inner: Arc<CoreInner>,
}

#[derive(Debug)]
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

#[derive(Debug, Default)]
struct GlobalDevices {
    users: HashMap<String, HashSet<String>>,
    updated_at: Option<std::time::Instant>,
}

/// How long panel global device state stays authoritative for the
/// device-limit gate before falling back to local-only counting.
pub const GLOBAL_DEVICES_FRESHNESS: std::time::Duration = std::time::Duration::from_secs(60);

/// Precomputed UUID bytes -> credential map for VLESS.
pub(crate) type UuidCredentials = Arc<HashMap<[u8; 16], Arc<str>>>;
/// Precomputed Trojan SHA224 hex -> credential map.
pub(crate) type TrojanCredentials = Arc<HashMap<[u8; 56], Arc<str>>>;

#[derive(Debug)]
struct CredentialIndex {
    /// Credential (interned, so a session can hold it as an Arc
    /// clone instead of a fresh String allocation per connection
    /// — and per UDP packet on the Shadowsocks path) -> user id.
    users: HashMap<Arc<str>, String>,
    password_hashes: HashMap<[u8; 32], String>,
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
    /// `uuid_snapshot` carries the parse error instead of a
    /// table when any credential is not a UUID, so VLESS keeps
    /// failing closed exactly as before.
    uuid_snapshot: Result<UuidCredentials, Arc<str>>,
    trojan_snapshot: TrojanCredentials,
}

impl Default for CredentialIndex {
    fn default() -> Self {
        Self {
            users: HashMap::new(),
            password_hashes: HashMap::new(),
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
        let mut uuid_error = None;
        let mut trojan = HashMap::with_capacity(self.users.len());
        for credential in self.users.keys() {
            match crate::protocol::parse_uuid(credential) {
                Ok(uuid) => {
                    uuids.insert(uuid, credential.clone());
                }
                Err(error) => {
                    if uuid_error.is_none() {
                        uuid_error = Some(Arc::from(format!("{error:#}")));
                    }
                }
            }
            trojan.insert(
                crate::protocol::trojan_auth_hex(credential),
                credential.clone(),
            );
        }
        self.uuid_snapshot = match uuid_error {
            Some(error) => Err(error),
            None => Ok(Arc::new(uuids)),
        };
        self.trojan_snapshot = Arc::new(trojan);
    }
}

#[derive(Debug)]
struct UserState {
    id: String,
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
    /// the watermark store and the clamp cannot interleave;
    /// recording itself stays lock-free.
    reported_upload: AtomicU64,
    reported_download: AtomicU64,
    accounting_lock: Mutex<()>,
    online: AtomicU64,
    online_ips: AtomicU64,
    limits: RwLock<CoreUserLimits>,
    /// Atomic mirror of `limits.quota_bytes` for the per-chunk
    /// accounting hot path: taking the limits RwLock twice per
    /// relay chunk contended every session of the user on one
    /// cache line. `u64::MAX` means unlimited (a quota of exactly
    /// u64::MAX is indistinguishable and equally unreachable).
    /// One atomic, one load: a chunk racing a hot update is
    /// charged under either the old or the new quota; at most one
    /// in-flight chunk per session can overshoot a just-lowered
    /// quota. (A separate
    /// present-flag would race: flag read before removal, value
    /// read after it was zeroed.)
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
    revoked: bool,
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
}

struct SessionControl {
    abort: TaskAbort,
}

#[derive(Clone, Debug)]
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

impl Default for CoreInner {
    fn default() -> Self {
        Self {
            users: RwLock::new(HashMap::new()),
            credentials: RwLock::new(CredentialIndex::default()),
            session_seq: AtomicU64::new(0),
            events: Arc::new(CoreEventBus::default()),
            server_router: RwLock::new(None),
            global_devices: RwLock::new(GlobalDevices::default()),
            retired: Mutex::new(Vec::new()),
            device_limit_events: AtomicU64::new(0),
            replace_lock: Mutex::new(()),
        }
    }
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
        if !password.is_empty() && seen.insert(password.to_string()) {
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
            if credential.is_empty() || !seen.insert(credential.to_string()) {
                continue;
            }
            let mut entry = CoreUser::password(credential, credential);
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
            .expect("core replace lock poisoned");
        let mut credentials = HashSet::new();
        let mut users_by_id: HashMap<String, CoreUser> = HashMap::new();
        let mut credentials_by_id = HashMap::<String, HashSet<Arc<str>>>::new();
        let mut credential_map = HashMap::new();
        let mut password_hashes = HashMap::new();
        let mut event_user_ids = Vec::new();
        for user in users {
            ensure!(!user.id.trim().is_empty(), "core user id is empty");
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
            password_hashes.insert(
                crate::protocol::password_hash(&user.credential),
                user.credential.clone(),
            );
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
            .expect("core users lock poisoned")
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
        *self.inner.users.write().expect("core users lock poisoned") = user_map;
        *self
            .inner
            .credentials
            .write()
            .expect("core credentials lock poisoned") = {
            let mut index = CredentialIndex {
                users: credential_map,
                password_hashes,
                ..CredentialIndex::default()
            };
            index.refresh_snapshot();
            index
        };
        for (state, user, credentials) in retained_updates {
            state.apply_user_update(&user, credentials);
        }
        for state in &removed_states {
            state.revoke_sessions();
        }
        if !removed_states.is_empty() {
            self.inner
                .retired
                .lock()
                .expect("core retired lock poisoned")
                .extend(removed_states);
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
        let credential = credential.trim();
        let (credential, user_id) = self
            .inner
            .credentials
            .read()
            .expect("core credentials lock poisoned")
            .users
            .get_key_value(credential)
            .map(|(credential, user_id)| (credential.clone(), user_id.clone()))
            .ok_or_else(|| anyhow::anyhow!("core authentication failed"))?;
        self.open_session_with_credential(&user_id, source, Some(credential))
            .await
    }

    pub(crate) fn validate_password_hash(&self, hash: &[u8; 32]) -> Result<()> {
        ensure!(
            self.inner
                .credentials
                .read()
                .expect("core credentials lock poisoned")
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
            .expect("core credentials lock poisoned")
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
            .expect("core credentials lock poisoned")
            .snapshot
            .clone()
    }

    /// Precomputed VLESS UUID table (Arc clone; safe per
    /// connection). Err when any live credential is not a UUID.
    pub(crate) fn uuid_credentials(&self) -> Result<UuidCredentials> {
        self.inner
            .credentials
            .read()
            .expect("core credentials lock poisoned")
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
            .expect("core credentials lock poisoned")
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
            .expect("core users lock poisoned")
            .get(user_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("core user not found: {user_id}"))?;
        // Relaxed: uniqueness comes from the RMW itself; no
        // ordering with other data is required.
        let session_id = self.inner.session_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let control = user.open_session(session_id, source.map(|addr| addr.ip()), credential)?;
        Ok(CoreSession {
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
            .expect("core users lock poisoned")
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
            .expect("core replace lock poisoned");
        let remove: HashSet<&str> = user_ids.iter().map(String::as_str).collect();
        let removed = {
            let mut users = self.inner.users.write().expect("core users lock poisoned");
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
                .expect("core credentials lock poisoned");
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
        self.inner
            .retired
            .lock()
            .expect("core retired lock poisoned")
            .extend(removed);
        count
    }

    pub fn cancel_all_sessions(&self) {
        let users = self
            .inner
            .users
            .read()
            .expect("core users lock poisoned")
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
            .expect("core users lock poisoned")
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
            .expect("core users lock poisoned")
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let retired = {
            let mut guard = self
                .inner
                .retired
                .lock()
                .expect("core retired lock poisoned");
            if take_retired {
                std::mem::take(&mut *guard)
            } else {
                guard.clone()
            }
        };
        let mut snapshots = Vec::with_capacity(users.len() + retired.len());
        for user in retired.iter().chain(users.iter()) {
            snapshots.push(user.snapshot(take_retired));
        }
        snapshots.sort_by(|left, right| left.user_id.cmp(&right.user_id));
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
        let normalized = users
            .into_iter()
            .map(|(uid, ips)| {
                (
                    uid,
                    ips.iter().map(|ip| normalize_device_ip_str(ip)).collect(),
                )
            })
            .collect();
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

    /// Event subscribers evicted so far for falling behind.
    pub fn evicted_event_subscribers(&self) -> u64 {
        self.inner.events.evicted()
    }
}

impl CoreSession {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    /// Client source address captured at authentication, when known.
    pub fn source(&self) -> Option<SocketAddr> {
        self.inner.as_ref().and_then(|inner| inner.source)
    }

    /// The node instance's server router, when one is attached.
    pub fn server_router(&self) -> Option<Arc<crate::server_routing::ServerRouter>> {
        let core = self.inner.as_ref()?.core.upgrade()?;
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
        Self {
            id: user.id.clone(),
            credentials: RwLock::new(credentials),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            total: AtomicU64::new(0),
            reported_upload: AtomicU64::new(0),
            reported_download: AtomicU64::new(0),
            accounting_lock: Mutex::new(()),
            online: AtomicU64::new(0),
            online_ips: AtomicU64::new(0),
            limits: RwLock::new(user.limits()),
            quota_bytes: AtomicU64::new(user.quota_bytes.unwrap_or(u64::MAX)),
            shared_limiter: ByteRateLimiter::new(user.speed_limit_bps),
            upload_limiter: ByteRateLimiter::new(user.upload_limit_bps),
            download_limiter: ByteRateLimiter::new(user.download_limit_bps),
            sessions: Mutex::new(SessionRegistry::default()),
            events,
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
            let mut guard = self.sessions.lock().expect("core sessions lock poisoned");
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
            let credentials_changed = *self
                .credentials
                .read()
                .expect("core credentials lock poisoned")
                != credentials;
            let mut stale = Vec::new();
            for session_id in stale_ids {
                let credential_known = guard
                    .sessions
                    .get(&session_id)
                    .is_some_and(|slot| slot.credential.is_some());
                if (credentials_changed || credential_known)
                    && let Some(slot) = guard.sessions.remove(&session_id)
                {
                    stale.push((session_id, slot));
                }
            }
            self.update_online_counts(&guard.sessions);
            // Publish the new credential set while still holding
            // the registry lock: `open_session` revalidates its
            // credential under the same lock, so a registration
            // racing this rotation either lands before the sweep
            // (and is cancelled as stale) or observes the new set
            // (and is rejected). Publishing after unlocking left
            // a window where a pre-rotation authentication could
            // register a session that survived the rotation.
            *self
                .credentials
                .write()
                .expect("core credentials lock poisoned") = credentials;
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
            .store(limits.quota_bytes.unwrap_or(u64::MAX), Ordering::Relaxed);
        *self.limits.write().expect("core limits lock poisoned") = limits;
        self.shared_limiter.set_rate(limits.speed_limit_bps);
        self.upload_limiter.set_rate(limits.upload_limit_bps);
        self.download_limiter.set_rate(limits.download_limit_bps);
        if let Some(quota) = limits.quota_bytes
            && self.total.load(Ordering::Relaxed) >= quota
        {
            // Quota lowered to/below what was already used: cut
            // live sessions now instead of at their next byte.
            self.cancel_sessions();
        }
    }

    fn open_session(
        &self,
        session_id: u64,
        source_ip: Option<IpAddr>,
        credential: Option<Arc<str>>,
    ) -> Result<Arc<SessionControl>> {
        let mut guard = self.sessions.lock().expect("core sessions lock poisoned");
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
                    .expect("core credentials lock poisoned")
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
        let limits = *self.limits.read().expect("core limits lock poisoned");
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
        if let (Some(limit), Some(source_ip)) =
            (limits.max_online_ips.filter(|limit| *limit > 0), source_ip)
            && !self.device_gate_admits(&guard.sessions, source_ip, limit)
        {
            if let Some(core) = self.core.upgrade() {
                core.device_limit_events.fetch_add(1, Ordering::Relaxed);
            }
            anyhow::bail!("online IP limit exceeded for user {}", self.id);
        }
        let control = Arc::new(SessionControl::new());
        guard.sessions.insert(
            session_id,
            SessionSlot {
                control: control.clone(),
                source_ip,
                credential,
            },
        );
        self.update_online_counts(&guard.sessions);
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
        sessions: &HashMap<u64, SessionSlot>,
        source_ip: IpAddr,
        limit: u64,
    ) -> bool {
        // Only reached when an IP limit is configured, so the
        // String form (needed to merge panel global state) is
        // built here, not on every session open.
        let source_ip = source_ip.to_string();
        let source_ip = source_ip.as_str();
        let local: HashSet<String> = sessions
            .values()
            .filter_map(|slot| slot.source_ip.map(|ip| ip.to_string()))
            .collect();
        if local.contains(source_ip) {
            return true;
        }
        let global_ips: HashSet<String> = match self.core.upgrade() {
            Some(core) => {
                let global = core
                    .global_devices
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let fresh = global
                    .updated_at
                    .is_some_and(|at| at.elapsed() <= GLOBAL_DEVICES_FRESHNESS);
                if fresh {
                    global.users.get(&self.id).cloned().unwrap_or_default()
                } else {
                    HashSet::new()
                }
            }
            None => HashSet::new(),
        };
        if global_ips.contains(source_ip) {
            return true;
        }
        let mut merged: HashSet<&str> = local.iter().map(String::as_str).collect();
        merged.extend(global_ips.iter().map(String::as_str));
        // Dual-stack pairing admission: one device's v4+v6 pair
        // counts once (max of the two stack counts), matching the
        // panel's online_count rule and xbnode. Replaces
        // lexicographic selection, which rejected a dual-stack
        // device's second stack at the limit.
        merged.insert(source_ip);
        dual_stack_device_count(merged.iter().copied()) <= limit
    }

    fn close_session(&self, session_id: u64) {
        let mut guard = self.sessions.lock().expect("core sessions lock poisoned");
        let slot = guard.sessions.remove(&session_id);
        self.update_online_counts(&guard.sessions);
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
        let drained = {
            let mut guard = self.sessions.lock().expect("core sessions lock poisoned");
            let drained = guard.sessions.drain().collect::<Vec<_>>();
            self.update_online_counts(&guard.sessions);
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
            let mut guard = self.sessions.lock().expect("core sessions lock poisoned");
            guard.revoked = true;
            let drained = guard.sessions.drain().collect::<Vec<_>>();
            self.update_online_counts(&guard.sessions);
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

    fn update_online_counts(&self, sessions: &HashMap<u64, SessionSlot>) {
        self.online.store(sessions.len() as u64, Ordering::Relaxed);
        // Distinct device count. This runs on every session
        // open/close (per UDP packet for Shadowsocks), so the
        // common small-session case counts in place with no
        // HashSet allocation; only large registries pay for one.
        let distinct = if sessions.len() <= 32 {
            let mut seen = [None::<IpAddr>; 32];
            let mut count = 0usize;
            for slot in sessions.values() {
                if let Some(ip) = slot.source_ip
                    && !seen[..count].contains(&Some(ip))
                {
                    seen[count] = Some(ip);
                    count += 1;
                }
            }
            count
        } else {
            sessions
                .values()
                .filter_map(|slot| slot.source_ip)
                .collect::<HashSet<_>>()
                .len()
        };
        self.online_ips.store(distinct as u64, Ordering::Relaxed);
    }

    async fn record_traffic(
        &self,
        direction: TrafficDirection,
        bytes: usize,
        session_id: u64,
        control: &SessionControl,
    ) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        control.ensure_active()?;
        // xbnode panel speed_limit is ONE bucket shared by both
        // directions; directional limits remain for embedders that
        // configure them explicitly without a shared limit. The
        // limiter rates are atomics, so selection needs no lock.
        let limiter = if self.shared_limiter.is_enabled() {
            &self.shared_limiter
        } else {
            match direction {
                TrafficDirection::Upload => &self.upload_limiter,
                TrafficDirection::Download => &self.download_limiter,
            }
        };
        if limiter.is_enabled() {
            limiter.wait(bytes as u64, control).await?;
        }
        // Unconditional: a session cancelled while this chunk was
        // in flight must not record or forward it.
        control.ensure_active()?;
        // Reserve both directions against one counter after the
        // rate-limit wait. Quota comes from the atomic mirror: no
        // limits lock on the per-chunk path. Unlimited users take
        // a plain fetch_add; quota users keep the checked CAS
        // reservation so concurrent chunks cannot overshoot.
        let bytes_u64 = bytes as u64;
        let quota = self.quota_bytes.load(Ordering::Relaxed);
        let total_after = if quota != u64::MAX {
            // try_update returns the previous total.
            let reserved = self
                .total
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(bytes_u64).filter(|next| *next <= quota)
                })
                .map_err(|_| anyhow::anyhow!("traffic quota exceeded for user {}", self.id))?;
            reserved + bytes_u64
        } else {
            let previous = self.total.fetch_add(bytes_u64, Ordering::Relaxed);
            if previous > u64::MAX - bytes_u64 {
                // Counter overflow: roll back and reject, matching
                // the checked reservation's behaviour.
                self.total.fetch_sub(bytes_u64, Ordering::Relaxed);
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
        let current_quota = self.quota_bytes.load(Ordering::Relaxed);
        let quota_exhausted = current_quota != u64::MAX && total_after >= current_quota;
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
        if self.events.has_subscribers() {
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
            // The quota just ran out: terminate every session of
            // this user now, including idle ones that would
            // otherwise linger until their next byte. The byte
            // chunk that reached the quota was already forwarded
            // by the caller after this record; the cancellation
            // tears the relay down right behind it.
            self.cancel_sessions();
        }
        Ok(())
    }

    fn unrecord_traffic(&self, direction: TrafficDirection, bytes: usize) {
        let bytes = bytes as u64;
        // Clamp at the reported watermark (see field docs): the
        // refundable part is only what no flush has seen yet.
        // Total is refunded by the same actual amount so quota
        // accounting stays consistent with billed bytes.
        let _guard = self
            .accounting_lock
            .lock()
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
    }

    fn snapshot(&self, for_flush: bool) -> TrafficSnapshot {
        // For a flush, read + watermark under the accounting lock
        // so a concurrent refund either lands before the read
        // (snapshot shows the refunded value) or after the
        // watermark store (refund clamps at it). Non-flush
        // snapshots must not move the watermark: alive/metrics
        // readers do not bill, and blocking refunds for them
        // would reintroduce over-billing undelivered bytes.
        let _guard = for_flush.then(|| {
            self.accounting_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        });
        let upload = self.upload.load(Ordering::Relaxed);
        let download = self.download.load(Ordering::Relaxed);
        if for_flush {
            self.reported_upload.store(upload, Ordering::Relaxed);
            self.reported_download.store(download, Ordering::Relaxed);
        }
        let limits = *self.limits.read().expect("core limits lock poisoned");
        let online_ip_list = self.online_ip_list();
        TrafficSnapshot {
            user_id: self.id.clone(),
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
        let guard = self.sessions.lock().expect("core sessions lock poisoned");
        let mut ips = guard
            .sessions
            .values()
            .filter_map(|slot| slot.source_ip.map(|ip| ip.to_string()))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        ips.sort();
        ips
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

/// Dual-stack paired device count over canonical device IPs
/// (IPv6 entries contain `:` and are /64 networks): v4 and v6
/// addresses pair one-to-one, so the count is `max(v4, v6)`. Never
/// below the larger single-stack count, so single-stack sharing is
/// unaffected. Identical rule in the panel and xbnode.
fn dual_stack_device_count<'a>(canonical_ips: impl IntoIterator<Item = &'a str>) -> u64 {
    let mut v4 = 0u64;
    let mut v6 = 0u64;
    for ip in canonical_ips {
        if ip.contains(':') {
            v6 = v6.saturating_add(1);
        } else {
            v4 = v4.saturating_add(1);
        }
    }
    v4.max(v6)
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
