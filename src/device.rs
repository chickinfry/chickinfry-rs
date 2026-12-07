use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    ClientError, LogoutSession, MemoryStore, Persist, SessionCredentials, read_credentials,
    validate_origin,
};

#[path = "device/files.rs"]
mod files;

const VERSION: u32 = 1;
const MAX_BYTES: usize = 8 * 1024;
const MAX_READ_BYTES: usize = 2 * 1024 * 1024;
const MAX_FILE_BYTES: usize = MAX_BYTES + MAX_READ_BYTES;
const MAX_ATTEMPTS: usize = 3;
// Failed logout must remain blocked even after every client for this store is dropped.
static LOGOUT_BLOCKS: Mutex<BTreeMap<String, BTreeSet<LogoutRoot>>> = Mutex::new(BTreeMap::new());

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum LogoutRoot {
    Verified(files::DirectoryIdentity),
    Unverified(PathBuf),
}

pub(crate) fn error(code: &str) -> ClientError {
    ClientError::local(format!("device_storage_{code}"))
}

pub(crate) fn validate_path(path: &Path) -> Result<(), ClientError> {
    if path.as_os_str().as_encoded_bytes().contains(&0) || !path.is_absolute() {
        return Err(error("unavailable"));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub app: String,
    pub origin: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub environment: String,
}

impl Scope {
    pub(crate) fn bytes(&self) -> Result<Vec<u8>, ClientError> {
        if self.app.is_empty()
            || self.project.is_empty()
            || self.app.len() + self.project.len() + self.origin.len() + self.environment.len()
                > MAX_BYTES
            || [&self.app, &self.project, &self.environment]
                .into_iter()
                .any(|part| part.trim() != part || part.chars().any(char::is_control))
            || validate_origin(&self.origin)? != self.origin
        {
            return Err(error("corrupt"));
        }
        serde_json::to_vec(self).map_err(|_| error("corrupt"))
    }

    pub(crate) fn path(&self, persist: Option<&Persist>) -> Result<Option<PathBuf>, ClientError> {
        match persist {
            Some(Persist::Disabled) => Ok(None),
            Some(Persist::Dir(path)) => {
                validate_path(path)?;
                Ok(Some(path.clone()))
            }
            None => {
                let base = files::state_home()?;
                let app = hex::encode(Sha256::digest(self.app.as_bytes()));
                #[cfg(target_os = "macos")]
                let path = base.join(app);
                #[cfg(not(target_os = "macos"))]
                let path = base.join("chickinfry").join(app);
                validate_path(&path)?;
                Ok(Some(path))
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Key {
    pub owner: String,
    pub kind: String,
}

pub(super) fn session_key() -> Key {
    Key {
        owner: "active".into(),
        kind: "session".into(),
    }
}

#[derive(Serialize, Deserialize)]
struct SignupAttempt {
    started: i64,
    email: String,
}

#[derive(Clone, Default)]
pub(crate) struct Snapshot {
    pub generation: u64,
    pub(super) signup_epoch: u64,
    pub(super) signup_pending: BTreeMap<u64, i64>,
    pub records: BTreeMap<Key, Vec<u8>>,
    pub refreshing: BTreeSet<Key>,
    pub(super) login_pending: bool,
    pub(super) login_attempt: Option<u64>,
    pub(super) reads: BTreeMap<String, ReadEntry>,
    pub(super) observed_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadEntry {
    pub stored_at: String,
    pub output: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    scope: Scope,
    generation: u64,
    #[serde(default)]
    signup_epoch: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    signup_pending: BTreeMap<u64, i64>,
    records: Vec<(Key, String)>,
    refreshing: BTreeSet<Key>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    login_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login_attempt: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reads: BTreeMap<String, ReadEntry>,
    #[serde(default, skip_serializing_if = "is_zero")]
    observed_at: i64,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

impl Snapshot {
    pub(super) fn credentials(&self) -> Result<SessionCredentials, ClientError> {
        if self.login_pending {
            return Ok(SessionCredentials::empty());
        }
        self.stored_credentials()
    }

    pub(super) fn stored_credentials(&self) -> Result<SessionCredentials, ClientError> {
        match self.records.get(&session_key()) {
            None => Ok(SessionCredentials::empty()),
            Some(record) => {
                let value = serde_json::from_slice(record).map_err(|_| error("corrupt"))?;
                read_credentials(&value, "device_storage_corrupt")
            }
        }
    }

    fn encode(&self, scope: &Scope) -> Result<Vec<u8>, ClientError> {
        use base64::Engine;
        if self
            .records
            .keys()
            .filter(|key| key.kind == "attempt")
            .count()
            > MAX_ATTEMPTS
            || self.records.values().any(|value| value.len() > MAX_BYTES)
        {
            return Err(error("full"));
        }
        if self.records.keys().any(|key| {
            key.owner.is_empty()
                || key.owner.len() > 64
                || !key.owner.is_ascii()
                || !matches!(key.kind.as_str(), "session" | "attempt")
        }) || self
            .refreshing
            .iter()
            .any(|key| key.kind != "session" || !self.records.contains_key(key))
            || self
                .login_attempt
                .is_some_and(|attempt| !self.login_pending || attempt > self.generation)
        {
            return Err(error("corrupt"));
        }
        let envelope = Envelope {
            version: VERSION,
            scope: scope.clone(),
            generation: self.generation,
            signup_epoch: self.signup_epoch,
            signup_pending: self.signup_pending.clone(),
            records: self
                .records
                .iter()
                .map(|(key, value)| {
                    (
                        key.clone(),
                        base64::engine::general_purpose::STANDARD.encode(value),
                    )
                })
                .collect(),
            refreshing: self.refreshing.clone(),
            login_pending: self.login_pending,
            login_attempt: self.login_attempt,
            reads: BTreeMap::new(),
            observed_at: self.observed_at,
        };
        let base = serde_json::to_vec(&envelope).map_err(|_| error("corrupt"))?;
        if base.len() > MAX_BYTES {
            return Err(error("full"));
        }
        if self.reads.is_empty() {
            return Ok(base);
        }
        let envelope = Envelope {
            reads: self.reads.clone(),
            ..envelope
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| error("corrupt"))?;
        if bytes.len() - base.len() > MAX_READ_BYTES {
            return Err(error("full"));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8], scope: &Scope, generation: u64) -> Result<Self, ClientError> {
        use base64::Engine;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(error("corrupt"));
        }
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| error("corrupt"))?;
        if envelope.version > VERSION {
            return Err(error("version_unsupported"));
        }
        if generation == 0
            || envelope.version != VERSION
            || envelope.scope != *scope
            || envelope.generation != generation
        {
            return Err(error("corrupt"));
        }
        let count = envelope.records.len();
        let records = envelope
            .records
            .into_iter()
            .map(|(key, value)| {
                base64::engine::general_purpose::STANDARD
                    .decode(value)
                    .map(|value| (key, value))
                    .map_err(|_| error("corrupt"))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        if records.len() != count {
            return Err(error("corrupt"));
        }
        let snapshot = Self {
            generation,
            signup_epoch: envelope.signup_epoch,
            signup_pending: envelope.signup_pending,
            records,
            refreshing: envelope.refreshing,
            login_pending: envelope.login_pending,
            login_attempt: envelope.login_attempt,
            reads: envelope.reads,
            observed_at: envelope.observed_at,
        };
        snapshot.encode(scope).map_err(|_| error("corrupt"))?;
        Ok(snapshot)
    }
}

struct Lock(File);

impl Lock {
    fn logout_pending(&self) -> Result<bool, ClientError> {
        Ok(self.0.metadata().map_err(files::io_error)?.len() != 0)
    }

    fn set_logout_pending(&self, pending: bool) -> Result<(), ClientError> {
        // The existing lock file can be updated when the directory forbids replacement.
        self.0
            .set_len(u64::from(pending))
            .map_err(files::io_error)?;
        self.0.sync_all().map_err(files::io_error)
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Inherited descriptors must not extend a completed transaction's lock.
        let _ = self.0.unlock();
    }
}

pub(super) struct SignupTicket {
    epoch: u64,
    marker: u64,
    started: i64,
}

#[derive(Default)]
struct SignupMemory {
    epoch: u64,
    attempts: BTreeMap<Key, Vec<u8>>,
    completed: BTreeMap<u64, String>,
}

pub(crate) struct Device {
    root: PathBuf,
    identity: Option<files::DirectoryIdentity>,
    pub(super) scope: Scope,
    name: String,
    pub(super) refreshes: super::RefreshFlights,
    memory: Mutex<Option<(u64, Arc<MemoryStore>)>>,
    signup_memory: Mutex<SignupMemory>,
}

impl Device {
    pub(crate) fn open(root: &Path, scope: Scope) -> Result<Self, ClientError> {
        let mut device = Self::new(root, scope)?;
        device.initialize_directory()?;
        let lock = device.lock()?;
        if !device.logout_blocked()? && !device.logout_pending(&lock)? {
            device.load()?;
        }
        Ok(device)
    }

    pub(super) fn open_for_logout(root: &Path, scope: Scope) -> Result<Self, ClientError> {
        let mut device = Self::new(root, scope)?;
        if let Err(failure) = device.initialize_directory() {
            // A storage access failure can still leave its directory identifiable.
            device.identity = files::existing_directory_identity(root).ok();
            device.block_logout()?;
            return Err(failure);
        }
        Ok(device)
    }

    fn new(root: &Path, scope: Scope) -> Result<Self, ClientError> {
        validate_path(root)?;
        let name = hex::encode(Sha256::digest(scope.bytes()?));
        Ok(Self {
            root: root.into(),
            identity: None,
            scope,
            name,
            refreshes: super::RefreshFlights::default(),
            memory: Mutex::new(None),
            signup_memory: Mutex::default(),
        })
    }

    fn initialize_directory(&mut self) -> Result<(), ClientError> {
        files::directory(&self.root)?;
        self.identity = Some(files::directory_identity(&self.root)?);
        Ok(())
    }

    fn path(&self, suffix: &str) -> PathBuf {
        self.root.join(format!("{}.{suffix}", self.name))
    }

    fn lock(&self) -> Result<Lock, ClientError> {
        files::check_directory(&self.root)?;
        if self.identity != Some(files::directory_identity(&self.root)?) {
            return Err(error("unavailable"));
        }
        let lock = files::open(&self.path("lock"), true)?.ok_or_else(|| error("unavailable"))?;
        lock.try_lock().map_err(|_| error("unavailable"))?;
        let lock = Lock(lock);
        files::check_file(&self.path("lock"))?;
        if std::fs::symlink_metadata(self.path("tmp")).is_ok() {
            files::check_file(&self.path("tmp"))?;
        }
        Ok(lock)
    }

    fn lock_for_access(&self) -> Result<Lock, ClientError> {
        let lock = self.lock()?;
        self.ensure_usable()?;
        if self.logout_pending(&lock)? {
            return Err(error("unavailable"));
        }
        Ok(lock)
    }

    fn logout_pending(&self, lock: &Lock) -> Result<bool, ClientError> {
        Ok(lock.logout_pending()? || files::open(&self.path("logout"), false)?.is_some())
    }

    fn load(&self) -> Result<Snapshot, ClientError> {
        let path = self.path("json");
        let Some(file) = files::open(&path, false)? else {
            return Ok(Snapshot::default());
        };
        let mut bytes = Vec::new();
        file.take((MAX_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(files::io_error)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(error("corrupt"));
        }
        let header: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| error("corrupt"))?;
        if header
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|version| version > u64::from(VERSION))
        {
            return Err(error("version_unsupported"));
        }
        let generation = header
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| error("corrupt"))?;
        Snapshot::decode(&bytes, &self.scope, generation)
    }

    pub(crate) fn read(&self) -> Result<Snapshot, ClientError> {
        let _lock = self.lock_for_access()?;
        self.load()
    }

    #[cfg(feature = "conformance")]
    pub(super) fn signup_fixture(&self, age: bool) -> Result<usize, ClientError> {
        let _lock = self.lock_for_access()?;
        let mut state = self.load()?;
        let count = state
            .records
            .keys()
            .filter(|key| key.kind == "attempt")
            .count();
        if age {
            if count != 1 {
                return Err(ClientError::new("invalid_argument", None, false));
            }
            for (key, data) in &mut state.records {
                if key.kind != "attempt" {
                    continue;
                }
                let mut attempt: SignupAttempt =
                    serde_json::from_slice(data).map_err(|_| error("corrupt"))?;
                attempt.started = attempt.started.saturating_sub(86_400);
                *data = serde_json::to_vec(&attempt).map_err(|_| error("corrupt"))?;
            }
            self.write_snapshot(state.generation, state)?;
        }
        Ok(count)
    }

    #[cfg(test)]
    pub(super) fn signup_attempt(&self) -> Result<Option<String>, ClientError> {
        self.signup_selection().map(|(attempt, _)| attempt)
    }

    pub(super) fn signup_selection(&self) -> Result<(Option<String>, u64), ClientError> {
        let _lock = self.lock_for_access()?;
        let mut state = self.load()?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let count = state.records.len();
        let pending_count = state.signup_pending.len();
        state
            .signup_pending
            .retain(|_, started| now < started.saturating_add(86_400));
        let valid = |data: &[u8]| {
            serde_json::from_slice::<SignupAttempt>(data)
                .is_ok_and(|attempt| now < attempt.started.saturating_add(86_400))
        };
        state
            .records
            .retain(|key, data| key.kind != "attempt" || valid(data));
        let mut candidates: BTreeMap<_, _> = state
            .records
            .iter()
            .filter(|(key, _)| key.kind == "attempt")
            .map(|(key, data)| (key.owner.clone(), data.clone()))
            .collect();
        let mut memory = self
            .signup_memory
            .lock()
            .map_err(|_| error("unavailable"))?;
        if memory.epoch != state.signup_epoch {
            *memory = SignupMemory {
                epoch: state.signup_epoch,
                ..SignupMemory::default()
            };
        }
        memory
            .completed
            .retain(|marker, _| state.signup_pending.contains_key(marker));
        memory.attempts.retain(|_, data| valid(data));
        candidates.extend(
            memory
                .attempts
                .iter()
                .map(|(key, data)| (key.owner.clone(), data.clone())),
        );
        let uncertain = state.login_pending
            || state
                .signup_pending
                .keys()
                .any(|marker| !memory.completed.contains_key(marker));
        let mut generation = state.generation;
        if count != state.records.len() || pending_count != state.signup_pending.len() {
            self.write_snapshot(state.generation, state)?;
            generation += 1;
        }
        if uncertain || candidates.len() != 1 {
            return Ok((None, generation));
        }
        let attempt = candidates.into_iter().find_map(|(id, data)| {
            serde_json::from_slice::<SignupAttempt>(&data)
                .ok()
                .filter(|attempt| now >= attempt.started)
                .map(|_| id)
        });
        Ok((attempt, generation))
    }

    pub(super) fn begin_signup(&self, started: i64) -> Result<SignupTicket, ClientError> {
        let _lock = self.lock_for_access()?;
        let mut state = self.load()?;
        state
            .signup_pending
            .retain(|_, time| started < time.saturating_add(86_400));
        let marker = state
            .generation
            .checked_add(1)
            .ok_or_else(|| error("full"))?;
        let ticket = SignupTicket {
            epoch: state.signup_epoch,
            marker,
            started,
        };
        state.signup_pending.insert(marker, started);
        self.write_snapshot(state.generation, state)?;
        Ok(ticket)
    }

    pub(super) fn cancel_signup(&self, ticket: &SignupTicket) -> Result<(), ClientError> {
        let _lock = self.lock_for_access()?;
        let mut state = self.load()?;
        if state.signup_epoch == ticket.epoch
            && state.signup_pending.remove(&ticket.marker).is_some()
        {
            self.write_snapshot(state.generation, state)?;
        }
        Ok(())
    }

    pub(super) fn cancel_login(&self, request: u64) -> Result<bool, ClientError> {
        let _lock = self.lock_for_access()?;
        let mut state = self.load()?;
        if state.login_attempt != Some(request) {
            return Ok(false);
        }
        state.login_pending = false;
        state.login_attempt = None;
        self.write_snapshot(state.generation, state)?;
        Ok(true)
    }

    pub(super) fn save_signup_attempt(
        &self,
        ticket: SignupTicket,
        id: &str,
        email: &str,
    ) -> Result<(), ClientError> {
        let started = ticket.started;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if now < started || now - started >= 86_400 {
            return self.cancel_signup(&ticket);
        }
        if id.is_empty() || id.len() > 64 || !id.is_ascii() {
            return Err(error("corrupt"));
        }
        let record = serde_json::to_vec(&SignupAttempt {
            started,
            email: email.into(),
        })
        .map_err(|_| error("corrupt"))?;
        let key = Key {
            owner: id.into(),
            kind: "attempt".into(),
        };
        let persist = || {
            let _lock = self.lock_for_access()?;
            let mut state = self.load()?;
            if state.signup_epoch != ticket.epoch
                || state.signup_pending.remove(&ticket.marker).is_none()
            {
                return Ok(());
            }
            state.records.retain(|key, data| {
                key.kind != "attempt"
                    || serde_json::from_slice::<SignupAttempt>(data)
                        .is_ok_and(|attempt| now < attempt.started.saturating_add(86_400))
            });
            state.records.insert(key.clone(), record.clone());
            self.write_snapshot(state.generation, state)
        };
        match persist() {
            Err(failure)
                if matches!(
                    failure.message.as_str(),
                    "device_storage_unavailable" | "device_storage_full"
                ) =>
            {
                let mut memory = self
                    .signup_memory
                    .lock()
                    .map_err(|_| error("unavailable"))?;
                if memory.epoch > ticket.epoch {
                    return Ok(());
                }
                if memory.epoch != ticket.epoch {
                    *memory = SignupMemory {
                        epoch: ticket.epoch,
                        ..SignupMemory::default()
                    };
                }
                memory.completed.insert(ticket.marker, key.owner.clone());
                memory.attempts.insert(key, record);
                Ok(())
            }
            result => result,
        }
    }

    pub(super) fn memory_session(&self) -> Result<Option<Arc<MemoryStore>>, ClientError> {
        let mut memory = self.memory.lock().map_err(|_| error("unavailable"))?;
        if let Some((generation, session)) = memory.as_ref()
            && self.read()?.generation == *generation
            && session.read().is_some()
        {
            return Ok(Some(session.clone()));
        }
        *memory = None;
        Ok(None)
    }

    pub(super) fn carry_signup_attempts(
        &self,
        prior: &Snapshot,
        next: &mut Snapshot,
        attempt: Option<&str>,
        email: Option<&str>,
    ) -> Result<Option<String>, ClientError> {
        let memory = self
            .signup_memory
            .lock()
            .map_err(|_| error("unavailable"))?;
        let current_memory = (memory.epoch == prior.signup_epoch).then_some(&*memory);
        let email = email.map(|email| email.trim().to_lowercase()).or_else(|| {
            let key = Key {
                owner: attempt?.into(),
                kind: "attempt".into(),
            };
            let data = prior
                .records
                .get(&key)
                .or_else(|| current_memory?.attempts.get(&key))?;
            serde_json::from_slice::<SignupAttempt>(data)
                .ok()
                .map(|attempt| attempt.email)
        });
        next.records
            .extend(prior.records.iter().filter_map(|(key, data)| {
                if key.kind != "attempt" || Some(key.owner.as_str()) == attempt {
                    return None;
                }
                let pending = serde_json::from_slice::<SignupAttempt>(data).ok()?;
                if Some(pending.email.as_str()) == email.as_deref() {
                    return None;
                }
                Some((key.clone(), data.clone()))
            }));
        if let Some(memory) = current_memory
            && let Some(email) = email.as_deref()
        {
            next.signup_pending.retain(|marker, _| {
                let Some(id) = memory.completed.get(marker) else {
                    return true;
                };
                !memory.attempts.iter().any(|(key, data)| {
                    key.owner == *id
                        && serde_json::from_slice::<SignupAttempt>(data)
                            .is_ok_and(|item| item.email == email)
                })
            });
        }
        Ok(email)
    }

    pub(super) fn consume_memory_signup(&self, epoch: u64, email: &str) -> Result<(), ClientError> {
        let mut memory = self
            .signup_memory
            .lock()
            .map_err(|_| error("unavailable"))?;
        if memory.epoch == epoch {
            memory.attempts.retain(|_, data| {
                !serde_json::from_slice::<SignupAttempt>(data).is_ok_and(|item| item.email == email)
            });
        }
        Ok(())
    }

    pub(super) fn save_login(
        &self,
        generation: u64,
        snapshot: Snapshot,
        credentials: SessionCredentials,
    ) -> Result<(), ClientError> {
        let mut memory = self.memory.lock().map_err(|_| error("unavailable"))?;
        let _lock = self.lock_for_access()?;
        if self.load()?.generation != generation {
            return Err(super::invalid_token_error());
        }
        match self.write_snapshot(generation, snapshot) {
            Ok(()) => Ok(()),
            Err(failure)
                if matches!(
                    failure.message.as_str(),
                    "device_storage_unavailable" | "device_storage_full"
                ) =>
            {
                let current = self.load()?;
                if current.generation == generation {
                    let session = MemoryStore::new(&self.scope.origin, Some(credentials))?;
                    *memory = Some((generation, Arc::new(session)));
                    Ok(())
                } else if generation.checked_add(1) == Some(current.generation)
                    && current.credentials()? == credentials
                {
                    Ok(())
                } else {
                    Err(super::invalid_token_error())
                }
            }
            Err(failure) => Err(failure),
        }
    }

    pub(super) fn with_logout<T>(
        &self,
        operation: impl FnOnce(LogoutSession) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        let mut memory = self.memory.lock().map_err(|_| error("unavailable"))?;
        let lock = self.lock();
        self.block_logout()?;
        let lock = lock?;
        self.logout_pending(&lock)?;
        let state = self.load()?;
        let fallback = memory
            .take()
            .filter(|(generation, _)| *generation == state.generation)
            .map(|(_, session)| session.take())
            .filter(|credentials| !credentials.is_empty());
        let (credentials, can_refresh) = match fallback {
            Some(credentials) => (credentials, true),
            None => (state.stored_credentials()?, state.refreshing.is_empty()),
        };
        let cleanup = self.clear_for_logout(&lock, state.generation);
        if cleanup.is_ok() {
            let mut blocks = LOGOUT_BLOCKS.lock().map_err(|_| error("unavailable"))?;
            if let Some(roots) = blocks.get_mut(&self.name) {
                let root = self.resolve_logout_root(roots);
                roots.remove(&root);
                if roots.is_empty() {
                    blocks.remove(&self.name);
                }
            }
        }
        drop(memory);
        // If the record is still on disk, keep other processes from rotating it during logout.
        let _failed_cleanup_lock = cleanup.is_err().then_some(lock);
        operation(LogoutSession {
            credentials,
            can_refresh,
            cleanup,
        })
    }

    fn clear_for_logout(&self, lock: &Lock, generation: u64) -> Result<(), ClientError> {
        let marker = self.path("logout");
        if lock.set_logout_pending(true).is_err() {
            // Persist the intent separately when the lock inode cannot be updated.
            let _ = files::open(&marker, true).and_then(|file| {
                file.ok_or_else(|| error("unavailable"))?
                    .sync_all()
                    .map_err(files::io_error)?;
                files::sync_directory(&self.root)
            });
        }
        self.write_snapshot(
            generation,
            Snapshot {
                signup_epoch: generation.checked_add(1).ok_or_else(|| error("full"))?,
                ..Snapshot::default()
            },
        )?;
        if files::open(&marker, false)?.is_some() {
            std::fs::remove_file(&marker).map_err(files::io_error)?;
            files::sync_directory(&self.root)?;
        }
        if lock.logout_pending()? {
            lock.set_logout_pending(false)?;
        }
        Ok(())
    }

    pub(super) fn ensure_usable(&self) -> Result<(), ClientError> {
        if self.logout_blocked()? {
            return Err(error("unavailable"));
        }
        Ok(())
    }

    fn logout_blocked(&self) -> Result<bool, ClientError> {
        let mut blocks = LOGOUT_BLOCKS.lock().map_err(|_| error("unavailable"))?;
        Ok(blocks.get_mut(&self.name).is_some_and(|roots| {
            let root = self.resolve_logout_root(roots);
            roots.contains(&root)
        }))
    }

    fn block_logout(&self) -> Result<bool, ClientError> {
        let mut blocks = LOGOUT_BLOCKS.lock().map_err(|_| error("unavailable"))?;
        let roots = blocks.entry(self.name.clone()).or_default();
        let root = self.resolve_logout_root(roots);
        Ok(!roots.insert(root))
    }

    fn resolve_logout_root(&self, roots: &mut BTreeSet<LogoutRoot>) -> LogoutRoot {
        let Some(identity) = self.identity else {
            return LogoutRoot::Unverified(self.root.clone());
        };
        let root = LogoutRoot::Verified(identity);
        let count = roots.len();
        // Preserve the identity of a previously unavailable path once it can be verified.
        roots.retain(|blocked| {
            !matches!(blocked, LogoutRoot::Unverified(path)
                if files::existing_directory_identity(path).is_ok_and(|current| current == identity))
        });
        if roots.len() != count {
            roots.insert(root.clone());
        }
        root
    }

    pub(super) fn clear_session(&self, expected: &SessionCredentials) -> Result<(), ClientError> {
        let _lock = self.lock_for_access()?;
        let state = self.load()?;
        if state.stored_credentials()? == *expected {
            self.write_snapshot(
                state.generation,
                Snapshot {
                    signup_epoch: state
                        .generation
                        .checked_add(1)
                        .ok_or_else(|| error("full"))?,
                    ..Snapshot::default()
                },
            )?;
        }
        Ok(())
    }

    pub(crate) fn replace(&self, expected: u64, next: Snapshot) -> Result<bool, ClientError> {
        let _lock = self.lock_for_access()?;
        let current = self.load()?;
        #[cfg(test)]
        tests::pause_replace(&self.root);
        if current.generation != expected {
            return Ok(false);
        }
        self.write_snapshot(expected, next)?;
        Ok(true)
    }

    fn write_snapshot(&self, expected: u64, mut next: Snapshot) -> Result<(), ClientError> {
        next.generation = expected.checked_add(1).ok_or_else(|| error("full"))?;
        let bytes = next.encode(&self.scope)?;
        let path = self.path("json");
        if path.exists() {
            files::check_file(&path)?;
        }
        let temporary = self.path("tmp");
        // Only the lock owner can create or clean this scope's staging file.
        if std::fs::symlink_metadata(&temporary).is_ok() {
            files::check_file(&temporary)?;
            std::fs::remove_file(&temporary).map_err(files::io_error)?;
        }
        let mut file = files::create(&temporary)?;
        file.write_all(&bytes).map_err(files::io_error)?;
        file.sync_all().map_err(files::io_error)?;
        #[cfg(test)]
        tests::before_replace(&self.root)?;
        drop(file);
        std::fs::rename(&temporary, &path).map_err(files::io_error)?;
        files::sync_directory(&self.root)?;
        Ok(())
    }

    pub(crate) fn clear(&self, expected: u64) -> Result<bool, ClientError> {
        // Keep the generation tombstone so late responses cannot recreate credentials.
        self.replace(
            expected,
            Snapshot {
                signup_epoch: expected.checked_add(1).ok_or_else(|| error("full"))?,
                ..Snapshot::default()
            },
        )
    }

    pub(crate) fn claim_refresh(
        &self,
        expected: u64,
        key: &Key,
    ) -> Result<Option<Snapshot>, ClientError> {
        let mut state = self.read()?;
        if state.generation != expected
            || state.login_pending
            || !state.records.contains_key(key)
            || !state.refreshing.insert(key.clone())
        {
            return Ok(None);
        }
        if !self.replace(expected, state.clone())? {
            return Ok(None);
        }
        state.generation += 1;
        Ok(Some(state))
    }
}

#[cfg(test)]
#[path = "device/store_tests.rs"]
mod tests;
