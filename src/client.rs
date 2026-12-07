//! Shared HTTP transport and session runtime behind generated Rust clients.
//!
//! The wire contract is one JSON envelope per operation:
//! `POST {origin}/{service.operation}` with an optional opaque bearer token.
//! Only HTTPS and loopback HTTP origins are accepted, redirects are rejected,
//! requests and responses are bounded, and only invalid sessions trigger a
//! single-flight refresh followed by exactly one retry of the original call.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::net::Ipv4Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::Weak;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[allow(
    dead_code,
    reason = "Generated ownership bindings are supplied separately."
)]
#[path = "device.rs"]
pub(crate) mod device;
#[path = "client/offline.rs"]
mod offline;
pub use offline::ReadMetadata;

/// Selects persistence for a generated client's device state.
///
/// Omitting this setting selects the platform default. Native
/// device state uses owner-only files without encryption at rest.
/// Windows restricts access to the current user with an ACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Persist {
    /// Keeps device state in this process only.
    Disabled,
    /// Uses an owner-only directory, resolving relative paths at attachment time.
    Dir(PathBuf),
}

pub use crate::error_details::FieldError;
use crate::error_details::{valid_error_code, valid_fields, valid_message};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUEST_BYTES: usize = 4 << 20;
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const REFRESH_OPERATION: &str = "auth.refresh";

#[cfg(feature = "conformance")]
#[path = "client/conformance.rs"]
#[doc(hidden)]
pub mod conformance;

/// A server-reported operation failure with its error code and HTTP status.
#[derive(Clone, Debug)]
pub struct OperationError {
    pub code: String,
    pub status: u16,
    pub response_message: Option<String>,
    pub fields: Vec<FieldError>,
}

impl fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "operation failed ({}, HTTP {})",
            self.code, self.status
        )?;
        if self.code == "invalid_response" {
            write!(formatter, ". Contact the application maintainer.")?;
        }
        Ok(())
    }
}

/// HttpTransport failures: local protocol and usage problems, and server-reported
/// operation errors that preserve the wire error code and HTTP status.
#[derive(Clone)]
pub struct ClientError {
    pub code: String,
    pub status: Option<u16>,
    pub outcome_unknown: bool,
    pub operation_error: Option<OperationError>,
    pub message: String,
    /// The storage failure category when the code is `offline_storage_error`.
    pub reason: Option<&'static str>,
    pub(crate) cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
    connection_lost: bool,
}

impl ClientError {
    pub fn new(code: &str, status: Option<u16>, outcome_unknown: bool) -> Self {
        Self {
            code: code.into(),
            status,
            outcome_unknown,
            operation_error: None,
            message: code.into(),
            reason: None,
            cause: None,
            connection_lost: false,
        }
    }

    pub(crate) fn local(message: String) -> Self {
        let code = match message.as_str() {
            "device_storage_corrupt" => "data_loss",
            "device_storage_full" => "resource_exhausted",
            "device_storage_version_unsupported" => "unimplemented",
            "device_storage_unavailable" | "session store is bound to a different origin" => {
                "failed_precondition"
            }
            "session refresh failed" => "unauthenticated",
            "invalid operation response field" | "invalid refresh response" => "internal",
            message
                if message.starts_with("The request is too large.")
                    || message.starts_with("The response is too large.") =>
            {
                "resource_exhausted"
            }
            message
                if message.starts_with("Could not complete the request.")
                    || message.starts_with("Could not read the response.") =>
            {
                "unavailable"
            }
            message if message.starts_with("invalid ") || message.starts_with("operation ") => {
                "invalid_argument"
            }
            _ => "unknown",
        };
        let outcome_unknown = matches!(
            message.as_str(),
            "invalid operation response field" | "invalid refresh response"
        );
        Self {
            message,
            ..Self::new(code, None, outcome_unknown)
        }
    }

    fn remote(error: OperationError) -> Self {
        Self {
            code: error.code.clone(),
            status: Some(error.status),
            outcome_unknown: false,
            message: error.to_string(),
            reason: None,
            operation_error: Some(error),
            cause: None,
            connection_lost: false,
        }
    }
}

impl fmt::Debug for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientError")
            .field("code", &self.code)
            .field("status", &self.status)
            .field("outcome_unknown", &self.outcome_unknown)
            .field("operation_error", &self.operation_error)
            .field("reason", &self.reason)
            .field("message", &self.message)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.operation_error {
            None => {
                let message = &self.message;
                let description = match message.as_str() {
                    "device_storage_unavailable" => {
                        "Could not use device storage for the session. Check that the storage location is writable, or set persist to another directory or turn it off."
                    }
                    "device_storage_corrupt" => {
                        "Stored session data could not be read. Sign out to clear it, then sign in again."
                    }
                    "device_storage_full" => {
                        "Device storage for sign-in is full. Finish or cancel pending sign-ups, then try again."
                    }
                    "device_storage_version_unsupported" => {
                        "Stored session data was written by a newer SDK. Update the SDK, or sign out and sign in again."
                    }
                    _ => message,
                };
                write!(formatter, "{description}")
            }
            Some(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.operation_error
            .as_ref()
            .map(|error| error as _)
            .or_else(|| self.cause.as_deref().map(|error| error as _))
    }
}

impl std::error::Error for OperationError {}

/// Replaceable operation transport shared by generated service clients.
pub trait Transport: Send + Sync {
    fn invoke(&self, operation: &str, input: &Value) -> Result<Value, ClientError>;

    #[doc(hidden)]
    fn realtime_renewal(&self, _renew: bool) -> Result<Option<Duration>, ClientError> {
        Ok(None)
    }

    /// Invokes an operation that permits a request without a session.
    #[doc(hidden)]
    fn invoke_public(&self, operation: &str, input: &Value) -> Result<Value, ClientError> {
        self.invoke(operation, input)
    }

    #[doc(hidden)]
    fn manages_signup_attempts(&self) -> Result<bool, ClientError> {
        Ok(false)
    }

    #[doc(hidden)]
    fn invoke_pending_signup(&self, _input: &Value) -> Result<Value, ClientError> {
        Err(ClientError::new("failed_precondition", None, false))
    }

    #[doc(hidden)]
    fn invoke_offline_disabled(
        &self,
        operation: &str,
        input: &Value,
        public: bool,
    ) -> Result<Value, ClientError> {
        if public {
            self.invoke_public(operation, input)
        } else {
            self.invoke(operation, input)
        }
    }

    #[doc(hidden)]
    fn invoke_offline_read(
        &self,
        operation: &str,
        input: &Value,
        _revision: &str,
        public: bool,
        decode: &mut dyn FnMut(Value) -> Result<Value, ClientError>,
    ) -> Result<ReadMetadata, ClientError> {
        let value = if public {
            self.invoke_public(operation, input)?
        } else {
            self.invoke(operation, input)?
        };
        decode(value)?;
        Ok(ReadMetadata::default())
    }
}

impl Transport for HttpTransport {
    fn invoke(&self, operation: &str, input: &Value) -> Result<Value, ClientError> {
        HttpTransport::invoke(self, operation, input)
    }

    fn realtime_renewal(&self, renew: bool) -> Result<Option<Duration>, ClientError> {
        let Some(store) = self.session_store()? else {
            return Ok(None);
        };
        let credentials = store.credentials()?;
        let expires = crate::date_time::parse_rfc3339(&credentials.expires_at)
            .ok_or_else(|| ClientError::new("unauthenticated", None, false))?;
        let delay = Duration::try_from(expires - time::OffsetDateTime::now_utc())
            .unwrap_or_default()
            .saturating_sub(Duration::from_secs(60));
        if renew && delay.is_zero() {
            let updated = self.refresh_session(&store, &credentials)?;
            if updated.expires_at == credentials.expires_at {
                return Err(ClientError::new("internal", None, false));
            }
            return self.realtime_renewal(false);
        }
        Ok(Some(delay))
    }

    fn invoke_public(&self, operation: &str, input: &Value) -> Result<Value, ClientError> {
        self.invoke_operation(operation, input, true)
    }

    fn manages_signup_attempts(&self) -> Result<bool, ClientError> {
        Ok(matches!(
            self.session_store()?,
            Some(SessionBackend::Device(_))
        ))
    }

    fn invoke_pending_signup(&self, input: &Value) -> Result<Value, ClientError> {
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::Entered);
        let started = time::OffsetDateTime::now_utc().unix_timestamp();
        let device = match self.session_store()? {
            Some(SessionBackend::Device(device)) => Some((device.begin_signup(started)?, device)),
            _ => None,
        };
        let (response, _) = match self.invoke_once("auth.signup", input, None, None) {
            Ok(result) => result,
            Err(mut error) => {
                if !error.outcome_unknown
                    && error
                        .status
                        .is_none_or(|status| (400..500).contains(&status))
                    && let Some((ticket, device)) = device
                    && let Err(cleanup) = device.cancel_signup(&ticket)
                {
                    error.cause = Some(Arc::new(cleanup));
                }
                return Err(error);
            }
        };
        if let Some((ticket, device)) = device
            && response["accepted"].as_bool() == Some(true)
            && let Some(id) = response["attempt"].as_str()
            && let Some(email) = input["email"].as_str()
        {
            device.save_signup_attempt(ticket, id, &email.trim().to_lowercase())?;
        }
        Ok(response)
    }

    fn invoke_offline_disabled(
        &self,
        operation: &str,
        input: &Value,
        public: bool,
    ) -> Result<Value, ClientError> {
        self.invoke_operation(operation, input, public)
            .map_err(|mut error| {
                if error.connection_lost {
                    error.code = "offline_unavailable".into();
                    error.message = "This operation is unavailable offline.".into();
                }
                error
            })
    }

    fn invoke_offline_read(
        &self,
        operation: &str,
        input: &Value,
        revision: &str,
        public: bool,
        decode: &mut dyn FnMut(Value) -> Result<Value, ClientError>,
    ) -> Result<ReadMetadata, ClientError> {
        self.read_offline(operation, input, revision, public, decode)
    }
}

/// The rotating credential bundle a session store persists.
#[derive(Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct SessionCredentials {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: String,
    pub refresh_expires_at: String,
    pub user_id: String,
    pub session_id: String,
}

impl SessionCredentials {
    fn empty() -> Self {
        Self {
            access_token: String::new(),
            refresh_token: String::new(),
            expires_at: String::new(),
            refresh_expires_at: String::new(),
            user_id: String::new(),
            session_id: String::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.access_token.is_empty()
            && self.refresh_token.is_empty()
            && self.expires_at.is_empty()
            && self.refresh_expires_at.is_empty()
            && self.user_id.is_empty()
            && self.session_id.is_empty()
    }

    fn require_same_session(&self, current: &Self) -> Result<(), ClientError> {
        if self.user_id.is_empty()
            || self.session_id.is_empty()
            || self.user_id != current.user_id
            || self.session_id != current.session_id
        {
            return Err(invalid_token_error());
        }
        Ok(())
    }
}

impl fmt::Debug for SessionCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionCredentials")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .finish()
    }
}

/// Caller-owned session credential storage. Implementations decide where
/// sessions persist and declare the one origin credentials may be sent to.
/// Built-in device persistence uses a separate fallible internal path.
pub trait SessionStore: Send + Sync + 'static {
    /// Returns the deployment origin these credentials are bound to. There is
    /// no default: a store that cannot name its origin cannot be attached.
    fn bound_origin(&self) -> String;
    /// Returns the stored credentials, with every field empty for a signed-out store.
    fn credentials(&self) -> SessionCredentials;
    /// Updates credentials through `operation`; the store persists and returns
    /// the credentials it accepted. A sign-in can supply an empty starting record.
    /// Custom stores must preserve concurrent replacement or deletion: compare
    /// the pre-refresh record and save atomically after the callback, without
    /// holding the storage lock during network activity.
    /// Panic recovery requires unwinding; abort builds terminate, and the
    /// caller's panic hook still runs before recovery and may expose its payload.
    fn refresh(
        &self,
        operation: &mut dyn FnMut(SessionCredentials) -> Result<SessionCredentials, ClientError>,
    ) -> Result<SessionCredentials, ClientError>;
    /// Clears the stored credentials only when they still equal `expected`.
    /// Custom stores must compare and delete atomically under the same lock.
    fn clear(&self, expected: &SessionCredentials);
}

/// An origin-bound session store that keeps credentials in process memory.
pub struct MemoryStore {
    origin: String,
    credentials: Mutex<Option<SessionCredentials>>,
}

impl MemoryStore {
    /// Creates a store for one validated origin and credential pair.
    pub fn new(origin: &str, credentials: Option<SessionCredentials>) -> Result<Self, ClientError> {
        let store = Self {
            origin: validate_origin(origin)?,
            credentials: Mutex::new(None),
        };
        if let Some(credentials) = credentials {
            store.write(credentials)?;
        }
        Ok(store)
    }

    /// Returns the stored record, or None after it has been cleared.
    pub fn read(&self) -> Option<SessionCredentials> {
        self.credentials.lock().expect("session store").clone()
    }

    fn take(&self) -> SessionCredentials {
        self.credentials
            .lock()
            .expect("session store")
            .take()
            .unwrap_or_else(SessionCredentials::empty)
    }

    /// Replaces the current record after validating its credential pair.
    pub fn write(&self, credentials: SessionCredentials) -> Result<(), ClientError> {
        if !valid_token(&credentials.access_token) || !valid_token(&credentials.refresh_token) {
            return Err(ClientError::local("invalid session credential".into()));
        }
        *self.credentials.lock().expect("session store") = Some(credentials);
        Ok(())
    }

    /// Atomically clears only the expected record and returns whether it was removed.
    pub fn clear(&self, expected: &SessionCredentials) -> bool {
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::SessionClearing);
        let mut current = self.credentials.lock().expect("session store");
        let matches = current.as_ref() == Some(expected);
        #[cfg(all(test, feature = "conformance"))]
        conformance::emit(conformance::Event::SessionClearCompared);
        if matches {
            current.take();
            true
        } else {
            false
        }
    }
}

impl SessionStore for MemoryStore {
    fn bound_origin(&self) -> String {
        self.origin.clone()
    }
    fn credentials(&self) -> SessionCredentials {
        self.read().unwrap_or_else(SessionCredentials::empty)
    }
    fn refresh(
        &self,
        operation: &mut dyn FnMut(SessionCredentials) -> Result<SessionCredentials, ClientError>,
    ) -> Result<SessionCredentials, ClientError> {
        let expected = self.read();
        let refreshed = operation(expected.clone().unwrap_or_else(SessionCredentials::empty))?;
        if !valid_token(&refreshed.access_token) || !valid_token(&refreshed.refresh_token) {
            return Err(ClientError::local("invalid session credential".into()));
        }
        let mut current = self.credentials.lock().expect("session store");
        if *current != expected {
            return Err(session_refresh_failed());
        }
        *current = Some(refreshed.clone());
        drop(current);
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::SessionSaved);
        Ok(refreshed)
    }
    fn clear(&self, expected: &SessionCredentials) {
        self.clear(expected);
    }
}

enum SessionBackend {
    Custom(Arc<dyn SessionStore>),
    Device(Arc<device::Device>),
}

struct LogoutSession {
    credentials: SessionCredentials,
    can_refresh: bool,
    cleanup: Result<(), ClientError>,
}

impl SessionBackend {
    fn is_device(&self) -> bool {
        matches!(self, Self::Device(_))
    }

    fn origin(&self) -> String {
        match self {
            Self::Custom(store) => store.bound_origin(),
            Self::Device(store) => store.scope.origin.clone(),
        }
    }

    fn credentials(&self) -> Result<SessionCredentials, ClientError> {
        match self {
            Self::Custom(store) => Ok(store.credentials()),
            Self::Device(store) => store.read()?.credentials(),
        }
    }

    fn refresh(
        &self,
        rotating: &SessionCredentials,
        operation: &mut dyn FnMut(SessionCredentials) -> Result<SessionCredentials, ClientError>,
    ) -> Result<SessionCredentials, ClientError> {
        let store = match self {
            Self::Custom(store) => return store.refresh(operation),
            Self::Device(store) => store,
        };
        let state = store.read()?;
        let credentials = state.credentials()?;
        rotating.require_same_session(&credentials)?;
        if rotating.access_token != credentials.access_token {
            return operation(credentials);
        }
        let key = device::session_key();
        let mut state = store
            .claim_refresh(state.generation, &key)?
            .ok_or_else(session_refresh_failed)?;
        let updated = operation(credentials)?;
        state.refreshing.remove(&key);
        state.records.insert(
            key,
            serde_json::to_vec(&updated).map_err(|_| device::error("corrupt"))?,
        );
        if !store.replace(state.generation, state)? {
            return Err(session_refresh_failed());
        }
        Ok(updated)
    }

    fn clear(&self, expected: &SessionCredentials) -> Result<(), ClientError> {
        match self {
            Self::Custom(store) => store.clear(expected),
            Self::Device(store) => return store.clear_session(expected),
        }
        Ok(())
    }
}

/// Shared client runtime behind generated Rust SDKs.
#[derive(Clone)]
pub struct HttpTransport {
    agent: ureq::Agent,
    origin: String,
    bearer: Option<String>,
    session: Option<Arc<dyn SessionStore>>,
    scoped_memory: Option<Arc<MemoryStore>>,
    persist: Option<Persist>,
    device_scope: Option<device::Scope>,
    device: Arc<Mutex<Option<Arc<device::Device>>>>,
}

impl HttpTransport {
    /// Builds a client for a fixed HTTPS or loopback HTTP origin.
    pub fn new(origin: &str, timeout: Option<Duration>) -> Result<Self, ClientError> {
        let timeout = timeout.unwrap_or(DEFAULT_TIMEOUT);
        if timeout.is_zero() {
            return Err(ClientError::local(
                "operation timeout must be positive".into(),
            ));
        }
        let origin = validate_origin(origin)?;
        let config = ureq::config::Config::builder()
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .build();
        #[cfg(feature = "conformance")]
        let agent = conformance::agent(config);
        #[cfg(not(feature = "conformance"))]
        let agent: ureq::Agent = config.into();
        Ok(Self {
            agent,
            origin,
            bearer: None,
            session: None,
            scoped_memory: None,
            persist: None,
            device_scope: None,
            device: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns the deployment origin used by this client.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Returns a copy that sends the given bearer token and no session store.
    pub fn with_bearer(&self, token: &str) -> Result<Self, ClientError> {
        if !valid_token(token) {
            return Err(ClientError::local("invalid access token".into()));
        }
        let mut copy = self.clone();
        copy.bearer = Some(token.to_owned());
        copy.session = None;
        copy.scoped_memory = None;
        copy.persist = Some(Persist::Disabled);
        copy.device = Arc::new(Mutex::new(None));
        Ok(copy)
    }

    /// Returns a copy that authenticates through the session store and
    /// refreshes invalid credentials once per operation call.
    pub fn with_session(&self, store: Arc<dyn SessionStore>) -> Result<Self, ClientError> {
        let credentials = store.credentials();
        self.guard_store_credentials(store.bound_origin(), &credentials)?;
        let mut copy = self.clone();
        copy.bearer = None;
        copy.session = Some(store);
        copy.scoped_memory = None;
        copy.persist = Some(Persist::Disabled);
        copy.device = Arc::new(Mutex::new(None));
        Ok(copy)
    }

    /// Returns a copy with the selected device persistence policy.
    /// Device preparation waits for trusted generated ownership bindings.
    ///
    /// After logout, blocking access to the previous session and its local data
    /// across restarts requires persisting a logout marker or an empty snapshot.
    /// If every local write fails, logout returns a storage error and blocks
    /// access to the previous session and its local data for all clients sharing
    /// that storage scope in the current process until cleanup succeeds. The
    /// server ends the remote session if revocation succeeds.
    pub fn with_persist(&self, persist: Persist) -> Result<Self, ClientError> {
        let persist = match persist {
            Persist::Dir(path) => {
                if path.as_os_str().is_empty() {
                    return Err(device::error("unavailable"));
                }
                let path = if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir()
                        .map_err(|_| device::error("unavailable"))?
                        .join(path)
                };
                device::validate_path(&path)?;
                Persist::Dir(path)
            }
            Persist::Disabled => Persist::Disabled,
        };
        let mut copy = self.clone();
        if copy.session.take().is_some() {
            copy.bearer = None;
        }
        copy.persist = Some(persist);
        copy.device = Arc::new(Mutex::new(None));
        copy.prepare_scoped_memory()?;
        Ok(copy)
    }

    /// Attaches the application, project, and environment from generated SDK settings.
    #[doc(hidden)]
    pub fn with_device_scope(
        &self,
        app: &str,
        project: &str,
        environment: &str,
    ) -> Result<Self, ClientError> {
        if environment.is_empty() {
            return Err(device::error("corrupt"));
        }
        let scope = device::Scope {
            app: app.into(),
            origin: self.origin.clone(),
            project: project.into(),
            environment: environment.into(),
        };
        scope.bytes()?;
        let mut copy = self.clone();
        if self.device_scope.as_ref() != Some(&scope) {
            copy.device = Arc::new(Mutex::new(None));
            copy.device_scope = Some(scope);
            copy.prepare_scoped_memory()?;
        }
        Ok(copy)
    }

    fn prepare_scoped_memory(&mut self) -> Result<(), ClientError> {
        self.scoped_memory = if self.device_scope.is_some()
            && self.bearer.is_none()
            && self.session.is_none()
            && self.persist == Some(Persist::Disabled)
        {
            Some(Arc::new(MemoryStore::new(&self.origin, None)?))
        } else {
            None
        };
        Ok(())
    }

    pub(crate) fn device_store(
        &self,
        scope: device::Scope,
    ) -> Result<Option<Arc<device::Device>>, ClientError> {
        self.device_store_with(scope, device::Device::open)
    }

    fn device_store_with(
        &self,
        scope: device::Scope,
        open: impl FnOnce(&std::path::Path, device::Scope) -> Result<device::Device, ClientError>,
    ) -> Result<Option<Arc<device::Device>>, ClientError> {
        if self.bearer.is_some() || self.session.is_some() {
            return Ok(None);
        }
        if scope.origin != self.origin {
            return Err(device::error("corrupt"));
        }
        let Some(path) = scope.path(self.persist.as_ref())? else {
            return Ok(None);
        };
        let mut current = self
            .device
            .lock()
            .map_err(|_| device::error("unavailable"))?;
        if let Some(store) = current.as_ref() {
            if store.scope != scope {
                return Err(device::error("corrupt"));
            }
            return Ok(Some(store.clone()));
        }
        let store = Arc::new(open(&path, scope)?);
        *current = Some(store.clone());
        Ok(Some(store))
    }

    fn session_store(&self) -> Result<Option<SessionBackend>, ClientError> {
        if let Some(store) = self.session.as_ref() {
            return Ok(Some(SessionBackend::Custom(store.clone())));
        }
        if let Some(store) = self.scoped_memory.as_ref() {
            return Ok(Some(SessionBackend::Custom(store.clone())));
        }
        let Some(scope) = self.device_scope.as_ref() else {
            return Ok(None);
        };
        let Some(device) = self.device_store(scope.clone())? else {
            return Ok(None);
        };
        Ok(Some(match device.memory_session()? {
            Some(store) => SessionBackend::Custom(store),
            None => SessionBackend::Device(device),
        }))
    }

    /// Invokes one declared operation and returns the JSON response value.
    pub fn invoke(&self, operation: &str, input: &Value) -> Result<Value, ClientError> {
        self.invoke_operation(operation, input, false)
    }

    fn invoke_operation(
        &self,
        operation: &str,
        input: &Value,
        public: bool,
    ) -> Result<Value, ClientError> {
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::Entered);
        if operation == "auth.logout"
            && self.session.is_none()
            && self.bearer.is_none()
            && let Some(scope) = self.device_scope.as_ref()
        {
            if let Some(store) = self.scoped_memory.as_ref() {
                let shared = store_flights(&(store.clone() as Arc<dyn SessionStore>));
                let mut generation = shared.logout_generation.lock().expect("session generation");
                *generation = generation.wrapping_add(1);
                let credentials = store.take();
                drop(generation);
                return self.invoke_runtime_logout(
                    input,
                    public,
                    LogoutSession {
                        credentials,
                        can_refresh: true,
                        cleanup: Ok(()),
                    },
                );
            }
            if let Some(device) =
                self.device_store_with(scope.clone(), device::Device::open_for_logout)?
            {
                return device
                    .with_logout(|logout| self.invoke_runtime_logout(input, public, logout));
            }
        }
        let Some(store) = self.session_store()? else {
            return self
                .invoke_once(operation, input, self.bearer.as_deref(), None)
                .map(|(value, _)| value);
        };
        self.invoke_session_operation(operation, input, public, &store, None)
    }

    fn invoke_runtime_logout(
        &self,
        input: &Value,
        public: bool,
        logout: LogoutSession,
    ) -> Result<Value, ClientError> {
        let LogoutSession {
            mut credentials,
            can_refresh,
            cleanup,
        } = logout;
        let empty = credentials.is_empty();
        if empty && !public {
            cleanup?;
            return Err(invalid_token_error());
        }
        let result = if !empty && can_refresh {
            // Keep rotated logout credentials out of the active session store.
            let store = SessionBackend::Custom(Arc::new(MemoryStore::new(
                &self.origin,
                Some(credentials.clone()),
            )?));
            self.invoke_with_refresh("auth.logout", input, &store, &mut credentials)
        } else {
            let token = (!empty).then_some(credentials.access_token.as_str());
            self.invoke_once("auth.logout", input, token, None)
        };
        if let Err(mut error) = cleanup {
            match result {
                Ok((_, status)) => error.status = Some(status),
                Err(remote) => error.cause = Some(Arc::new(remote)),
            }
            return Err(error);
        }
        result.map(|(value, _)| value)
    }

    fn invoke_session_operation(
        &self,
        operation: &str,
        input: &Value,
        public: bool,
        store: &SessionBackend,
        selected: Option<SessionCredentials>,
    ) -> Result<Value, ClientError> {
        let (mut credentials, verification_guard) = match store {
            SessionBackend::Custom(custom)
                if matches!(operation, "auth.logout" | "auth.verify_email") =>
            {
                let shared = store_flights(custom);
                let mut generation = shared.logout_generation.lock().expect("session generation");
                if operation == "auth.logout" {
                    *generation = generation.wrapping_add(1);
                }
                let credentials = custom.credentials();
                let captured = *generation;
                drop(generation);
                let guard = (operation == "auth.verify_email").then_some((shared, captured));
                (credentials, guard)
            }
            _ => (
                match selected {
                    Some(credentials) => credentials,
                    None => store.credentials()?,
                },
                None,
            ),
        };
        self.guard_store_credentials(store.origin(), &credentials)?;
        if credentials.is_empty() && !public {
            return Err(invalid_token_error());
        }
        let runtime_owned = self.session.is_none();
        let signs_in = public
            && (matches!(
                operation,
                "auth.signin" | "auth.signup" | "auth.verify_email"
            ) || runtime_owned
                && matches!(
                    operation,
                    "auth.identity" | "auth.poll_device_authorization"
                ));
        let mut resolved_input = None;
        let mut signup_generation = None;
        if public
            && matches!(
                operation,
                "auth.verify_email" | "auth.send_verification_email"
            )
            && input.get("attempt").is_none()
            && input.get("email").is_none()
            && let SessionBackend::Device(device) = store
        {
            let (attempt, generation) = device.signup_selection()?;
            let mut resolved = input.clone();
            resolved["attempt"] = attempt
                .ok_or_else(|| ClientError::new("invalid_argument", None, false))?
                .into();
            resolved_input = Some(resolved);
            signup_generation = Some(generation);
        }
        let input = resolved_input.as_ref().unwrap_or(input);
        if signs_in && let SessionBackend::Device(device) = store {
            return self.invoke_device_login(
                device,
                operation,
                input,
                credentials,
                signup_generation,
            );
        }
        let (value, status) =
            self.invoke_with_refresh(operation, input, store, &mut credentials)?;
        if operation == "auth.logout" && value["status"].as_str() == Some("ok") {
            store.clear(&credentials)?;
        }
        if signs_in
            && let SessionBackend::Custom(store) = store
            && (matches!(operation, "auth.signin" | "auth.verify_email")
                || value.get("access_token").is_some())
        {
            let signed_in = read_credentials(&value, "invalid operation response field").map_err(
                |mut error| {
                    error.status = Some(status);
                    error
                },
            )?;
            let version = verification_guard.as_ref().map(|(shared, expected)| {
                (
                    shared.logout_generation.lock().expect("session generation"),
                    expected,
                )
            });
            if version
                .as_ref()
                .is_some_and(|(current, expected)| **current != **expected)
            {
                return Err(invalid_token_error());
            }
            let mut replaced = false;
            let saved = store.refresh(&mut |current| {
                if current != credentials {
                    replaced = true;
                    return Err(invalid_token_error());
                }
                Ok(signed_in.clone())
            });
            match saved {
                Ok(saved) if saved == signed_in => {}
                _ if replaced => return Err(invalid_token_error()),
                _ => return Err(ClientError::new("failed_precondition", None, false)),
            }
        }
        Ok(value)
    }

    fn invoke_with_refresh(
        &self,
        operation: &str,
        input: &Value,
        store: &SessionBackend,
        credentials: &mut SessionCredentials,
    ) -> Result<(Value, u16), ClientError> {
        let token = (!credentials.is_empty() && operation != REFRESH_OPERATION)
            .then_some(credentials.access_token.as_str());
        match self.invoke_once(operation, input, token, None) {
            Err(rejected)
                if token.is_some()
                    && rejected.operation_error.as_ref().is_some_and(|error| {
                        error.status == 401 && error.code == "invalid_token"
                    }) =>
            {
                #[cfg(feature = "conformance")]
                conformance::emit(conformance::Event::OriginalRejected {
                    access_token: credentials.access_token.clone(),
                });
                *credentials = self
                    .refresh_session(store, credentials)
                    .map_err(|mut error| {
                        if self.session.is_none()
                            && operation == "auth.logout"
                            && error.status.is_none()
                            && error.code == "unauthenticated"
                            && !error.outcome_unknown
                        {
                            return rejected;
                        }
                        error.connection_lost = false;
                        error
                    })?;
                self.invoke_once(operation, input, Some(&credentials.access_token), None)
            }
            result => result,
        }
    }

    fn invoke_device_login(
        &self,
        device: &device::Device,
        operation: &str,
        input: &Value,
        credentials: SessionCredentials,
        signup_generation: Option<u64>,
    ) -> Result<Value, ClientError> {
        let previous = device.read()?;
        if signup_generation.is_some_and(|generation| generation != previous.generation) {
            return Err(ClientError::new("invalid_argument", None, false));
        }
        if previous.credentials()? != credentials {
            return Err(invalid_token_error());
        }
        let mut generation = previous.generation;
        let mut request = None;
        let replacing = !credentials.is_empty();
        let is_verification = operation == "auth.verify_email";
        let can_restore = !previous.login_pending && previous.refreshing.is_empty();
        if is_verification || replacing || previous.login_pending {
            // Keep old credentials available only for logout and supersede an older login.
            let mut pending = previous.clone();
            pending.login_pending = true;
            pending.login_attempt = generation.checked_add(1);
            request = pending.login_attempt;
            if !device.replace(generation, pending)? {
                return Err(invalid_token_error());
            }
            generation += 1;
        }
        let result = self.invoke_once(
            operation,
            input,
            replacing.then_some(credentials.access_token.as_str()),
            None,
        );
        let (value, status) = match result {
            Ok((value, _)) if operation != "auth.signin" && value.get("access_token").is_none() => {
                if can_restore
                    && let Some(request) = request
                    && !device.cancel_login(request)?
                {
                    return Err(invalid_token_error());
                }
                return Ok(value);
            }
            Ok(response) => response,
            Err(mut error) => {
                // Verification only fences a concurrent logout while it is in flight;
                // a failed one installed nothing, so it must not block the stored session.
                if can_restore
                    && (is_verification
                        || !error.outcome_unknown
                            && error
                                .status
                                .is_none_or(|status| (400..500).contains(&status)))
                    && let Some(request) = request
                    && let Err(storage_error) = device.cancel_login(request)
                {
                    error.cause = Some(Arc::new(storage_error));
                }
                return Err(error);
            }
        };
        let signed_in =
            read_credentials(&value, "invalid operation response field").map_err(|mut error| {
                error.status = Some(status);
                if can_restore
                    && is_verification
                    && let Some(request) = request
                    && let Err(cleanup) = device.cancel_login(request)
                {
                    error.cause = Some(Arc::new(cleanup));
                }
                error
            })?;
        let mut next = device::Snapshot {
            signup_epoch: generation
                .checked_add(1)
                .ok_or_else(|| device::error("full"))?,
            ..device::Snapshot::default()
        };
        let latest = if let Some(request) = request {
            let current = device.read()?;
            if current.login_attempt != Some(request) {
                return Err(invalid_token_error());
            }
            generation = current.generation;
            current
        } else {
            previous
        };
        let stored = latest.stored_credentials()?;
        let consumed = if stored.is_empty() || stored.user_id == signed_in.user_id {
            next.signup_epoch = latest.signup_epoch;
            next.signup_pending = latest.signup_pending.clone();
            device.carry_signup_attempts(
                &latest,
                &mut next,
                input["attempt"].as_str(),
                input["email"].as_str(),
            )?
        } else {
            None
        };
        next.records.insert(
            device::session_key(),
            serde_json::to_vec(&signed_in).map_err(|_| device::error("corrupt"))?,
        );
        device.save_login(generation, next, signed_in)?;
        if let Some(email) = consumed {
            device.consume_memory_signup(latest.signup_epoch, &email)?;
        }
        Ok(value)
    }

    fn refresh_session(
        &self,
        store: &SessionBackend,
        original: &SessionCredentials,
    ) -> Result<SessionCredentials, ClientError> {
        let current = store.credentials()?;
        self.guard_store_credentials(store.origin(), &current)?;
        original.require_same_session(&current)?;
        if current.access_token != original.access_token {
            return Ok(current);
        }
        let refresh_token = current.refresh_token.clone();
        let custom_flights;
        let refreshes = match store {
            SessionBackend::Custom(store) => {
                custom_flights = store_flights(store);
                custom_flights.as_ref()
            }
            SessionBackend::Device(device) => &device.refreshes,
        };
        let mut leader = false;
        let flight = {
            let mut flights = refreshes.map.lock().expect("refresh flight map");
            match flights.get(&refresh_token) {
                Some(existing) => existing.clone(),
                None => {
                    let fingerprint: [u8; 32] = Sha256::digest(refresh_token.as_bytes()).into();
                    if blocked_refresh_tokens()
                        .lock()
                        .expect("refresh token gate")
                        .contains(&fingerprint)
                    {
                        return Err(invalid_token_error());
                    }
                    let flight = Arc::new(Flight::default());
                    flights.insert(refresh_token.clone(), flight.clone());
                    leader = true;
                    flight
                }
            }
        };
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::RefreshParticipation {
            leader,
            refresh_ref: Arc::as_ptr(&flight) as usize,
        });
        #[cfg(test)]
        if !leader && let Some(observer) = refreshes.joined.lock().expect("join observer").as_ref()
        {
            let _ = observer.send(());
        }
        if leader {
            let mut confirmed_rejection = false;
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                self.run_refresh(store, &current, original, &mut confirmed_rejection)
            }))
            .unwrap_or_else(|_| Err(session_refresh_failed()));
            if outcome.is_err() && !confirmed_rejection {
                blocked_refresh_tokens()
                    .lock()
                    .expect("refresh token gate")
                    .insert(Sha256::digest(current.refresh_token.as_bytes()).into());
            }
            {
                let mut flights = refreshes.map.lock().expect("refresh flight map");
                flight.finish(outcome.clone());
                flights.remove(&refresh_token);
            }
            outcome?;
        }
        flight.result()?;
        let current = store.credentials()?;
        self.guard_store_credentials(store.origin(), &current)?;
        original.require_same_session(&current)?;
        Ok(current)
    }

    fn run_refresh(
        &self,
        store: &SessionBackend,
        current: &SessionCredentials,
        original: &SessionCredentials,
        confirmed_rejection: &mut bool,
    ) -> Result<String, ClientError> {
        let mut rejected = current.clone();
        let mut refresh_rejected = false;
        let mut callback_error = None;
        let mut attempted_token = None;
        let outcome = store.refresh(current, &mut |latest| {
            let result = (|| {
                self.guard_store_credentials(store.origin(), &latest)?;
                original.require_same_session(&latest)?;
                rejected = latest.clone();
                if latest.access_token != original.access_token {
                    return Ok(latest);
                }
                let fingerprint = Sha256::digest(latest.refresh_token.as_bytes()).into();
                if !blocked_refresh_tokens()
                    .lock()
                    .expect("refresh token gate")
                    .insert(fingerprint)
                {
                    return Err(invalid_token_error());
                }
                attempted_token = Some(fingerprint);
                let (value, status) = self.invoke_once(
                    REFRESH_OPERATION,
                    &serde_json::json!({ "refresh_token": latest.refresh_token }),
                    None,
                    Some(&mut refresh_rejected),
                )?;
                read_credentials(&value, "invalid refresh response")
                    .and_then(|credentials| {
                        original
                            .require_same_session(&credentials)
                            .map_err(|_| ClientError::local("invalid refresh response".into()))?;
                        Ok(credentials)
                    })
                    .map_err(|mut error| {
                        error.status = Some(status);
                        error
                    })
            })();
            if let Err(error) = &result {
                callback_error = Some(error.clone());
            }
            result
        });
        match outcome {
            Ok(refreshed) => {
                self.guard_store_credentials(store.origin(), &refreshed)?;
                original.require_same_session(&refreshed)?;
                if let Some(fingerprint) = attempted_token {
                    blocked_refresh_tokens()
                        .lock()
                        .expect("refresh token gate")
                        .remove(&fingerprint);
                }
                Ok(refreshed.access_token)
            }
            Err(error) => {
                if refresh_rejected {
                    store.clear(&rejected)?;
                    *confirmed_rejection = true;
                    if let Some(fingerprint) = attempted_token {
                        blocked_refresh_tokens()
                            .lock()
                            .expect("refresh token gate")
                            .remove(&fingerprint);
                    }
                }
                if callback_error.is_none() && store.is_device() {
                    return Err(error);
                }
                Err(callback_error.unwrap_or_else(|| {
                    let mut error = session_refresh_failed();
                    if attempted_token.is_some() {
                        error.code = "failed_precondition".into();
                        error.outcome_unknown = true;
                    }
                    error
                }))
            }
        }
    }

    fn invoke_once(
        &self,
        operation: &str,
        input: &Value,
        bearer: Option<&str>,
        rejected: Option<&mut bool>,
    ) -> Result<(Value, u16), ClientError> {
        if !valid_operation_name(operation) {
            return Err(ClientError::local("invalid operation name".into()));
        }
        let body = serde_json::to_vec(input)
            .map_err(|_| ClientError::local("invalid operation request".into()))?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err(ClientError::local(
                "The request is too large. Reduce the submitted data and try again.".into(),
            ));
        }
        let mut request = self
            .agent
            .post(format!("{}/{}", self.origin, operation))
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::Sending {
            refresh: operation == REFRESH_OPERATION,
        });
        let response = request
            .send(body)
            .map_err(|error| {
                let mut failure = ClientError::local(
                    "Could not complete the request. Check your connection and confirm the operation outcome before trying again.".into(),
                );
                if matches!(error, ureq::Error::Timeout(_)) { failure.code = "deadline_exceeded".into(); }
                failure.connection_lost = match error {
                    ureq::Error::HostNotFound => true,
                    ureq::Error::Io(error) => matches!(
                        error.kind(),
                        std::io::ErrorKind::NetworkDown
                            | std::io::ErrorKind::NetworkUnreachable
                            | std::io::ErrorKind::HostUnreachable
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::TimedOut
                    ),
                    _ => false,
                };
                failure.outcome_unknown = true;
                failure
            })?;
        let status = response.status().as_u16();
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::Response { status });
        #[cfg(feature = "conformance")]
        let retention = if self.origin.starts_with("http:") {
            Some(256 << 10)
        } else {
            None
        };
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::Transport {
            phase: "headers",
            bytes: 0,
            retained: retention,
        });
        if (300..400).contains(&status) {
            #[cfg(feature = "conformance")]
            conformance::emit(conformance::Event::Transport {
                phase: "cancel-requested",
                bytes: 0,
                retained: Some(0),
            });
            drop(response);
            #[cfg(feature = "conformance")]
            {
                conformance::emit(conformance::Event::Transport {
                    phase: "reader-closed",
                    bytes: 0,
                    retained: Some(0),
                });
                conformance::emit(conformance::Event::ResponseComplete);
            }
            return Err(ClientError::new("internal", Some(status), true));
        }
        let reader = response.into_body().into_reader();
        let mut data = Vec::new();
        let mut reader = reader.take((MAX_RESPONSE_BYTES + 1) as u64);
        let result = read_response(&mut reader, &mut data);
        #[cfg(feature = "conformance")]
        if result.is_err() || data.len() > MAX_RESPONSE_BYTES {
            conformance::emit(conformance::Event::Transport {
                phase: "cancel-requested",
                bytes: 0,
                retained: Some(data.capacity()),
            });
        }
        drop(reader);
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::Transport {
            phase: "reader-closed",
            bytes: 0,
            retained: Some(data.capacity()),
        });
        result.map_err(|error| {
            let mut failure = ClientError::local(
                "Could not read the response. Confirm the operation outcome before trying again."
                    .into(),
            );
            if error.kind() == std::io::ErrorKind::TimedOut
                || matches!(ureq::Error::from(error), ureq::Error::Timeout(_))
            {
                failure.code = "deadline_exceeded".into();
            }
            failure.status = Some(status);
            failure.outcome_unknown = true;
            failure
        })?;
        if data.len() > MAX_RESPONSE_BYTES {
            let mut failure = ClientError::local("The response is too large. The operation may have completed; confirm its outcome before requesting less data.".into());
            failure.status = Some(status);
            failure.outcome_unknown = true;
            return Err(failure);
        }
        #[cfg(feature = "conformance")]
        conformance::emit(conformance::Event::ResponseComplete);
        let value: Value = serde_json::from_slice(&data)
            .map_err(|_| ClientError::new("internal", Some(status), true))?;
        if !(200..300).contains(&status) {
            let code = match value.get("error").and_then(Value::as_str) {
                Some(code) if valid_error_code(code) => {
                    if status == 401
                        && let Some(rejected) = rejected
                    {
                        *rejected = true;
                    }
                    code.to_owned()
                }
                _ => return Err(ClientError::new("internal", Some(status), true)),
            };
            let response_message = value
                .get("message")
                .and_then(Value::as_str)
                .filter(|message| valid_message(message))
                .map(str::to_owned);
            let fields = if code == "invalid_input" {
                value
                    .get("fields")
                    .filter(|value| value.as_array().is_some_and(|items| items.len() <= 32))
                    .and_then(|value| Vec::<FieldError>::deserialize(value).ok())
                    .filter(|fields| valid_fields(fields, None))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut error = ClientError::remote(OperationError {
                code,
                status,
                response_message,
                fields,
            });
            error.outcome_unknown = operation == REFRESH_OPERATION
                && self.session.is_some()
                && (status == 429 || status >= 500);
            return Err(error);
        }
        if operation == "auth.verify_email"
            && value.get("email_verified").and_then(Value::as_bool) != Some(true)
        {
            return Err(ClientError::new("internal", Some(status), true));
        }
        Ok((value, status))
    }

    /// Rejects any credential use unless the store is bound to this client's
    /// origin and the opaque tokens are well-formed. This runs before attach
    /// and before every credential read or refresh, so one store can never
    /// send its credentials to any other deployment origin.
    fn guard_store_credentials(
        &self,
        origin: String,
        credentials: &SessionCredentials,
    ) -> Result<(), ClientError> {
        let bound = validate_origin(&origin)?;
        if bound != self.origin {
            return Err(ClientError::local(
                "session store is bound to a different origin".into(),
            ));
        }
        if !credentials.is_empty()
            && (!valid_token(&credentials.access_token) || !valid_token(&credentials.refresh_token))
        {
            return Err(ClientError::local("invalid session credential".into()));
        }
        Ok(())
    }
}

// Preserve std 1.99's read_to_end growth and initialized-read sizes while exposing Vec capacity.
fn read_response(reader: &mut impl Read, data: &mut Vec<u8>) -> std::io::Result<()> {
    let mut probe = [0; 32];
    let mut max_read = 8192usize;
    let mut initialized = 0;
    loop {
        let length = data.len();
        let result = if data.is_empty() {
            reader.read(&mut probe).inspect(|&count| {
                data.extend_from_slice(&probe[..count]);
            })
        } else {
            if data.capacity() - length < 32 {
                data.try_reserve(32)?;
                initialized = length;
            }
            let amount = if initialized > length + 32 {
                initialized - length
            } else {
                max_read.min(data.capacity() - length)
            };
            // SAFETY: the previous initialized span is still valid after truncation.
            unsafe {
                data.set_len(initialized.min(length + amount).max(length));
            }
            data.resize(length + amount, 0);
            let result = reader.read(&mut data[length..]);
            data.truncate(length + result.as_ref().copied().unwrap_or(0));
            initialized = length + amount;
            result
        };
        let count = match result {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        #[cfg(feature = "conformance")]
        if count > 0 {
            conformance::emit(conformance::Event::Transport {
                phase: "read",
                bytes: count,
                retained: Some(data.capacity()),
            });
            if data.len() > MAX_RESPONSE_BYTES {
                conformance::emit(conformance::Event::Transport {
                    phase: "limit",
                    bytes: 0,
                    retained: Some(data.capacity()),
                });
            }
        }
        if count == 0 {
            return Ok(());
        }
        if count == max_read {
            max_read = max_read.saturating_mul(2);
        }
    }
}

/// Serializes a generated input struct into the transport envelope.
pub fn encode_input<T: serde::Serialize>(input: &T) -> Result<Value, ClientError> {
    serde_json::to_value(input).map_err(|_| ClientError::local("invalid operation request".into()))
}

/// Decodes a response into a generated output struct, rejecting missing,
/// null, or mistyped required fields.
pub fn decode_output<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ClientError> {
    serde_json::from_value(value)
        .map_err(|_| ClientError::local("invalid operation response field".into()))
}

#[doc(hidden)]
pub fn read_output<T: serde::de::DeserializeOwned + serde::Serialize>(
    transport: &dyn Transport,
    operation: &str,
    input: &Value,
    revision: &str,
    public: bool,
) -> Result<(T, ReadMetadata), ClientError> {
    let mut output = None;
    let metadata =
        transport.invoke_offline_read(operation, input, revision, public, &mut |wire| {
            let decoded = decode_output::<T>(wire)?;
            let declared = serde_json::to_value(&decoded)
                .map_err(|_| ClientError::local("invalid operation response field".into()))?;
            output = Some(decoded);
            Ok(declared)
        })?;
    let output =
        output.ok_or_else(|| ClientError::local("invalid operation response field".into()))?;
    Ok((output, metadata))
}

#[derive(Default)]
struct RefreshFlights {
    logout_generation: Mutex<u64>,
    map: Mutex<HashMap<String, Arc<Flight>>>,
    #[cfg(test)]
    joined: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

// No eviction: another store may still hold a token whose consumption is unknown.
fn blocked_refresh_tokens() -> &'static Mutex<HashSet<[u8; 32]>> {
    static TOKENS: OnceLock<Mutex<HashSet<[u8; 32]>>> = OnceLock::new();
    TOKENS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn invalid_token_error() -> ClientError {
    ClientError::new("unauthenticated", None, false)
}

fn session_refresh_failed() -> ClientError {
    ClientError::local("session refresh failed".into())
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "The session integration suite supplies the join observer."
)]
pub(crate) fn observe_refresh_joins(
    store: &Arc<dyn SessionStore>,
    observer: std::sync::mpsc::Sender<()>,
) {
    *store_flights(store).joined.lock().expect("join observer") = Some(observer);
}

type SharedRefreshFlights = Vec<(Weak<dyn SessionStore>, Arc<RefreshFlights>)>;
static STORE_FLIGHTS: OnceLock<Mutex<SharedRefreshFlights>> = OnceLock::new();

/// Returns the refresh flight table bound to one session store, so every
/// client using the same store shares a single-flight rotation.
fn store_flights(store: &Arc<dyn SessionStore>) -> Arc<RefreshFlights> {
    let table = STORE_FLIGHTS.get_or_init(|| Mutex::new(Vec::new()));
    let mut entries = table.lock().expect("store flight table");
    entries.retain(|(known, _)| known.upgrade().is_some());
    for (known, flights) in entries.iter() {
        if Weak::ptr_eq(known, &Arc::downgrade(store)) {
            return flights.clone();
        }
    }
    let flights = Arc::new(RefreshFlights::default());
    entries.push((Arc::downgrade(store), flights.clone()));
    flights
}

struct Flight {
    state: Mutex<Option<Result<String, ClientError>>>,
    signal: Condvar,
}

impl Default for Flight {
    fn default() -> Self {
        Self {
            state: Mutex::new(None),
            signal: Condvar::new(),
        }
    }
}

impl Flight {
    fn finish(&self, result: Result<String, ClientError>) {
        let mut state = self.state.lock().expect("refresh flight state");
        *state = Some(result);
        self.signal.notify_all();
    }

    fn result(&self) -> Result<String, ClientError> {
        let mut state = self.state.lock().expect("refresh flight state");
        while state.is_none() {
            state = self.signal.wait(state).expect("refresh flight state");
        }
        state.as_ref().expect("refresh flight result").clone()
    }
}

fn validate_origin(origin: &str) -> Result<String, ClientError> {
    let invalid =
        || ClientError::local("operation endpoint must be an HTTPS or loopback HTTP origin".into());
    if origin.contains(['?', '#']) {
        // Reject even empty markers before URI parsing can discard them.
        return Err(invalid());
    }
    let uri: ureq::http::Uri = origin.parse().map_err(|_| invalid())?;
    let scheme = uri.scheme_str().unwrap_or_default();
    let authority = uri.authority().ok_or_else(invalid)?;
    if authority.as_str().contains('@') {
        return Err(invalid());
    }
    let host = authority.host();
    let secure = scheme == "https"
        || (scheme == "http"
            && (host == "[::1]" || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())));
    if !secure || uri.path() != "/" || uri.query().is_some() {
        return Err(invalid());
    }
    Ok(format!("{}://{}", scheme, authority))
}

fn read_credentials(
    value: &Value,
    invalid_message: &str,
) -> Result<SessionCredentials, ClientError> {
    let credentials = SessionCredentials::deserialize(value)
        .map_err(|_| ClientError::local(invalid_message.into()))?;
    if !valid_token(&credentials.access_token)
        || !valid_token(&credentials.refresh_token)
        || credentials.expires_at.is_empty()
        || credentials.refresh_expires_at.is_empty()
        || credentials.user_id.is_empty()
        || credentials.session_id.is_empty()
    {
        return Err(ClientError::local(invalid_message.into()));
    }
    Ok(credentials)
}

fn valid_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn valid_operation_name(operation: &str) -> bool {
    let segments: Vec<&str> = operation.split('.').collect();
    segments.len() == 2 && segments.iter().all(|segment| valid_segment(segment))
}

fn valid_segment(segment: &str) -> bool {
    let mut characters = segment.chars();
    match characters.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    characters.all(|character| {
        character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
    })
}

#[cfg(test)]
#[path = "device/tests.rs"]
mod device_tests;

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn default_http_timeout_is_thirty_seconds() {
        let transport = HttpTransport::new("https://example.com", None).unwrap();
        assert_eq!(
            transport.agent.config().timeouts().global,
            Some(Duration::from_millis(30_000))
        );
    }
}

#[cfg(test)]
mod logout_snapshot_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct EmptyStore {
        this: Weak<EmptyStore>,
        check_snapshot: AtomicBool,
    }

    impl SessionStore for EmptyStore {
        fn bound_origin(&self) -> String {
            "http://127.0.0.1:1".into()
        }

        fn credentials(&self) -> SessionCredentials {
            if self.check_snapshot.load(Ordering::Relaxed) {
                let owner: Arc<dyn SessionStore> = self.this.upgrade().unwrap();
                assert!(store_flights(&owner).logout_generation.try_lock().is_err());
            }
            SessionCredentials::empty()
        }

        fn refresh(
            &self,
            _: &mut dyn FnMut(SessionCredentials) -> Result<SessionCredentials, ClientError>,
        ) -> Result<SessionCredentials, ClientError> {
            unreachable!("an empty protected logout cannot refresh")
        }

        fn clear(&self, _: &SessionCredentials) {
            unreachable!("an empty protected logout has no credentials to clear")
        }
    }

    #[test]
    fn logout_reads_custom_credentials_while_holding_the_verification_fence() {
        let store = Arc::new_cyclic(|this| EmptyStore {
            this: this.clone(),
            check_snapshot: AtomicBool::new(false),
        });
        let transport = HttpTransport::new(&store.bound_origin(), None)
            .unwrap()
            .with_session(store.clone())
            .unwrap();
        store.check_snapshot.store(true, Ordering::Relaxed);
        let error = transport
            .invoke("auth.logout", &serde_json::json!({}))
            .unwrap_err();
        assert_eq!(error.code, "unauthenticated");
    }
}
