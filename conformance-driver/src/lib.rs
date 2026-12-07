pub mod protocol;
#[cfg(feature = "required-auth")]
mod required_auth;
mod session;
#[cfg(feature = "conformance")]
mod transport;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
#[cfg(feature = "conformance")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

#[cfg(test)]
use chickinfry::client;
use chickinfry::client::{ClientError, HttpTransport};
use serde_json::{Value, json};

#[cfg(feature = "realtime")]
mod realtime;

use protocol::{Error, Message, Request, Response, Result};
use session::{Credentials, Store};

#[cfg(feature = "sdk")]
use chickinfry_client_auth as auth_sdk;
#[cfg(feature = "sdk")]
use chickinfry_client_empty_session as empty_session_sdk;
#[cfg(feature = "sdk")]
use chickinfry_client_plain as plain_sdk;
#[cfg(feature = "required-auth")]
use chickinfry_client_required_auth as required_auth_sdk;

#[derive(Clone, Copy)]
enum Fixture {
    Plain,
    Auth,
    EmptySession,
    #[cfg(feature = "required-auth")]
    RequiredAuth,
}

impl Fixture {
    fn read(args: &Value) -> Result<Self> {
        match protocol::string(args, "fixture")? {
            "plain" => Ok(Self::Plain),
            "auth" => Ok(Self::Auth),
            "emptySession" => Ok(Self::EmptySession),
            #[cfg(feature = "required-auth")]
            "requiredAuth" => Ok(Self::RequiredAuth),
            _ => Err(Error::driver("invalid_args")),
        }
    }
}

#[cfg(feature = "sdk")]
enum Bridge {
    Plain(plain_sdk::Client),
    Auth(auth_sdk::Client),
    EmptySession(empty_session_sdk::Client),
    #[cfg(feature = "required-auth")]
    RequiredAuth(required_auth_sdk::Client),
}

struct Handle {
    transport: HttpTransport,
    #[cfg(feature = "conformance")]
    store: Option<Arc<Store>>,
    #[cfg(feature = "sdk")]
    sdk: Bridge,
    fixture: Fixture,
}

impl Handle {
    fn new(transport: HttpTransport, store: Option<Arc<Store>>, fixture: Fixture) -> Self {
        let _ = &store;
        Self {
            #[cfg(feature = "sdk")]
            sdk: match fixture {
                Fixture::Plain => Bridge::Plain(plain_sdk::create_client(transport.clone())),
                Fixture::Auth => Bridge::Auth(auth_sdk::create_client(transport.clone())),
                Fixture::EmptySession => {
                    Bridge::EmptySession(empty_session_sdk::create_client(transport.clone()))
                }
                #[cfg(feature = "required-auth")]
                Fixture::RequiredAuth => {
                    Bridge::RequiredAuth(required_auth_sdk::create_client(transport.clone()))
                }
            },
            fixture,
            transport,
            #[cfg(feature = "conformance")]
            store,
        }
    }
}

#[derive(Clone)]
struct Barrier {
    #[cfg(feature = "conformance")]
    reference: String,
    point: String,
    participants: HashSet<String>,
    arrivals: HashSet<String>,
}

struct Pending {
    sender: mpsc::Sender<Result<Value>>,
    barrier: String,
}

#[derive(Default)]
struct PendingState {
    closed: bool,
    requests: HashMap<String, Pending>,
}

struct State<W> {
    #[cfg(feature = "realtime")]
    realtime: Mutex<Option<Arc<realtime::Trial>>>,
    output: Mutex<W>,
    refs: Arc<Credentials>,
    clients: Mutex<HashMap<String, Arc<Handle>>>,
    stores: Mutex<HashMap<String, Arc<Store>>>,
    barriers: Mutex<HashMap<String, Barrier>>,
    pending: Mutex<PendingState>,
    #[cfg(feature = "conformance")]
    next_id: AtomicU64,
    failed: AtomicBool,
    #[cfg(feature = "conformance")]
    transports: Mutex<transport::Log>,
}

fn capabilities() -> Vec<&'static str> {
    let mut values = vec!["client.create", "client.copy", "session.store"];
    if cfg!(all(feature = "sdk", feature = "conformance")) {
        values.push("client.call");
    }
    if cfg!(all(feature = "sdk", feature = "conformance")) {
        values.extend(["barrier", "session.trace", "client.transport"]);
    }
    if cfg!(feature = "realtime") {
        values.push("realtime-v1");
    }
    values
}

impl<W: Write + Send + 'static> State<W> {
    fn new(output: W, refs: Arc<Credentials>) -> Self {
        Self {
            #[cfg(feature = "realtime")]
            realtime: Mutex::new(None),
            output: Mutex::new(output),
            refs,
            clients: Mutex::new(HashMap::new()),
            stores: Mutex::new(HashMap::new()),
            barriers: Mutex::new(HashMap::new()),
            pending: Mutex::new(PendingState::default()),
            #[cfg(feature = "conformance")]
            next_id: AtomicU64::new(1),
            failed: AtomicBool::new(false),
            #[cfg(feature = "conformance")]
            transports: Mutex::new(transport::Log::default()),
        }
    }

    fn output(&self, value: &Value) -> Result<()> {
        let line = serde_json::to_vec(value).map_err(|_| Error::driver("driver_failed"))?;
        if line.len() > protocol::MAX_LINE {
            return Err(Error::driver("protocol_violation"));
        }
        if self.refs.contains_secret(
            std::str::from_utf8(&line).map_err(|_| Error::driver("driver_failed"))?,
        ) {
            return Err(Error::driver("driver_failed"));
        }
        let mut output = self.output.lock().unwrap();
        output
            .write_all(&line)
            .and_then(|_| output.write_all(b"\n"))
            .and_then(|_| output.flush())
            .map_err(|_| Error::driver("driver_failed"))
    }

    fn reply(&self, id: &str, outcome: Result<Value>) {
        let value = match outcome {
            Ok(value) => json!({"id": id, "result": value, "error": null}),
            Err(error) => json!({"id": id, "result": null, "error": error}),
        };
        if self.output(&value).is_err() {
            self.failed.store(true, Ordering::SeqCst);
        }
    }

    fn store(&self, args: &Value) -> Result<Arc<Store>> {
        self.stores
            .lock()
            .unwrap()
            .get(protocol::reference(args, "storeRef")?)
            .cloned()
            .ok_or_else(|| Error::driver("invalid_reference"))
    }

    fn client(&self, reference: &str) -> Result<Arc<Handle>> {
        self.clients
            .lock()
            .unwrap()
            .get(reference)
            .cloned()
            .ok_or_else(|| Error::driver("invalid_reference"))
    }

    fn execute(self: &Arc<Self>, request: &Request) -> Result<Value> {
        let args = &request.args;
        match request.command.as_str() {
            "client.create" => {
                let fixture = Fixture::read(args)?;
                if args.get("transport").is_some()
                    && (!cfg!(feature = "realtime")
                        || protocol::string(args, "caseId")? != "RT-DX-01"
                        || protocol::string(args, "transport")? != "plain"
                        || !matches!(fixture, Fixture::Plain))
                {
                    return Err(Error::driver("invalid_args"));
                }
                let reference = protocol::reference(args, "clientRef")?;
                if self.clients.lock().unwrap().contains_key(reference) {
                    return Err(Error::driver("protocol_violation"));
                }
                let origin = protocol::string(args, "origin")?;
                let timeout = Duration::from_millis(protocol::millis(args, "requestTimeoutMs")?);
                let network_requests = Arc::new(std::sync::atomic::AtomicU64::new(0));
                #[cfg(feature = "conformance")]
                let construction = {
                    let counter = network_requests.clone();
                    chickinfry::client::conformance::observe(
                        Arc::new(move |event| {
                            if matches!(
                                event,
                                chickinfry::client::conformance::Event::Resolving
                                    | chickinfry::client::conformance::Event::Sending { .. }
                            ) {
                                counter.fetch_add(1, Ordering::SeqCst);
                            }
                        }),
                        || HttpTransport::new(origin, Some(timeout)),
                    )
                };
                #[cfg(not(feature = "conformance"))]
                let construction = HttpTransport::new(origin, Some(timeout));
                let count = network_requests.load(Ordering::SeqCst);
                let mut transport = construction.map_err(|error| {
                    let mut error = sdk_error(error);
                    error.constructor_network_requests = Some(count);
                    error
                })?;
                if args.get("storeRef").is_some() && args.get("bearerRef").is_some() {
                    return Err(Error::driver("invalid_args"));
                }
                if args.get("deviceDir").is_some() {
                    let path = std::path::PathBuf::from(protocol::string(args, "deviceDir")?);
                    let cwd =
                        std::env::current_dir().map_err(|_| Error::driver("driver_failed"))?;
                    if path != cwd.join("signup-device")
                        || protocol::string(args, "caseId")? != "C-11"
                        || protocol::string(args, "fixture")? != "requiredAuth"
                        || args.get("storeRef").is_some()
                        || args.get("bearerRef").is_some()
                    {
                        return Err(Error::driver("invalid_args"));
                    }
                    transport = transport
                        .with_persist(chickinfry::client::Persist::Dir(path))
                        .map_err(sdk_error)?
                        .with_device_scope("conformance", "conformance", "default")
                        .map_err(sdk_error)?;
                }
                let store = if args.get("storeRef").is_some() {
                    let store = self.store(args)?;
                    transport = transport.with_session(store.clone()).map_err(sdk_error)?;
                    Some(store)
                } else {
                    None
                };
                if args.get("bearerRef").is_some() {
                    transport = transport
                        .with_bearer(&self.refs.get(protocol::reference(args, "bearerRef")?)?)
                        .map_err(sdk_error)?;
                }
                self.clients.lock().unwrap().insert(
                    reference.into(),
                    Arc::new(Handle::new(transport, store, fixture)),
                );
                Ok(json!({"clientRef": reference, "constructorNetworkRequests": count}))
            }
            "client.copy" => {
                let reference = protocol::reference(args, "clientRef")?;
                if self.clients.lock().unwrap().contains_key(reference) {
                    return Err(Error::driver("protocol_violation"));
                }
                let source = self.client(protocol::reference(args, "sourceClientRef")?)?;
                let token = self.refs.get(protocol::reference(args, "bearerRef")?)?;
                let transport = source.transport.with_bearer(&token).map_err(sdk_error)?;
                self.clients.lock().unwrap().insert(
                    reference.into(),
                    Arc::new(Handle::new(transport, None, source.fixture)),
                );
                Ok(json!({"clientRef": reference}))
            }
            "session.store.create" => {
                let reference = protocol::reference(args, "storeRef")?;
                if self.stores.lock().unwrap().contains_key(reference) {
                    return Err(Error::driver("protocol_violation"));
                }
                let origin = protocol::string(args, "origin")?;
                let fields = ["recordRef", "accessRef", "refreshRef"];
                let supplied = fields
                    .iter()
                    .filter(|field| args.get(**field).is_some())
                    .count();
                if supplied != 0 && supplied != fields.len() {
                    return Err(Error::driver("invalid_args"));
                }
                let store = Arc::new(Store::new(self.refs.clone(), origin)?);
                if supplied != 0 {
                    store.write(
                        protocol::reference(args, "recordRef")?,
                        protocol::reference(args, "accessRef")?,
                        protocol::reference(args, "refreshRef")?,
                        Some(origin),
                    )?;
                }
                let revision = store.read(false)?["revision"].clone();
                self.stores.lock().unwrap().insert(reference.into(), store);
                Ok(json!({"storeRef": reference, "revision": revision}))
            }
            "session.store.write" => self.store(args)?.write(
                protocol::reference(args, "recordRef")?,
                protocol::reference(args, "accessRef")?,
                protocol::reference(args, "refreshRef")?,
                None,
            ),
            #[cfg(feature = "conformance")]
            "signup.store.read" | "signup.store.expire" => {
                if protocol::string(args, "caseId")? != "C-11" {
                    return Err(Error::driver("invalid_args"));
                }
                let client = self.client(protocol::reference(args, "clientRef")?)?;
                let attempts = chickinfry::client::conformance::signup_fixture(
                    &client.transport,
                    request.command == "signup.store.expire",
                )
                .map_err(sdk_error)?;
                Ok(json!({"attempts": attempts}))
            }
            "session.store.read" => {
                let trace = args
                    .get("includeTrace")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| Error::driver("invalid_args"))?;
                if trace && !cfg!(all(feature = "sdk", feature = "conformance")) {
                    return Err(Error::driver("unimplemented"));
                }
                self.store(args)?.read(trace)
            }
            "barrier.arm" => {
                if !cfg!(all(feature = "sdk", feature = "conformance")) {
                    return Err(Error::driver("unimplemented"));
                }
                let reference = protocol::reference(args, "barrierRef")?;
                let point = protocol::string(args, "point")?;
                if !["sdk-entered", "both-originals-rejected", "refresh-joined"].contains(&point) {
                    return Err(Error::driver("unimplemented"));
                }
                let participants = args
                    .get("participants")
                    .and_then(Value::as_array)
                    .ok_or_else(|| Error::driver("invalid_args"))?;
                let mut ids = HashSet::new();
                for id in participants {
                    let id = id
                        .as_str()
                        .filter(|v| v.starts_with("c:") && v.len() > 2 && protocol::name(v))
                        .ok_or_else(|| Error::driver("invalid_args"))?;
                    if !ids.insert(id.to_owned()) {
                        return Err(Error::driver("protocol_violation"));
                    }
                }
                if ids.is_empty() {
                    return Err(Error::driver("invalid_args"));
                }
                let mut barriers = self.barriers.lock().unwrap();
                if barriers.contains_key(reference)
                    || barriers.values().any(|b| {
                        b.point == point && b.participants.iter().any(|id| ids.contains(id))
                    })
                {
                    return Err(Error::driver("protocol_violation"));
                }
                barriers.insert(
                    reference.into(),
                    Barrier {
                        #[cfg(feature = "conformance")]
                        reference: reference.into(),
                        point: point.into(),
                        participants: ids,
                        arrivals: HashSet::new(),
                    },
                );
                Ok(json!({"barrierRef": reference, "state": "armed"}))
            }
            "client.observe" => {
                let id = protocol::reference(args, "callId")?;
                if !id.starts_with("c:") || id.len() <= 2 {
                    return Err(Error::driver("invalid_args"));
                }
                let after = args
                    .get("afterSequence")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| Error::driver("invalid_args"))?;
                if !cfg!(all(feature = "sdk", feature = "conformance")) {
                    return Err(Error::driver("unimplemented"));
                }
                #[cfg(feature = "conformance")]
                return self.transports.lock().unwrap().snapshot(id, after);
                #[cfg(not(feature = "conformance"))]
                {
                    let _ = after;
                    Err(Error::driver("unimplemented"))
                }
            }
            #[cfg(feature = "realtime")]
            "realtime.start" => {
                let handle = self.client(protocol::reference(args, "clientRef")?)?;
                let trial = realtime::Trial::new(handle);
                let mut current = self.realtime.lock().unwrap();
                if current.is_some() {
                    return Err(Error::driver("invalid_args"));
                }
                let response = trial.start(args)?;
                *current = Some(trial);
                Ok(response)
            }
            #[cfg(feature = "realtime")]
            name if name.starts_with("realtime.") => {
                let trial = self
                    .realtime
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| Error::driver("invalid_reference"))?;
                trial.command(name, args)
            }
            "client.call" => self.call(request),
            _ => Err(Error::driver("unimplemented")),
        }
    }

    fn call(self: &Arc<Self>, request: &Request) -> Result<Value> {
        if !cfg!(all(feature = "sdk", feature = "conformance")) {
            return Err(Error::driver("unimplemented"));
        }
        let handle = self.client(protocol::reference(&request.args, "clientRef")?)?;
        let operation = protocol::string(&request.args, "operation")?;
        let fields: &[&str] = match (handle.fixture, operation) {
            (_, "probe.echo") => &["wire_value"],
            (_, "probe.identify") => &["id"],
            (_, "probe.list")
            | (Fixture::Auth, "auth.session" | "auth.logout")
            | (Fixture::EmptySession, "auth.logout") => &[],
            (Fixture::Auth, "auth.refresh") => &["refresh_token"],
            (Fixture::Auth, "auth.signin" | "auth.signup")
            | (Fixture::EmptySession, "auth.signin") => &["email", "password"],
            #[cfg(feature = "required-auth")]
            (Fixture::RequiredAuth, "auth.signin" | "auth.signup") => &["email", "password"],
            #[cfg(feature = "required-auth")]
            (Fixture::RequiredAuth, "auth.logout") => &[],
            #[cfg(feature = "required-auth")]
            (Fixture::RequiredAuth, "auth.send_verification_email") => &["attempt", "email"],
            #[cfg(feature = "required-auth")]
            (Fixture::RequiredAuth, "auth.verify_email") => &["code", "attempt", "email"],
            _ => return Err(Error::driver("unimplemented")),
        };
        let mut input = request
            .args
            .get("input")
            .cloned()
            .ok_or_else(|| Error::driver("invalid_args"))?;
        if let Some(refs) = request.args.get("inputRefs") {
            for (field, reference) in refs
                .as_object()
                .ok_or_else(|| Error::driver("invalid_args"))?
            {
                let reference = reference
                    .as_str()
                    .filter(|v| protocol::name(v))
                    .ok_or_else(|| Error::driver("invalid_args"))?;
                if input.get(field).is_some() {
                    return Err(Error::driver("invalid_args"));
                }
                input
                    .as_object_mut()
                    .ok_or_else(|| Error::driver("invalid_args"))?
                    .insert(field.clone(), self.refs.get(reference)?.into());
            }
        }
        protocol::fields(&input, fields, false).map_err(|_| Error::driver("invalid_args"))?;
        let optional_target = matches!(
            operation,
            "auth.send_verification_email" | "auth.verify_email"
        );
        for field in fields {
            if optional_target && ["attempt", "email"].contains(field) && input.get(field).is_none()
            {
                continue;
            }
            protocol::string(&input, field)?;
        }
        if let Some(refs) = request.args.get("outputRefs") {
            let refs = refs
                .as_object()
                .ok_or_else(|| Error::driver("invalid_args"))?;
            for (field, name) in refs {
                if ![
                    "wire_value",
                    "observed_at",
                    "id",
                    "email",
                    "status",
                    "access_token",
                    "refresh_token",
                    "expires_at",
                    "refresh_expires_at",
                    "user_id",
                    "session_id",
                    "attempt",
                ]
                .contains(&field.as_str())
                    || !name.as_str().is_some_and(protocol::name)
                {
                    return Err(Error::driver("invalid_args"));
                }
            }
        }
        let deadline =
            Instant::now() + Duration::from_millis(protocol::millis(&request.args, "timeoutMs")?);
        #[cfg(feature = "conformance")]
        self.transports
            .lock()
            .unwrap()
            .start(&request.id, handle.store.is_some());
        let observations = Arc::new(Mutex::new(CallObservations::default()));
        let observer = observations.clone();
        let state = self.clone();
        let id = request.id.clone();
        let case_id = protocol::reference(&request.args, "caseId")?.to_owned();
        #[cfg(feature = "conformance")]
        let execute = || {
            chickinfry::client::conformance::observe(
                Arc::new(move |event| {
                    use chickinfry::client::conformance::Event;
                    state.transports.lock().unwrap().event(&id, &event);
                    let mut facts = json!({});
                    let point = match event {
                        Event::Entered => {
                            facts = json!({"entered":true});
                            Some("sdk-entered")
                        }
                        Event::OriginalRejected { .. } => {
                            facts = json!({"httpStatus":401});
                            Some("both-originals-rejected")
                        }
                        Event::RefreshParticipation {
                            leader,
                            refresh_ref,
                        } => {
                            if leader {
                                observer.lock().unwrap().leader_refresh_ref = Some(refresh_ref);
                                None
                            } else {
                                facts = json!({"refreshRef":format!("refresh:{refresh_ref}")});
                                Some("refresh-joined")
                            }
                        }
                        Event::AwaitingResponse => {
                            let mut observed = observer.lock().unwrap();
                            if observed.refresh
                                && let Some(refresh_ref) = observed.leader_refresh_ref.take()
                            {
                                facts = json!({"refreshRef":format!("refresh:{refresh_ref}")});
                                Some("refresh-joined")
                            } else {
                                None
                            }
                        }
                        Event::Sending { refresh } => {
                            observer.lock().unwrap().refresh = refresh;
                            let mut o = observer.lock().unwrap();
                            o.outcome_unknown = false;
                            o.http_status = None;
                            None
                        }
                        Event::Transmitting => {
                            observer.lock().unwrap().outcome_unknown = true;
                            None
                        }
                        Event::Response { status } => {
                            observer.lock().unwrap().http_status = Some(status);
                            None
                        }
                        Event::Resolving
                        | Event::TransportClosed
                        | Event::Transport { .. }
                        | Event::SessionClearing => None,
                        Event::SessionSaved => None,
                        Event::ResponseComplete => {
                            observer.lock().unwrap().outcome_unknown = false;
                            None
                        }
                    };
                    if let Some(point) = point
                        && let Err(error) = state.arrive(&id, &case_id, point, facts, deadline)
                    {
                        observer.lock().unwrap().error = Some(error);
                        // Stop this execution after a failed observation; never make an extra request.
                        std::panic::panic_any(ObservationFailed);
                    }
                }),
                || typed_call(&handle, operation, &input),
            )
        };
        #[cfg(not(feature = "conformance"))]
        let execute = || {
            let _ = (&observer, &state, &id, &case_id, deadline);
            typed_call(&handle, operation, &input)
        };
        let outcome = session::with_call(&request.id, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(execute))
        });
        #[cfg(feature = "conformance")]
        self.transports.lock().unwrap().finish(&request.id);
        let observed = observations.lock().unwrap();
        if let Some(error) = &observed.error {
            return Err(error.clone());
        }
        let outcome = outcome.map_err(|_| Error::driver("driver_failed"))?;
        let mut output = outcome.map_err(|error| {
            let mut error = sdk_error(error);
            if error.http_status.is_none() {
                error.http_status = observed.http_status;
            }
            error.outcome_unknown = Some(
                observed.outcome_unknown
                    || observed.refresh
                        && observed.http_status.is_some_and(|status| {
                            status == 429 || status >= 500 || (200..300).contains(&status)
                        }),
            );
            error
        })?;
        self.refs.observe_output(&output);
        let mut refs = serde_json::Map::new();
        if let Some(names) = request.args.get("outputRefs") {
            for (field, name) in names
                .as_object()
                .ok_or_else(|| Error::driver("invalid_args"))?
            {
                let name = name
                    .as_str()
                    .filter(|v| protocol::name(v))
                    .ok_or_else(|| Error::driver("invalid_args"))?;
                let value = output
                    .get(field)
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::driver("invalid_args"))?;
                self.refs.register(name, value)?;
                refs.insert(field.clone(), name.into());
                output.as_object_mut().unwrap().remove(field);
            }
        }
        for field in ["access_token", "refresh_token"] {
            if let Some(value) = output.get(field).and_then(Value::as_str) {
                let reference = self
                    .refs
                    .find(value)
                    .ok_or_else(|| Error::driver("invalid_reference"))?;
                refs.insert(field.into(), reference.into());
                output.as_object_mut().unwrap().remove(field);
            }
        }
        self.refs.sanitize(&mut output);
        Ok(json!({"output": output, "credentialRefs": refs, "httpStatus": observed.http_status}))
    }

    #[cfg(feature = "conformance")]
    fn arrive(
        &self,
        call_id: &str,
        case_id: &str,
        point: &str,
        facts: Value,
        deadline: Instant,
    ) -> Result<()> {
        let (barrier, id, receiver) = {
            let mut pending = self.pending.lock().unwrap();
            if pending.closed {
                return Err(Error::driver("driver_failed"));
            }
            let mut barriers = self.barriers.lock().unwrap();
            let Some(barrier) = barriers
                .values_mut()
                .find(|b| b.point == point && b.participants.contains(call_id))
            else {
                return Ok(());
            };
            if !barrier.arrivals.insert(call_id.into()) {
                return Err(Error::driver("protocol_violation"));
            }
            let barrier = barrier.clone();
            let id = format!("d:{}", self.next_id.fetch_add(1, Ordering::SeqCst));
            let (sender, receiver) = mpsc::channel();
            pending.requests.insert(
                id.clone(),
                Pending {
                    sender,
                    barrier: barrier.reference.clone(),
                },
            );
            (barrier, id, receiver)
        };
        self.output(&json!({"id": id, "command": "barrier.arrive", "args": {
                "barrierRef": barrier.reference, "callId": call_id, "point": point, "facts": facts,
                "caseId": case_id, "timeoutMs": deadline.saturating_duration_since(Instant::now()).as_millis().max(1),
        }}))?;
        let outcome = receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| Error::driver("deadline_exceeded"));
        self.pending.lock().unwrap().requests.remove(&id);
        outcome??;
        Ok(())
    }

    fn release(&self, response: Response) -> Result<()> {
        let pending = self
            .pending
            .lock()
            .unwrap()
            .requests
            .remove(&response.id)
            .ok_or_else(|| Error::driver("protocol_violation"))?;
        let outcome = if response.error.is_null() {
            protocol::fields(
                &response.result,
                &["barrierRef", "state", "sequence"],
                false,
            )?;
            let barriers = self.barriers.lock().unwrap();
            let barrier = barriers
                .get(&pending.barrier)
                .ok_or_else(|| Error::driver("protocol_violation"))?;
            if response.result.get("barrierRef").and_then(Value::as_str) != Some(&pending.barrier)
                || response.result.get("state").and_then(Value::as_str) != Some("released")
                || response
                    .result
                    .get("sequence")
                    .and_then(Value::as_u64)
                    .filter(|v| *v > 0)
                    .is_none()
                || barrier.arrivals != barrier.participants
            {
                return Err(Error::driver("protocol_violation"));
            }
            Ok(response.result)
        } else {
            Err(serde_json::from_value(response.error)
                .map_err(|_| Error::driver("protocol_violation"))?)
        };
        pending
            .sender
            .send(outcome)
            .map_err(|_| Error::driver("protocol_violation"))
    }

    fn cancel(&self) {
        let mut state = self.pending.lock().unwrap();
        state.closed = true;
        for (_, pending) in state.requests.drain() {
            let _ = pending.sender.send(Err(Error::driver("driver_failed")));
        }
    }
}

#[derive(Default)]
struct CallObservations {
    http_status: Option<u16>,
    outcome_unknown: bool,
    refresh: bool,
    #[cfg(feature = "conformance")]
    leader_refresh_ref: Option<usize>,
    error: Option<Error>,
}
#[cfg(feature = "conformance")]
struct ObservationFailed;

fn sdk_error(error: ClientError) -> Error {
    // Compare the actual public error in memory; never serialize exception text.
    let raw_transport_details = error.operation_error.is_none() && error.message != error.code && ![
            "operation timeout must be positive",
            "invalid access token",
            "invalid operation name",
            "invalid operation request",
            "The request is too large. Reduce the submitted data and try again.",
            "Could not complete the request. Check your connection and confirm the operation outcome before trying again.",
            "Could not read the response. Confirm the operation outcome before trying again.",
            "The response is too large. The operation may have completed; confirm its outcome before requesting less data.",
            "session store is bound to a different origin",
            "invalid session credential",
            "invalid operation response field",
            "session refresh failed",
            "operation endpoint must be an HTTPS or loopback HTTP origin",
            "invalid refresh response",
        ].contains(&error.message.as_str());
    let outcome_unknown = error.outcome_unknown;
    let code = Some(error.code);
    let status = error.status;
    Error {
        kind: "sdk".into(),
        code,
        http_status: status,
        outcome_unknown: Some(outcome_unknown),
        raw_transport_details: Some(raw_transport_details),
        constructor_network_requests: None,
    }
}

fn typed_call(
    handle: &Handle,
    operation: &str,
    input: &Value,
) -> std::result::Result<Value, ClientError> {
    #[cfg(feature = "sdk")]
    {
        macro_rules! probe {
            ($sdk:ident, $client:expr) => {
                match operation {
                    "probe.echo" => {
                        let output = $client.probe.echo(&$sdk::client::ProbeEchoInput {
                            wire_value: input["wire_value"].as_str().expect("validated input").into(),
                        })?;
                        return Ok(json!({"wire_value":output.wire_value, "observed_at":output.observed_at}));
                    }
                    "probe.identify" => {
                        let output = $client.probe.identify(&$sdk::client::ProbeIdentifyInput {
                            id: input["id"].as_str().expect("validated input").into(),
                        })?;
                        return Ok(json!({"id":output.id}));
                    }
                    "probe.list" => {
                        let output = $client.probe.list(&$sdk::client::ProbeListInput {})?;
                        return Ok(json!({"rows":output.rows.into_iter().map(|row| json!({
                            "id":row.id, "wire_value":row.wire_value, "observed_at":row.observed_at,
                        })).collect::<Vec<_>>()}));
                    }
                    _ => {}
                }
            };
        }
        macro_rules! tokens {
            ($output:expr) => {{
                let output = $output?;
                return Ok(json!({"access_token":output.access_token, "refresh_token":output.refresh_token,
                    "expires_at":output.expires_at, "refresh_expires_at":output.refresh_expires_at,
                    "user_id":output.user_id, "session_id":output.session_id}));
            }};
        }
        match &handle.sdk {
            Bridge::EmptySession(client) => {
                probe!(empty_session_sdk, client);
                match operation {
                    "auth.signin" => tokens!(client.auth.signin(
                        &empty_session_sdk::client::AuthSigninInput {
                            email: input["email"].as_str().expect("validated input").into(),
                            password: input["password"].as_str().expect("validated input").into(),
                        }
                    )),
                    "auth.logout" => {
                        let output = client
                            .auth
                            .logout(&empty_session_sdk::client::AuthLogoutInput {})?;
                        return Ok(json!({"status":output.status}));
                    }
                    _ => {}
                }
            }
            Bridge::Plain(client) => probe!(plain_sdk, client),
            #[cfg(feature = "required-auth")]
            Bridge::RequiredAuth(client) => return required_auth::call(client, operation, input),
            Bridge::Auth(client) => {
                probe!(auth_sdk, client);
                match operation {
                    "auth.refresh" => tokens!(
                        client.auth.refresh(&auth_sdk::client::AuthRefreshInput {
                            refresh_token: input["refresh_token"]
                                .as_str()
                                .expect("validated input")
                                .into(),
                        })
                    ),
                    "auth.signin" => {
                        tokens!(client.auth.signin(&auth_sdk::client::AuthSigninInput {
                            email: input["email"].as_str().expect("validated input").into(),
                            password: input["password"].as_str().expect("validated input").into(),
                        }))
                    }
                    "auth.signup" => {
                        tokens!(client.auth.signup(&auth_sdk::client::AuthSignupInput {
                            email: input["email"].as_str().expect("validated input").into(),
                            password: input["password"].as_str().expect("validated input").into(),
                        }))
                    }
                    "auth.session" => {
                        let output = client
                            .auth
                            .session(&auth_sdk::client::AuthSessionInput {})?;
                        return Ok(
                            json!({"id":output.id,"email":output.email,"session_id":output.session_id}),
                        );
                    }
                    "auth.logout" => {
                        let output = client.auth.logout(&auth_sdk::client::AuthLogoutInput {})?;
                        return Ok(json!({"status":output.status}));
                    }
                    _ => {}
                }
            }
        }
    }
    let _ = (handle, operation, input);
    Err(ClientError::new("unimplemented", None, false))
}

fn validate(request: &Request) -> Result<()> {
    let fields: &[&str] = match request.command.as_str() {
        "handshake" => &[
            "protocolVersions",
            "runId",
            "requiredCapabilities",
            "target",
        ],
        "client.create" => &[
            "clientRef",
            "origin",
            "storeRef",
            "bearerRef",
            "requestTimeoutMs",
            "fixture",
            "transport",
            "deviceDir",
        ],
        #[cfg(feature = "realtime")]
        "realtime.start" => &["clientRef", "channel", "onGap", "eventHandler", "transport"],
        #[cfg(feature = "realtime")]
        "realtime.observe" => &["point", "observation"],
        #[cfg(feature = "realtime")]
        "realtime.release" => &["point"],
        #[cfg(feature = "realtime")]
        "realtime.unsubscribe"
        | "realtime.cancel"
        | "realtime.second-consumer"
        | "realtime.hold-dispatch"
        | "realtime.release-dispatch" => &[],
        "client.copy" => &["sourceClientRef", "clientRef", "bearerRef"],
        "client.call" => &["clientRef", "operation", "input", "inputRefs", "outputRefs"],
        "client.observe" => &["callId", "afterSequence"],
        "session.store.create" => &["storeRef", "accessRef", "refreshRef", "origin", "recordRef"],
        "session.store.write" => &["storeRef", "accessRef", "refreshRef", "recordRef"],
        "session.store.read" => &["storeRef", "includeTrace"],
        "signup.store.read" | "signup.store.expire" => &["clientRef"],
        "barrier.arm" => &["barrierRef", "point", "participants"],
        _ => return Err(Error::driver("unimplemented")),
    };
    protocol::fields(&request.args, fields, request.command != "handshake")?;
    Ok(())
}

fn handshake(args: &Value) -> Result<Value> {
    let target = args
        .get("target")
        .ok_or_else(|| Error::driver("invalid_args"))?;
    protocol::fields(target, &["language", "role", "environment"], false)?;
    if protocol::string(target, "language")? != "rust"
        || protocol::string(target, "role")? != "sdk"
        || protocol::string(target, "environment")? != "native"
    {
        return Err(Error::driver("unimplemented"));
    }
    let versions = args
        .get("protocolVersions")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::driver("invalid_args"))?;
    if versions.iter().any(|v| v.as_u64().is_none()) {
        return Err(Error::driver("invalid_args"));
    }
    let version = if cfg!(feature = "realtime") && versions.contains(&json!(2)) {
        2
    } else if versions.contains(&json!(1)) {
        1
    } else {
        return Err(Error::driver("protocol_mismatch"));
    };
    protocol::reference(args, "runId")?;
    let required = args
        .get("requiredCapabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::driver("invalid_args"))?;
    let mut capabilities = capabilities();
    if cfg!(all(feature = "conformance", feature = "required-auth"))
        && required
            .iter()
            .any(|value| value.as_str() == Some("signup.device"))
    {
        capabilities.push("signup.device");
    }
    for value in required {
        let name = value
            .as_str()
            .ok_or_else(|| Error::driver("invalid_args"))?;
        if !capabilities.contains(&name) {
            return Err(Error::driver("unimplemented"));
        }
    }
    Ok(
        json!({"protocolVersion": version, "driverVersion": env!("CARGO_PKG_VERSION"), "capabilities": capabilities}),
    )
}

/// Runs the internal protocol; the caller owns the inherited credential pipe.
pub fn run<R: BufRead, W: Write + Send + 'static>(
    mut input: R,
    output: W,
    credentials: &mut impl BufRead,
) -> Result<()> {
    let refs = Arc::new(Credentials::default());
    refs.load(credentials)?;
    let state = Arc::new(State::new(output, refs));
    let mut ids = HashSet::new();
    let mut negotiated = false;
    let mut case = None;
    let mut workers = Vec::new();
    let outcome = (|| {
        while let Some(line) = protocol::line(&mut input)? {
            if state.failed.load(Ordering::SeqCst) {
                return Err(Error::driver("driver_failed"));
            }
            match protocol::message(&line)? {
                Message::Response(response) => state.release(response)?,
                Message::Request(request) => {
                    if state.refs.contains_secret(&request.id) || !ids.insert(request.id.clone()) {
                        return Err(Error::driver("protocol_violation"));
                    }
                    if !negotiated {
                        if request.command != "handshake" {
                            state.reply(&request.id, Err(Error::driver("protocol_violation")));
                            return Err(Error::driver("protocol_violation"));
                        }
                        let outcome = validate(&request).and_then(|_| handshake(&request.args));
                        negotiated = outcome.is_ok();
                        state.reply(&request.id, outcome.clone());
                        outcome?;
                        continue;
                    }
                    if request.command == "handshake" {
                        return Err(Error::driver("protocol_violation"));
                    }
                    match validate(&request) {
                        Err(e) if e.code.as_deref() == Some("unimplemented") => {
                            state.reply(&request.id, Err(e));
                            continue;
                        }
                        Err(e) => {
                            state.reply(&request.id, Err(e.clone()));
                            return Err(e);
                        }
                        Ok(()) => {}
                    }
                    let case_id = protocol::reference(&request.args, "caseId")?;
                    protocol::millis(&request.args, "timeoutMs")?;
                    if case.as_ref().is_some_and(|v| v != case_id) {
                        return Err(Error::driver("protocol_violation"));
                    }
                    case.get_or_insert_with(|| case_id.to_owned());
                    if request.command == "client.call" || request.command.starts_with("realtime.")
                    {
                        #[cfg(feature = "conformance")]
                        if request.command == "client.call" {
                            let handle =
                                state.client(protocol::reference(&request.args, "clientRef")?)?;
                            state
                                .transports
                                .lock()
                                .unwrap()
                                .start(&request.id, handle.store.is_some());
                        }
                        let state = state.clone();
                        workers.push(std::thread::spawn(move || {
                            let outcome = state.execute(&request);
                            state.reply(&request.id, outcome);
                        }));
                    } else {
                        let outcome = state.execute(&request);
                        let fatal = outcome
                            .as_ref()
                            .err()
                            .filter(|e| e.code.as_deref() == Some("protocol_violation"))
                            .cloned();
                        state.reply(&request.id, outcome);
                        if let Some(error) = fatal {
                            return Err(error);
                        }
                    }
                }
            }
        }
        if !negotiated {
            return Err(Error::driver("protocol_violation"));
        }
        Ok(())
    })();
    state.cancel();
    #[cfg(feature = "realtime")]
    if let Some(trial) = state.realtime.lock().unwrap().take() {
        trial.stop(true);
    }
    for worker in workers {
        if worker.join().is_err() {
            state.failed.store(true, Ordering::SeqCst);
        }
    }
    outcome?;
    if state.failed.load(Ordering::SeqCst) {
        return Err(Error::driver("driver_failed"));
    }
    Ok(())
}

#[cfg(all(test, feature = "sdk"))]
#[path = "../../tests/common/mod.rs"]
mod common;
#[cfg(all(test, feature = "sdk"))]
#[path = "../../tests/common/error.rs"]
mod error;

#[cfg(all(test, feature = "sdk"))]
#[test]
fn transport_error_allowlist_matches_runtime_messages() {
    let responses = [
        "INVALID synthetic-transport-marker\r\n\r\n".into(),
        common::response("HTTP/1.1 200 OK", "short")
            .replace("content-length: 5", "content-length: 100"),
        common::response("HTTP/1.1 200 OK", &"x".repeat((1 << 20) + 1)),
    ];
    for (reply, expected) in responses.into_iter().zip([
        "Could not complete the request. Check your connection and confirm the operation outcome before trying again.",
        "Could not read the response. Confirm the operation outcome before trying again.",
        "The response is too large. The operation may have completed; confirm its outcome before requesting less data.",
    ]) {
        let (origin, requests) = common::serve(&[reply]);
        let client = HttpTransport::new(&origin, None).unwrap();
        let error = client.invoke("probe.echo", &json!({})).unwrap_err();
        error::assert_safe_protocol(&error, expected);
        assert_eq!(sdk_error(error).raw_transport_details, Some(false));
        let request = requests.recv().unwrap();
        assert_eq!(request.path, "/probe.echo");
        assert!(request.authorization.is_none());
        assert_eq!(request.body, "{}");
    }
    let client = HttpTransport::new("https://example.com", None).unwrap();
    let error = client
        .invoke("probe.echo", &json!({"value":"x".repeat(4 << 20)}))
        .unwrap_err();
    error::assert_safe_protocol(
        &error,
        "The request is too large. Reduce the submitted data and try again.",
    );
    assert_eq!(sdk_error(error).raw_transport_details, Some(false));
    assert_eq!(
        sdk_error({
            let mut error = ClientError::new("unknown", None, false);
            error.message = "synthetic-unlisted-marker".into();
            error
        })
        .raw_transport_details,
        Some(true)
    );
    // A safe message followed by extra text must not pass as safe; only exact matches are allowed.
    assert_eq!(
        sdk_error({
            let mut error = ClientError::new("unavailable", Some(200), true);
            error.message = "Could not read the response. Confirm the operation outcome before trying again. synthetic-suffix-marker".into();
            error
        })
        .raw_transport_details,
        Some(true)
    );
}

#[cfg(all(test, not(feature = "conformance"), feature = "sdk"))]
#[test]
fn default_off_sdk_entry_and_refresh_have_no_observation_path() {
    let access = "E".repeat(43);
    let refresh = "F".repeat(43);
    let rotated = json!({
        "access_token":"G".repeat(43), "refresh_token":"H".repeat(43),
        "expires_at":"2026-01-02T00:00:00Z", "refresh_expires_at":"2026-01-03T00:00:00Z",
        "user_id":"user", "session_id":"session",
    })
    .to_string();
    let (origin, requests) = common::serve(&[
        common::response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        common::response("HTTP/1.1 200 OK", &rotated),
        common::response(
            "HTTP/1.1 200 OK",
            r#"{"wire_value":"ok","observed_at":"2026-01-02T03:04:05Z"}"#,
        ),
    ]);
    let refs = Arc::new(Credentials::default());
    refs.register("access", &access).unwrap();
    refs.register("refresh", &refresh).unwrap();
    refs.register(
        "record",
        &json!({"origin":origin,"access_token":access,"refresh_token":refresh,
        "expires_at":"2099-01-01T00:00:00Z","refresh_expires_at":"2099-01-08T00:00:00Z",
        "user_id":"user","session_id":"session"})
        .to_string(),
    )
    .unwrap();
    let store = Arc::new(Store::new(refs, &origin).unwrap());
    store
        .write("record", "access", "refresh", Some(&origin))
        .unwrap();
    let transport = HttpTransport::new(&origin, Some(Duration::from_secs(1)))
        .unwrap()
        .with_session(store.clone())
        .unwrap();
    let handle = Handle::new(transport, Some(store), Fixture::Auth);
    let output = typed_call(&handle, "probe.echo", &json!({"wire_value":"ok"})).unwrap();
    assert_eq!(output["wire_value"], "ok");
    for (path, bearer) in [
        ("/probe.echo", Some(format!("Bearer {access}"))),
        ("/auth.refresh", None),
        ("/probe.echo", Some(format!("Bearer {}", "G".repeat(43)))),
    ] {
        let request = requests.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(request.path, path);
        assert_eq!(request.authorization, bearer);
        if path == "/auth.refresh" {
            assert_eq!(
                serde_json::from_str::<Value>(&request.body).unwrap()["refresh_token"],
                refresh
            );
        }
    }
    // Inspect the debug test that executed the SDK, independently of release stripping.
    let symbols = std::process::Command::new("nm")
        .arg("-C")
        .arg(std::env::current_exe().unwrap())
        .output()
        .expect("nm must be available to inspect the executed test binary");
    assert!(
        symbols.status.success(),
        "nm could not read the symbol table"
    );
    let symbols = String::from_utf8(symbols.stdout).unwrap();
    assert!(
        symbols.contains("chickinfry::client::"),
        "demangled runtime symbols must be readable"
    );
    assert!(
        !symbols.contains("chickinfry::client::conformance::"),
        "default runtime contains an observation path"
    );
}

#[cfg(all(test, feature = "conformance", feature = "sdk"))]
#[test]
fn sdk_entry_after_eof_cancellation_cannot_register_a_pending_arrival() {
    let state = Arc::new(State::new(Vec::new(), Arc::new(Credentials::default())));
    state.execute(&Request {
        id: "c:create".into(), command: "client.create".into(),
        args: json!({"fixture":"plain","clientRef":"client","origin":"http://127.0.0.1:9","requestTimeoutMs":1000}),
    }).unwrap();
    state
        .execute(&Request {
            id: "c:arm".into(),
            command: "barrier.arm".into(),
            args: json!({"barrierRef":"entry","point":"sdk-entered","participants":["c:late"]}),
        })
        .unwrap();
    let before_entry = Arc::new(std::sync::Barrier::new(2));
    let enter = Arc::new(std::sync::Barrier::new(2));
    let (done, result) = mpsc::channel();
    let worker = std::thread::spawn({
        let state = state.clone();
        let before_entry = before_entry.clone();
        let enter = enter.clone();
        move || {
            before_entry.wait();
            enter.wait();
            done.send(state.execute(&Request {
                id: "c:late".into(), command: "client.call".into(),
                args: json!({"caseId":"C-09","timeoutMs":10000,"clientRef":"client","operation":"probe.echo","input":{"wire_value":"ok"}}),
            })).unwrap();
        }
    });
    before_entry.wait();
    state.cancel();
    enter.wait();
    let error = result
        .recv_timeout(Duration::from_secs(1))
        .expect("late entry must not wait for the command deadline")
        .unwrap_err();
    assert_eq!(error.code.as_deref(), Some("driver_failed"));
    assert!(state.pending.lock().unwrap().requests.is_empty());
    assert!(state.output.lock().unwrap().is_empty());
    worker.join().unwrap();
}
