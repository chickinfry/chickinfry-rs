//! Focused session checks: one refresh per invalid session, one retry,
//! single-flight rotation, and expected-credential clearing.

#[allow(
    dead_code,
    reason = "Each integration suite exercises a subset of the client module."
)]
#[path = "../src/client.rs"]
mod client;

#[allow(dead_code, reason = "The client only uses the RFC 3339 parser.")]
#[path = "../src/date_time.rs"]
mod date_time;

#[path = "../src/error_details.rs"]
mod error_details;

mod common;
#[path = "common/error.rs"]
mod error;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use base64::Engine;
use client::{ClientError, HttpTransport, SessionCredentials, SessionStore, Transport};
use common::{response, serve, serve_with};
use error::assert_safe_protocol;
use serde_json::json;
use sha2::{Digest, Sha256};

fn token(seed: &str) -> String {
    let name = std::thread::current()
        .name()
        .unwrap_or("fixture")
        .to_owned();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(format!("{name}:{seed}").as_bytes()))
}

fn credentials(access_seed: &str, refresh_seed: &str) -> SessionCredentials {
    SessionCredentials {
        access_token: token(access_seed),
        refresh_token: token(refresh_seed),
        expires_at: "2026-01-01T00:00:00Z".into(),
        refresh_expires_at: "2026-01-02T00:00:00Z".into(),
        user_id: "user-1".into(),
        session_id: "session-1".into(),
    }
}

fn refresh_body(access_seed: &str, refresh_seed: &str) -> String {
    let value = json!({
        "access_token": token(access_seed),
        "refresh_token": token(refresh_seed),
        "expires_at": "2026-01-01T00:00:00Z",
        "refresh_expires_at": "2026-01-02T00:00:00Z",
        "user_id": "user-1",
        "session_id": "session-1",
    });
    value.to_string()
}

#[derive(Default)]
struct MemoryStore {
    origin: String,
    state: Mutex<Option<SessionCredentials>>,
    refresh_calls: AtomicUsize,
    cleared: Mutex<Vec<SessionCredentials>>,
    save_failure: Option<ClientError>,
    save_barrier: Option<(std::sync::mpsc::Sender<()>, Arc<Barrier>)>,
}

impl MemoryStore {
    fn new(origin: &str, credentials: SessionCredentials) -> Arc<Self> {
        Arc::new(Self {
            origin: origin.to_owned(),
            state: Mutex::new(Some(credentials)),
            ..Self::default()
        })
    }

    fn current(&self) -> SessionCredentials {
        self.state
            .lock()
            .expect("store state")
            .clone()
            .unwrap_or_else(empty_credentials)
    }
}

fn empty_credentials() -> SessionCredentials {
    SessionCredentials {
        access_token: String::new(),
        refresh_token: String::new(),
        expires_at: String::new(),
        refresh_expires_at: String::new(),
        user_id: String::new(),
        session_id: String::new(),
    }
}

impl SessionStore for MemoryStore {
    fn bound_origin(&self) -> String {
        self.origin.clone()
    }

    fn credentials(&self) -> SessionCredentials {
        self.current()
    }

    fn refresh(
        &self,
        operation: &mut dyn FnMut(SessionCredentials) -> Result<SessionCredentials, ClientError>,
    ) -> Result<SessionCredentials, ClientError> {
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        let latest = operation(self.current())?;
        if let Some(error) = &self.save_failure {
            return Err(error.clone());
        }
        if let Some((arrived, release)) = &self.save_barrier {
            arrived.send(()).unwrap();
            release.wait();
        }
        *self.state.lock().expect("store state") = Some(latest.clone());
        Ok(latest)
    }

    fn clear(&self, expected: &SessionCredentials) {
        let mut state = self.state.lock().expect("store state");
        if state.as_ref() == Some(expected) {
            *state = None;
        }
        self.cleared
            .lock()
            .expect("cleared log")
            .push(expected.clone());
    }
}

fn operation_status_and_code(error: ClientError) -> (Option<u16>, String) {
    (error.status, error.code)
}

fn unwrap_credentials(store: &MemoryStore) -> SessionCredentials {
    store
        .state
        .lock()
        .expect("store state")
        .clone()
        .expect("credentials present")
}

#[test]
fn pending_signup_does_not_install_credentials_but_verification_does() {
    let mut pending: serde_json::Value =
        serde_json::from_str(&refresh_body("early", "early-refresh")).unwrap();
    pending["accepted"] = json!(true);
    pending["attempt"] = json!("pending");
    let mut verified: serde_json::Value =
        serde_json::from_str(&refresh_body("verified", "verified-refresh")).unwrap();
    verified["email_verified"] = json!(true);
    let (origin, requests) = serve(&[
        response("HTTP/1.1 200 OK", &pending.to_string()),
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("unverified", "unverified-refresh"),
        ),
        response("HTTP/1.1 200 OK", &verified.to_string()),
        response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
    ]);
    let store = Arc::new(client::MemoryStore::new(&origin, None).unwrap());
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store.clone())
        .unwrap();

    client.invoke_pending_signup(&json!({})).unwrap();
    assert!(store.read().is_none());
    let invalid = client
        .invoke_public(
            "auth.verify_email",
            &json!({"attempt":"pending","code":"123456"}),
        )
        .unwrap_err();
    assert_eq!(invalid.code, "internal");
    assert!(store.read().is_none());
    client
        .invoke_public(
            "auth.verify_email",
            &json!({"attempt":"pending","code":"123456"}),
        )
        .unwrap();
    assert_eq!(store.read().unwrap().access_token, token("verified"));
    client.invoke("catalog.find", &json!({})).unwrap();

    for path in ["/auth.signup", "/auth.verify_email", "/auth.verify_email"] {
        let request = requests.recv().unwrap();
        assert_eq!(request.path, path);
        assert!(request.authorization.is_none());
    }
    let request = requests.recv().unwrap();
    assert_eq!(request.path, "/catalog.find");
    assert_eq!(
        request.authorization,
        Some(format!("Bearer {}", token("verified")))
    );
}

#[test]
fn protected_logout_invalidates_an_in_flight_verification_on_an_empty_store() {
    for persistent in [false, true] {
        let release = Arc::new(Barrier::new(2));
        let mut verified: serde_json::Value =
            serde_json::from_str(&refresh_body("verified", "verified-refresh")).unwrap();
        verified["email_verified"] = json!(true);
        let gate = release.clone();
        let (origin, requests) = serve_with(
            &[response("HTTP/1.1 200 OK", &verified.to_string())],
            move |_| {
                gate.wait();
            },
        );
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "chickinfry-verification-logout-{}",
            token("logout-race")
        ));
        let transport = HttpTransport::new(&origin, None).unwrap();
        let client = if persistent {
            transport
                .with_persist(client::Persist::Dir(dir.clone()))
                .unwrap()
                .with_device_scope("catalog", "shop", "staging")
                .unwrap()
        } else {
            transport
                .with_session(Arc::new(client::MemoryStore::new(&origin, None).unwrap()))
                .unwrap()
        };
        let verifier = client.clone();
        let pending = std::thread::spawn(move || {
            verifier.invoke_public(
                "auth.verify_email",
                &json!({"attempt":"pending","code":"123456"}),
            )
        });

        assert_eq!(
            requests
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .path,
            "/auth.verify_email"
        );
        let logout = client.invoke("auth.logout", &json!({}));
        release.wait();
        assert_eq!(logout.unwrap_err().code, "unauthenticated");
        assert_eq!(pending.join().unwrap().unwrap_err().code, "unauthenticated");
        assert_eq!(
            client.invoke("catalog.find", &json!({})).unwrap_err().code,
            "unauthenticated"
        );
        assert!(requests.try_recv().is_err());
        if persistent {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[test]
fn failed_verification_preserves_the_existing_device_session() {
    check_failed_verification(
        "malformed",
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("unverified", "unverified-refresh"),
        ),
        "internal",
    );
    check_failed_verification(
        "unavailable",
        response(
            "HTTP/1.1 503 Service Unavailable",
            r#"{"error":"unavailable"}"#,
        ),
        "unavailable",
    );
}

#[test]
fn failed_first_verification_keeps_the_stored_attempt_restorable() {
    let (origin, requests) = serve(&[
        response(
            "HTTP/1.1 200 OK",
            r#"{"accepted":true,"attempt":"pending"}"#,
        ),
        response(
            "HTTP/1.1 503 Service Unavailable",
            r#"{"error":"unavailable"}"#,
        ),
        response("HTTP/1.1 200 OK", r#"{"accepted":true}"#),
    ]);
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chickinfry-verification-first-{}", token("first")));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    client
        .invoke_pending_signup(&json!({"email":"a@example.com"}))
        .unwrap();
    assert_eq!(
        client
            .invoke_public("auth.verify_email", &json!({"code":"123456"}))
            .unwrap_err()
            .code,
        "unavailable"
    );
    open()
        .invoke_public("auth.send_verification_email", &json!({}))
        .unwrap();

    for path in [
        "/auth.signup",
        "/auth.verify_email",
        "/auth.send_verification_email",
    ] {
        let request = requests.recv().unwrap();
        assert_eq!(request.path, path);
        if path != "/auth.signup" {
            assert!(request.body.contains(r#""attempt":"pending""#));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn check_failed_verification(name: &str, failure: String, code: &str) {
    let (origin, requests) = serve(&[
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("existing", "existing-refresh"),
        ),
        failure,
        response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
    ]);
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "chickinfry-verification-{name}-{}",
        token("existing")
    ));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    client.invoke_public("auth.signin", &json!({})).unwrap();
    assert_eq!(
        client
            .invoke_public(
                "auth.verify_email",
                &json!({"email": "person@example.test", "code": "123456"})
            )
            .unwrap_err()
            .code,
        code
    );
    open().invoke("catalog.find", &json!({})).unwrap();

    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    assert_eq!(requests.recv().unwrap().path, "/auth.verify_email");
    let protected = requests.recv().unwrap();
    assert_eq!(protected.path, "/catalog.find");
    assert_eq!(
        protected.authorization,
        Some(format!("Bearer {}", token("existing")))
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn custom_transports_must_explicitly_handle_pending_signup() {
    struct PublicWrapper(HttpTransport);

    impl Transport for PublicWrapper {
        fn invoke(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> Result<serde_json::Value, ClientError> {
            self.0.invoke(operation, input)
        }

        fn invoke_public(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> Result<serde_json::Value, ClientError> {
            self.0.invoke_public(operation, input)
        }
    }

    let (origin, requests) = serve(&[]);
    let store = Arc::new(client::MemoryStore::new(&origin, None).unwrap());
    let client = PublicWrapper(
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_session(store.clone())
            .unwrap(),
    );
    assert_eq!(
        client.invoke_pending_signup(&json!({})).unwrap_err().code,
        "failed_precondition"
    );
    assert!(store.read().is_none());
    assert!(requests.try_recv().is_err());
}

#[test]
fn signed_out_client_relogs_in_and_sends_only_allowed_calls() {
    let response_ok = response("HTTP/1.1 200 OK", r#"{"ok":true}"#);
    let logout_reply = response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#);
    let new_login = json!({
        "access_token": token("next_access"), "refresh_token": token("next_refresh"),
        "expires_at": "2026-01-01T00:00:00Z", "refresh_expires_at": "2026-01-02T00:00:00Z",
        "user_id": "user-1", "session_id": "session-2",
    });
    let (origin, requests) = serve(&[
        response(
            "HTTP/1.1 200 OK",
            r#"{"accepted":true,"attempt":"pending"}"#,
        ),
        response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
        logout_reply.clone(),
        response("HTTP/1.1 200 OK", &new_login.to_string()),
        response_ok.clone(),
        response_ok.clone(),
        logout_reply,
        response_ok,
    ]);
    let store = Arc::new(client::MemoryStore::new(&origin, None).unwrap());
    let client: Arc<dyn Transport> = Arc::new(
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_session(store.clone())
            .unwrap(),
    );

    let input = json!({});
    client.invoke_public("auth.signup", &input).unwrap();
    assert!(store.read().is_none());
    client.invoke_public("auth.signin", &input).unwrap();
    client.invoke("auth.logout", &input).unwrap();
    assert!(store.read().is_none());
    client.invoke_public("auth.signin", &input).unwrap();
    client.invoke("catalog.find", &input).unwrap();
    client.invoke_public("catalog.list", &input).unwrap();
    client.invoke("auth.logout", &input).unwrap();
    assert!(store.read().is_none());
    client.invoke_public("catalog.list", &input).unwrap();
    let error = client.invoke("catalog.find", &input).unwrap_err();
    assert_eq!(
        operation_status_and_code(error),
        (None, "unauthenticated".into())
    );

    for (path, bearer) in [
        ("/auth.signup", None),
        ("/auth.signin", None),
        ("/auth.logout", Some("access")),
        ("/auth.signin", None),
        ("/catalog.find", Some("next_access")),
        ("/catalog.list", Some("next_access")),
        ("/auth.logout", Some("next_access")),
        ("/catalog.list", None),
    ] {
        let request = requests.recv().unwrap();
        assert_eq!(request.path, path);
        assert_eq!(
            request.authorization,
            bearer.map(|seed| format!("Bearer {}", token(seed)))
        );
    }
    assert!(requests.try_recv().is_err());
}

#[test]
fn device_session_survives_reopen_and_logout_clears_it_on_disconnect() {
    let (origin, requests) = serve(&[
        response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
        response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
    ]);
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-session-{}", std::process::id()));
    let client = |environment| {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(root.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", environment)
            .unwrap()
    };
    client("staging")
        .invoke_public("auth.signin", &json!({}))
        .unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    assert_eq!(
        client("production")
            .invoke("catalog.find", &json!({}))
            .unwrap_err()
            .code,
        "unauthenticated"
    );
    client("staging")
        .invoke("catalog.find", &json!({}))
        .unwrap();
    assert_eq!(
        requests.recv().unwrap().authorization,
        Some(format!("Bearer {}", token("access")))
    );
    assert!(client("staging").invoke("auth.logout", &json!({})).is_err());
    assert_eq!(
        client("staging")
            .invoke("catalog.find", &json!({}))
            .unwrap_err()
            .code,
        "unauthenticated"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn device_logout_refreshes_an_expired_session_without_restoring_it() {
    let (origin, requests) = serve(&[
        response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        response("HTTP/1.1 200 OK", &refresh_body("rotated", "next-refresh")),
        response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
    ]);
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-logout-refresh-{}", std::process::id()));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    let input = json!({});
    client.invoke_public("auth.signin", &input).unwrap();
    let logout = client.invoke("auth.logout", &input);
    let restarted = open().invoke("catalog.find", &input);
    std::fs::remove_dir_all(dir).unwrap();

    assert_eq!(logout.unwrap()["status"], "ok");
    assert_eq!(restarted.unwrap_err().code, "unauthenticated");
    for (path, bearer) in [
        ("/auth.signin", None),
        ("/auth.logout", Some("access")),
        ("/auth.refresh", None),
        ("/auth.logout", Some("rotated")),
    ] {
        let request = requests.recv().unwrap();
        assert_eq!(request.path, path);
        assert!(request.authorization == bearer.map(|seed| format!("Bearer {}", token(seed))));
        if path == "/auth.refresh" {
            assert!(request.body == json!({"refresh_token": token("refresh")}).to_string());
        }
    }
    assert!(requests.try_recv().is_err());
}

#[test]
fn bound_device_can_keep_a_session_in_memory_with_persistence_disabled() {
    let (origin, requests) = serve(&[
        response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
        response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
    ]);
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Disabled)
            .unwrap()
            .with_device_scope("catalog", "shop", "local")
            .unwrap()
    };
    let client = open();
    client.invoke_public("auth.signin", &json!({})).unwrap();
    client.clone().invoke("catalog.find", &json!({})).unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    assert!(requests.recv().unwrap().authorization == Some(format!("Bearer {}", token("access"))));
    assert_eq!(
        open().invoke("catalog.find", &json!({})).unwrap_err().code,
        "unauthenticated"
    );
}

#[cfg(unix)]
#[test]
fn device_signin_keeps_the_new_session_in_memory_when_storage_becomes_read_only() {
    use std::os::unix::fs::PermissionsExt;

    for existing in [false, true] {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("chik-login-{}-{existing}", std::process::id()));
        let mut next: serde_json::Value =
            serde_json::from_str(&refresh_body("next-access", "next-refresh")).unwrap();
        next["user_id"] = json!("user-2");
        next["session_id"] = json!("session-2");
        let mut responses = Vec::new();
        if existing {
            responses.push(response(
                "HTTP/1.1 200 OK",
                &refresh_body("old-access", "old-refresh"),
            ));
            responses.push(response(
                "HTTP/1.1 403 Forbidden",
                r#"{"error":"forbidden"}"#,
            ));
            responses.push(response("HTTP/1.1 200 OK", r#"{"ok":true}"#));
        }
        responses.push(response("HTTP/1.1 200 OK", &next.to_string()));
        responses.push(response("HTTP/1.1 200 OK", r#"{"ok":true}"#));
        let fixture = dir.clone();
        let (origin, requests) = serve_with(&responses, move |index| {
            if index == if existing { 3 } else { 0 } {
                std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
        });
        let open = || {
            HttpTransport::new(&origin, None)
                .unwrap()
                .with_persist(client::Persist::Dir(dir.clone()))
                .unwrap()
                .with_device_scope("catalog", "shop", "staging")
                .unwrap()
        };
        let client = open();
        let input = json!({});
        if existing {
            client.invoke_public("auth.signin", &input).unwrap();
            assert_eq!(requests.recv().unwrap().path, "/auth.signin");
            assert_eq!(
                client
                    .invoke_public("auth.signin", &input)
                    .unwrap_err()
                    .status,
                Some(403)
            );
            assert_eq!(requests.recv().unwrap().path, "/auth.signin");
            open().invoke("catalog.find", &input).unwrap();
            assert_eq!(
                requests.recv().unwrap().authorization,
                Some(format!("Bearer {}", token("old-access")))
            );
        }
        let login = client.invoke_public("auth.signin", &input);
        let protected = client::read_output::<serde_json::Value>(
            &client.clone(),
            "catalog.find",
            &input,
            "revision",
            false,
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let restarted = open().invoke("catalog.find", &input);
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(requests.recv().unwrap().path, "/auth.signin");
        assert!(login.is_ok(), "{login:?}");
        let (_, metadata) = protected.unwrap();
        assert!(!metadata.from_cache && metadata.stored_at.is_none());
        assert_eq!(
            requests.recv().unwrap().authorization,
            Some(format!("Bearer {}", token("next-access")))
        );
        assert_eq!(restarted.unwrap_err().code, "unauthenticated");
        assert!(requests.try_recv().is_err());
    }
}

#[test]
fn device_logout_preserves_server_rejection_during_memory_session_rotation() {
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let rejection = response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#);
    let (origin, requests) = serve_with(
        &[
            response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
            rejection.clone(),
            response("HTTP/1.1 200 OK", &refresh_body("rotated", "next-refresh")),
            rejection,
        ],
        move |index| {
            if index == 2 {
                let _ = held.lock().unwrap().recv();
            }
        },
    );
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_persist(client::Persist::Disabled)
        .unwrap()
        .with_device_scope("catalog", "shop", "staging")
        .unwrap();
    client.invoke_public("auth.signin", &json!({})).unwrap();
    let reader = client.clone();
    let read = std::thread::spawn(move || reader.invoke("catalog.find", &json!({})));
    for path in ["/auth.signin", "/catalog.find", "/auth.refresh"] {
        let request = requests
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(request.path, path);
    }
    let logout = client.invoke("auth.logout", &json!({})).unwrap_err();
    release.send(()).unwrap();

    assert_eq!(
        operation_status_and_code(logout),
        (Some(401), "invalid_token".into())
    );
    assert_eq!(requests.recv().unwrap().path, "/auth.logout");
    assert!(read.join().unwrap().is_err());
    assert_eq!(
        client.invoke("catalog.find", &json!({})).unwrap_err().code,
        "unauthenticated"
    );
    assert!(requests.try_recv().is_err());
}

#[test]
#[cfg(unix)]
fn device_logout_clears_previous_device_data_after_a_memory_only_login() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-memory-logout-{}", std::process::id()));
    let mut next: serde_json::Value =
        serde_json::from_str(&refresh_body("next-access", "next-refresh")).unwrap();
    next["session_id"] = json!("session-2");
    let fixture = dir.clone();
    let (origin, requests) = serve_with(
        &[
            response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
            response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
            response("HTTP/1.1 200 OK", &next.to_string()),
            response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
        ],
        move |index| {
            if index == 2 {
                std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
        },
    );
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_persist(client::Persist::Dir(dir.clone()))
        .unwrap()
        .with_device_scope("catalog", "shop", "staging")
        .unwrap();
    let input = json!({});
    client.invoke_public("auth.signin", &input).unwrap();
    let (_, metadata) = client::read_output::<serde_json::Value>(
        &client,
        "catalog.find",
        &input,
        "revision",
        false,
    )
    .unwrap();
    assert!(metadata.stored_at.is_some());
    let login = client.invoke_public("auth.signin", &input);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(login.unwrap()["session_id"], "session-2");
    let logout = client.invoke("auth.logout", &input);
    let path = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .unwrap();
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let protected = client.invoke("catalog.find", &input);
    std::fs::remove_dir_all(dir).unwrap();

    assert_eq!(logout.unwrap()["status"], "ok");
    assert!(snapshot["records"].as_array().unwrap().is_empty());
    assert!(snapshot.get("reads").is_none());
    assert_eq!(protected.unwrap_err().code, "unauthenticated");
    for path in ["/auth.signin", "/catalog.find", "/auth.signin"] {
        assert_eq!(requests.recv().unwrap().path, path);
    }
    let request = requests.recv().unwrap();
    assert_eq!(request.path, "/auth.logout");
    assert!(request.authorization == Some(format!("Bearer {}", token("next-access"))));
    assert!(requests.try_recv().is_err());
}

#[test]
#[cfg(unix)]
fn device_logout_reports_cleanup_failure_and_preserves_server_error() {
    use std::os::unix::fs::PermissionsExt;

    let open = |origin: &str, dir: std::path::PathBuf| {
        HttpTransport::new(origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let input = json!({});
    if let Some(origin) = std::env::var_os("CHIK_LOGOUT_TEST_ORIGIN") {
        let dir = std::env::var_os("CHIK_LOGOUT_TEST_DIR").unwrap().into();
        let client = open(origin.to_str().unwrap(), dir);
        let error = client::read_output::<serde_json::Value>(
            &client,
            "catalog.find",
            &input,
            "revision",
            false,
        )
        .unwrap_err();
        assert_eq!(error.code, "offline_storage_error");
        assert_eq!(error.status, None);
        return;
    }

    let mut session: serde_json::Value =
        serde_json::from_str(&refresh_body("access", "refresh")).unwrap();
    session["expires_at"] = json!("2099-01-01T00:00:00Z");
    session["refresh_expires_at"] = json!("2099-01-02T00:00:00Z");
    let (origin, requests) = serve(&[
        response("HTTP/1.1 200 OK", &session.to_string()),
        response("HTTP/1.1 200 OK", r#"{"items":[]}"#),
        response("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        response("HTTP/1.1 200 OK", &refresh_body("rotated", "next-refresh")),
        response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
    ]);
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-logout-cleanup-{}", std::process::id()));
    let client = open(&origin, dir.clone());
    client.invoke_public("auth.signin", &input).unwrap();
    let (_, metadata) = client::read_output::<serde_json::Value>(
        &client,
        "catalog.find",
        &input,
        "revision",
        false,
    )
    .unwrap();
    assert!(metadata.stored_at.is_some());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = client.invoke("auth.logout", &input);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let blocked = client.invoke("catalog.find", &input);
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "device_logout_reports_cleanup_failure_and_preserves_server_error",
        ])
        .env_clear()
        .env("CHIK_LOGOUT_TEST_ORIGIN", &origin)
        .env("CHIK_LOGOUT_TEST_DIR", &dir)
        .output()
        .unwrap();
    let cleared = open(&origin, dir.clone()).invoke("auth.logout", &input);
    let protected = open(&origin, dir.clone()).invoke("catalog.find", &input);
    std::fs::remove_dir_all(dir).unwrap();

    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
    let failed = failed.unwrap_err();
    assert_eq!(failed.message, "device_storage_unavailable");
    let remote = std::error::Error::source(&failed)
        .and_then(|source| source.downcast_ref::<ClientError>())
        .unwrap();
    assert_eq!(remote.status, Some(403));
    assert_eq!(remote.code, "forbidden");
    assert_eq!(blocked.unwrap_err().message, "device_storage_unavailable");
    assert_eq!(cleared.unwrap()["status"], "ok");
    assert_eq!(protected.unwrap_err().code, "unauthenticated");
    for path in [
        "/auth.signin",
        "/catalog.find",
        "/auth.logout",
        "/auth.logout",
        "/auth.refresh",
    ] {
        assert_eq!(requests.recv().unwrap().path, path);
    }
    let retry = requests.recv().unwrap();
    assert_eq!(retry.path, "/auth.logout");
    assert!(retry.authorization == Some(format!("Bearer {}", token("rotated"))));
    assert!(requests.try_recv().is_err());
}

#[test]
#[cfg(unix)]
fn failed_device_logout_blocks_independent_clients_until_cleanup_can_retry() {
    check_failed_device_logout(LogoutFault::Snapshot);
}

#[test]
#[cfg(unix)]
fn device_logout_blocks_independent_clients_when_directory_initialization_fails() {
    check_failed_device_logout(LogoutFault::Directory);
}

#[cfg(unix)]
#[test]
fn device_logout_blocks_shared_storage_when_an_open_alias_is_unavailable() {
    check_failed_device_logout(LogoutFault::OpenAlias);
}

#[cfg(unix)]
#[test]
fn device_logout_blocks_shared_storage_when_first_open_through_alias_fails() {
    check_failed_device_logout(LogoutFault::ColdAlias);
}

#[cfg(unix)]
#[derive(Debug, PartialEq)]
enum LogoutFault {
    Snapshot,
    Directory,
    OpenAlias,
    ColdAlias,
}

#[cfg(unix)]
fn check_failed_device_logout(fault: LogoutFault) {
    use std::os::unix::fs::PermissionsExt;

    let mut session: serde_json::Value =
        serde_json::from_str(&refresh_body("access", "refresh")).unwrap();
    session["expires_at"] = json!("2099-01-01T00:00:00Z");
    session["refresh_expires_at"] = json!("2099-01-02T00:00:00Z");
    let mut responses = vec![
        response("HTTP/1.1 200 OK", &session.to_string()),
        response("HTTP/1.1 200 OK", r#"{"items":[1]}"#),
    ];
    if fault == LogoutFault::OpenAlias {
        responses.push(response("HTTP/1.1 200 OK", r#"{"items":[1]}"#));
    }
    responses.push(response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#));
    let (origin, requests) = serve(&responses);
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "chik-logout-unwritable-{}-{fault:?}",
        std::process::id()
    ));
    let open = |dir: std::path::PathBuf| {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let input = json!({});
    let read = |client: &HttpTransport| {
        client::read_output::<serde_json::Value>(client, "catalog.find", &input, "revision", false)
    };
    let active = open(dir.clone());
    active.invoke_public("auth.signin", &input).unwrap();
    assert!(read(&active).unwrap().1.stored_at.is_some());

    let alias = dir.join("alias");
    std::fs::create_dir(&alias).unwrap();
    let alias_client = open(alias.join(".."));
    let lock = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "lock")
        })
        .unwrap();
    let permissions = |path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let failed_client = match fault {
        LogoutFault::Snapshot => {
            permissions(&lock, 0o400);
            permissions(&dir, 0o500);
            open(dir.clone())
        }
        LogoutFault::Directory => {
            permissions(&dir, 0o770);
            open(dir.clone())
        }
        LogoutFault::OpenAlias | LogoutFault::ColdAlias => {
            if fault == LogoutFault::OpenAlias {
                assert!(read(&alias_client).unwrap().1.stored_at.is_some());
            }
            permissions(&alias, 0o770);
            alias_client
        }
    };
    let failure = failed_client.invoke("auth.logout", &input).unwrap_err();
    let alias_unavailable = matches!(fault, LogoutFault::OpenAlias | LogoutFault::ColdAlias);
    if !alias_unavailable {
        permissions(&dir, 0o700);
        permissions(&lock, 0o600);
    }

    let active_read = read(&active);
    let reopened = if alias_unavailable {
        open(dir.clone())
    } else {
        open(alias.join(".."))
    };
    let reopened_read = read(&reopened);
    let blocked_request = active.invoke("catalog.find", &input);
    if matches!(fault, LogoutFault::Directory | LogoutFault::ColdAlias) {
        let other = dir.join("other");
        let unrelated = open(other).invoke("catalog.find", &input);
        assert_eq!(unrelated.unwrap_err().code, "unauthenticated");
    }
    let cleanup = reopened.invoke("auth.logout", &input);
    permissions(&alias, 0o700);
    let protected = active.invoke("catalog.find", &input);
    let alias_protected = open(alias.join("..")).invoke("catalog.find", &input);
    std::fs::remove_dir_all(dir).unwrap();

    assert_eq!(failure.message, "device_storage_unavailable");
    assert_eq!(active_read.unwrap_err().code, "offline_storage_error");
    assert_eq!(reopened_read.unwrap_err().code, "offline_storage_error");
    assert_eq!(
        blocked_request.unwrap_err().message,
        "device_storage_unavailable"
    );
    assert_eq!(cleanup.unwrap()["status"], "ok");
    assert_eq!(protected.unwrap_err().code, "unauthenticated");
    assert_eq!(alias_protected.unwrap_err().code, "unauthenticated");
    let mut paths = vec!["/auth.signin", "/catalog.find"];
    if fault == LogoutFault::OpenAlias {
        paths.push("/catalog.find");
    }
    paths.push("/auth.logout");
    for path in paths {
        assert_eq!(requests.recv().unwrap().path, path);
    }
    assert!(requests.try_recv().is_err());
}

#[test]
#[cfg(unix)]
fn device_logout_refreshes_an_expired_session_when_cleanup_fails() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "chik-logout-readonly-refresh-{}",
        std::process::id()
    ));
    let fixture = dir.clone();
    let sibling = Arc::new(std::sync::OnceLock::<HttpTransport>::new());
    let observer = sibling.clone();
    let (origin, requests) = serve_with(
        &[
            response("HTTP/1.1 200 OK", &refresh_body("access", "refresh")),
            response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
            response("HTTP/1.1 200 OK", &refresh_body("rotated", "next-refresh")),
            response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
        ],
        move |index| {
            if index == 2 {
                std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o700)).unwrap();
                let error = observer
                    .get()
                    .unwrap()
                    .invoke("catalog.find", &json!({}))
                    .unwrap_err();
                assert_eq!(error.message, "device_storage_unavailable");
            }
        },
    );
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    assert!(sibling.set(open()).is_ok());
    let input = json!({});
    client.invoke_public("auth.signin", &input).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = client.invoke("auth.logout", &input);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(dir).unwrap();

    let failed = failed.unwrap_err();
    assert_eq!(failed.message, "device_storage_unavailable");
    assert_eq!(failed.status, Some(200));
    for path in ["/auth.signin", "/auth.logout", "/auth.refresh"] {
        assert_eq!(requests.recv().unwrap().path, path);
    }
    let retry = requests.recv().unwrap();
    assert_eq!(retry.path, "/auth.logout");
    assert!(retry.authorization == Some(format!("Bearer {}", token("rotated"))));
    assert!(requests.try_recv().is_err());
}

#[test]
fn rejecting_a_device_login_does_not_restore_a_concurrent_logout() {
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (origin, requests) = serve_with(
        &[
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("old-access", "old-refresh"),
            ),
            response("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
            response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
        ],
        move |index| {
            if index == 1 {
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-login-logout-{}", std::process::id()));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    let input = json!({});
    client.invoke_public("auth.signin", &input).unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    let signin = std::thread::spawn(move || client.invoke_public("auth.signin", &json!({})));
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    let logout = open().invoke("auth.logout", &input);
    release.send(()).unwrap();
    assert_eq!(signin.join().unwrap().unwrap_err().status, Some(403));
    assert!(logout.is_ok(), "{logout:?}");
    assert_eq!(requests.recv().unwrap().path, "/auth.logout");
    let protected = open().invoke("catalog.find", &input).unwrap_err();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(protected.code, "unauthenticated");
    assert!(requests.try_recv().is_err());
}

#[test]
fn rejecting_an_older_device_login_cannot_replace_a_newer_login() {
    let (reject, rejected) = std::sync::mpsc::channel();
    let (accept, accepted) = std::sync::mpsc::channel();
    let rejected = Mutex::new(rejected);
    let accepted = Mutex::new(accepted);
    let (origin, requests) = serve_with(
        &[
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("old-access", "old-refresh"),
            ),
            response("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("new-access", "new-refresh"),
            ),
            response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
        ],
        move |index| match index {
            1 => rejected.lock().unwrap().recv().unwrap(),
            2 => accepted.lock().unwrap().recv().unwrap(),
            _ => {}
        },
    );
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-login-race-{}", std::process::id()));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let older = open();
    older.invoke_public("auth.signin", &json!({})).unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    let stale = std::thread::spawn(move || older.invoke_public("auth.signin", &json!({})));
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    let newer = open();
    let current = std::thread::spawn(move || newer.invoke_public("auth.signin", &json!({})));
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    reject.send(()).unwrap();
    assert_eq!(stale.join().unwrap().unwrap_err().status, Some(403));
    accept.send(()).unwrap();
    let result = current.join().unwrap();
    if result.is_ok() {
        open().invoke("catalog.find", &json!({})).unwrap();
        assert_eq!(
            requests.recv().unwrap().authorization,
            Some(format!("Bearer {}", token("new-access")))
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn rejecting_a_device_login_does_not_restore_an_unconfirmed_refresh() {
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (origin, requests) = serve_with(
        &[
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("old-access", "old-refresh"),
            ),
            response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("rotated-access", "rotated-refresh"),
            ),
            response("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
        ],
        move |index| {
            if index == 2 {
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-login-refresh-{}", std::process::id()));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    let input = json!({});
    client.invoke_public("auth.signin", &input).unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    let refresh = std::thread::spawn(move || client.invoke("catalog.find", &json!({})));
    assert_eq!(requests.recv().unwrap().path, "/catalog.find");
    assert_eq!(requests.recv().unwrap().path, "/auth.refresh");
    let signin = open().invoke_public("auth.signin", &input);
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    release.send(()).unwrap();
    assert_eq!(signin.unwrap_err().status, Some(403));
    assert_eq!(refresh.join().unwrap().unwrap_err().code, "unauthenticated");
    let protected = open().invoke("catalog.find", &input).unwrap_err();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(protected.code, "unauthenticated");
    assert!(requests.try_recv().is_err());
}

#[test]
fn uncertain_device_signin_does_not_restore_the_previous_account() {
    let (origin, requests) = serve(&[
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("old-access", "old-refresh"),
        ),
        response(
            "HTTP/1.1 503 Service Unavailable",
            r#"{"error":"unavailable"}"#,
        ),
    ]);
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-uncertain-login-{}", std::process::id()));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "staging")
            .unwrap()
    };
    let client = open();
    let input = json!({});
    client.invoke_public("auth.signin", &input).unwrap();
    let signin = client.invoke_public("auth.signin", &input).unwrap_err();
    let protected = open().invoke("catalog.find", &input).unwrap_err();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(signin.status, Some(503));
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    assert_eq!(protected.code, "unauthenticated");
}

#[test]
fn offline_read_restores_validated_output_and_preserves_server_rejection() {
    let mut credentials: serde_json::Value =
        serde_json::from_str(&refresh_body("access", "refresh")).unwrap();
    credentials["expires_at"] = json!("2099-01-01T00:00:00Z");
    credentials["refresh_expires_at"] = json!("2099-01-02T00:00:00Z");
    let (origin, requests) = serve(&[
        response("HTTP/1.1 200 OK", &credentials.to_string()),
        response("HTTP/1.1 200 OK", r#"{"items":[],"undeclared":"discard"}"#),
        response("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
    ]);
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-read-{}", std::process::id()));
    let open = || {
        HttpTransport::new(&origin, None)
            .unwrap()
            .with_persist(client::Persist::Dir(dir.clone()))
            .unwrap()
            .with_device_scope("catalog", "shop", "local")
            .unwrap()
    };
    #[derive(serde::Deserialize, serde::Serialize)]
    struct Output {
        items: Vec<String>,
    }
    let read = |transport: &HttpTransport, input| {
        client::read_output::<Output>(transport, "catalog.find", &input, "revision", false)
            .map(|(value, metadata)| (value.items, metadata))
    };
    let client = open();
    client.invoke_public("auth.signin", &json!({})).unwrap();
    let (items, online) = read(&client, json!({"b": 1, "a": 2})).unwrap();
    assert!(items.is_empty());
    assert!(!online.from_cache && !online.pending && online.stored_at.is_some());
    assert_eq!(
        read(&client, json!({"a": 2, "b": 1})).unwrap_err().status,
        Some(403)
    );
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    assert_eq!(requests.recv().unwrap().path, "/catalog.find");
    assert_eq!(requests.recv().unwrap().path, "/catalog.find");
    drop(client);
    let reopened = open();
    let (items, cached) = read(&reopened, json!({"a": 2, "b": 1})).unwrap();
    assert!(items.is_empty());
    assert!(cached.from_cache && !cached.pending);
    assert_eq!(cached.stored_at, online.stored_at);
    assert_eq!(
        read(&reopened, json!({"a": 3})).unwrap_err().code,
        "offline_cache_miss"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn late_device_read_does_not_recreate_state_after_logout() {
    let mut credentials: serde_json::Value =
        serde_json::from_str(&refresh_body("access", "refresh")).unwrap();
    credentials["expires_at"] = json!("2099-01-01T00:00:00Z");
    credentials["refresh_expires_at"] = json!("2099-01-02T00:00:00Z");
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (origin, requests) = serve_with(
        &[
            response("HTTP/1.1 200 OK", &credentials.to_string()),
            response("HTTP/1.1 200 OK", r#"{"label":"old"}"#),
            response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
        ],
        move |index| {
            if index == 1 {
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("chik-late-read-{}", std::process::id()));
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_persist(client::Persist::Dir(dir.clone()))
        .unwrap()
        .with_device_scope("catalog", "shop", "local")
        .unwrap();
    client.invoke_public("auth.signin", &json!({})).unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.signin");
    let reader = client.clone();
    let pending = std::thread::spawn(move || {
        client::read_output::<serde_json::Value>(
            &reader,
            "catalog.find",
            &json!({}),
            "revision",
            false,
        )
    });
    assert_eq!(requests.recv().unwrap().path, "/catalog.find");
    client.invoke("auth.logout", &json!({})).unwrap();
    assert_eq!(requests.recv().unwrap().path, "/auth.logout");
    release.send(()).unwrap();
    assert_eq!(pending.join().unwrap().unwrap_err().code, "unauthenticated");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn incomplete_store_record_is_not_an_empty_session() {
    let (origin, requests) = serve(&[]);
    let store = MemoryStore::new(&origin, credentials("access", "refresh"));
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store.clone())
        .unwrap();
    let mut invalid = empty_credentials();
    invalid.refresh_token = token("malformed_access");
    *store.state.lock().unwrap() = Some(invalid);

    let error = client.invoke_public("auth.signin", &json!({})).unwrap_err();
    assert_eq!(
        operation_status_and_code(error),
        (None, "invalid_argument".into())
    );
    assert!(requests.try_recv().is_err());
}

#[test]
fn late_logout_does_not_clear_a_new_session() {
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (origin, _requests) = serve_with(
        &[response("HTTP/1.1 200 OK", r#"{"status":"ok"}"#)],
        move |_| {
            arrived.send(()).unwrap();
            held.lock().unwrap().recv().unwrap();
        },
    );
    let old = credentials("old_access", "old_refresh");
    let store = Arc::new(client::MemoryStore::new(&origin, Some(old)).unwrap());
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store.clone())
        .unwrap();
    let logout = std::thread::spawn(move || client.invoke("auth.logout", &json!({})));
    arrival
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();

    let mut next = credentials("next_access", "next_refresh");
    next.session_id = "session-2".into();
    store.write(next.clone()).unwrap();
    release.send(()).unwrap();

    logout.join().unwrap().unwrap();
    assert_eq!(store.read(), Some(next));
}

#[test]
fn account_change_does_not_replay_an_in_flight_body() {
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (origin, requests) = serve_with(
        &[
            response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
            response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
        ],
        move |index| {
            if index == 0 {
                arrived.send(()).unwrap();
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let old = credentials("old_access", "old_refresh");
    let store = Arc::new(client::MemoryStore::new(&origin, Some(old.clone())).unwrap());
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store.clone())
        .unwrap();
    let call = std::thread::spawn(move || client.invoke("catalog.find", &json!({"id":"old"})));
    arrival
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert!(store.clear(&old));
    let mut next = credentials("next_access", "next_refresh");
    next.session_id = "session-2".into();
    store.write(next).unwrap();
    release.send(()).unwrap();
    let error = call.join().unwrap().unwrap_err();
    assert_eq!(
        operation_status_and_code(error),
        (None, "unauthenticated".into())
    );
    assert_eq!(requests.recv().unwrap().path, "/catalog.find");
    assert!(requests.try_recv().is_err());
}

#[test]
fn refreshes_once_and_retries_original() {
    let (origin, receiver) = serve(&[
        response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("new_access", "new_refresh"),
        ),
        response("HTTP/1.1 200 OK", "{\"ok\":true}"),
    ]);
    let store = MemoryStore::new(&origin, credentials("old_access", "old_refresh"));
    let client = HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
        .expect("valid origin")
        .with_session(store.clone())
        .expect("valid session");

    #[cfg(feature = "conformance")]
    let events = Arc::new(Mutex::new(Vec::new()));
    let invoke = || client.invoke("catalog.find", &json!({ "id": "one" }));
    #[cfg(feature = "conformance")]
    let result = client::conformance::observe(
        Arc::new({
            let events = events.clone();
            move |event| events.lock().unwrap().push(event)
        }),
        invoke,
    );
    #[cfg(not(feature = "conformance"))]
    let result = invoke();
    let value = result.expect("retried call");
    #[cfg(feature = "conformance")]
    {
        use client::conformance::Event;
        let events = events.lock().unwrap();
        assert!(matches!(events[0], Event::Entered));
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::OriginalRejected { .. }))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::RefreshParticipation { leader: true, .. }))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::Sending { .. }))
                .count(),
            3
        );
    }
    assert_eq!(value, json!({ "ok": true }));

    let first = receiver.recv().expect("original request");
    assert_eq!(first.path, "/catalog.find");
    assert_eq!(
        first.authorization.as_deref(),
        Some(format!("Bearer {}", token("old_access"))).as_deref()
    );
    let second = receiver.recv().expect("refresh request");
    assert_eq!(second.path, "/auth.refresh");
    assert_eq!(second.authorization, None);
    assert!(second.body.contains(&token("old_refresh")));
    let third = receiver.recv().expect("retried request");
    assert_eq!(third.path, "/catalog.find");
    assert_eq!(
        third.authorization.as_deref(),
        Some(format!("Bearer {}", token("new_access"))).as_deref()
    );

    let current = unwrap_credentials(&store);
    assert_eq!(current.access_token, token("new_access"));
    assert_eq!(current.refresh_token, token("new_refresh"));
    assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(store.cleared.lock().expect("cleared log").is_empty());
}

#[test]
fn keeps_business_failures_and_never_refreshes_refresh_calls() {
    let (origin, receiver) = serve(&[
        response("HTTP/1.1 409 Conflict", "{\"error\":\"out_of_stock\"}"),
        response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
        response("HTTP/1.1 401 Unauthorized", "{\"error\":\"forbidden\"}"),
        response(
            "HTTP/1.1 500 Internal Server Error",
            "{\"error\":\"internal_error\"}",
        ),
    ]);
    let store = MemoryStore::new(&origin, credentials("access", "refresh"));
    let client = HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
        .expect("valid origin")
        .with_session(store.clone())
        .expect("valid session");

    let (status, code) =
        operation_status_and_code(client.invoke("catalog.find", &json!({})).unwrap_err());
    assert_eq!((status, code.as_str()), (Some(409), "out_of_stock"));

    let (status, code) =
        operation_status_and_code(client.invoke("auth.refresh", &json!({})).unwrap_err());
    assert_eq!((status, code.as_str()), (Some(401), "invalid_token"));

    let (status, code) =
        operation_status_and_code(client.invoke("catalog.find", &json!({})).unwrap_err());
    assert_eq!((status, code.as_str()), (Some(401), "forbidden"));

    let error = client.invoke("catalog.find", &json!({})).unwrap_err();
    assert_eq!(error.code, "internal_error");
    assert_eq!(error.status, Some(500));
    assert!(error.operation_error.is_some());
    assert!(!error.outcome_unknown);

    assert_eq!(receiver.recv().expect("recorded").path, "/catalog.find");
    assert_eq!(receiver.recv().expect("recorded").path, "/auth.refresh");
    assert_eq!(receiver.recv().expect("recorded").path, "/catalog.find");
    assert_eq!(receiver.recv().expect("recorded").path, "/catalog.find");
    assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 0);
    assert!(store.cleared.lock().expect("cleared log").is_empty());
}

#[test]
fn clears_only_expected_credential_when_refresh_rejected() {
    let (origin, receiver) = serve(&[
        response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
        response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
    ]);
    let store = MemoryStore::new(&origin, credentials("access", "refresh"));
    let client = HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
        .expect("valid origin")
        .with_session(store.clone())
        .expect("valid session");

    let (status, code) =
        operation_status_and_code(client.invoke("catalog.find", &json!({})).unwrap_err());
    assert_eq!((status, code.as_str()), (Some(401), "invalid_token"));

    let cleared = store.cleared.lock().expect("cleared log");
    assert_eq!(cleared.len(), 1);
    assert_eq!(cleared[0].access_token, token("access"));
    assert!(store.state.lock().expect("store state").is_none());
    drop(cleared);
    assert_eq!(receiver.recv().expect("recorded").path, "/catalog.find");
    assert_eq!(receiver.recv().expect("recorded").path, "/auth.refresh");
}

#[test]
fn keeps_rotated_credentials_without_second_refresh() {
    struct OnceRotated {
        origin: String,
        state: Mutex<Option<SessionCredentials>>,
        reads: AtomicUsize,
    }
    impl SessionStore for OnceRotated {
        fn bound_origin(&self) -> String {
            self.origin.clone()
        }

        fn credentials(&self) -> SessionCredentials {
            let read = self.reads.fetch_add(1, Ordering::SeqCst);
            if read < 2 {
                return self
                    .state
                    .lock()
                    .expect("store state")
                    .clone()
                    .expect("initial credentials");
            }
            let rotated = credentials("new_access", "new_refresh");
            *self.state.lock().expect("store state") = Some(rotated.clone());
            rotated
        }

        fn refresh(
            &self,
            _operation: &mut dyn FnMut(
                SessionCredentials,
            ) -> Result<SessionCredentials, ClientError>,
        ) -> Result<SessionCredentials, ClientError> {
            panic!("rotation must not call the refresh operation");
        }

        fn clear(&self, _expected: &SessionCredentials) {
            panic!("rotation must not clear credentials");
        }
    }

    let (origin, receiver) = serve(&[
        response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
        response("HTTP/1.1 200 OK", "{\"ok\":true}"),
    ]);
    let store = Arc::new(OnceRotated {
        origin: origin.clone(),
        state: Mutex::new(Some(credentials("old_access", "old_refresh"))),
        reads: AtomicUsize::new(0),
    });
    let client = HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
        .expect("valid origin")
        .with_session(store.clone())
        .expect("valid session");

    let value = client
        .invoke("catalog.find", &json!({}))
        .expect("call succeeds");
    assert_eq!(value, json!({ "ok": true }));
    assert_eq!(receiver.recv().expect("recorded").path, "/catalog.find");
    assert_eq!(receiver.recv().expect("recorded").path, "/catalog.find");
}

#[test]
fn single_flight_rotates_once_for_concurrent_callers() {
    let originals = Barrier::new(2);
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (joined_sender, joined) = std::sync::mpsc::channel();
    let (origin, receiver) = serve_with(
        &[
            response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
            response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("new_access", "new_refresh"),
            ),
            response("HTTP/1.1 200 OK", "{\"which\":1}"),
            response("HTTP/1.1 200 OK", "{\"which\":2}"),
        ],
        move |index| {
            if index < 2 {
                originals.wait();
            }
            if index == 2 {
                arrived.send(()).unwrap();
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let store = MemoryStore::new(&origin, credentials("old_access", "old_refresh"));
    client::observe_refresh_joins(&(store.clone() as Arc<dyn SessionStore>), joined_sender);
    let client = Arc::new(
        HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
            .expect("valid origin")
            .with_session(store.clone())
            .expect("valid session"),
    );
    let first = {
        let client = client.clone();
        std::thread::spawn(move || client.invoke("catalog.find", &json!({})))
    };
    let second = {
        let client = client.clone();
        std::thread::spawn(move || client.invoke("catalog.find", &json!({})))
    };
    arrival
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    joined
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    release.send(()).unwrap();
    let first_value = first.join().expect("first thread").expect("first result");
    let second_value = second
        .join()
        .expect("second thread")
        .expect("second result");
    let mut results = vec![
        first_value
            .get("which")
            .and_then(serde_json::Value::as_i64)
            .expect("which"),
        second_value
            .get("which")
            .and_then(serde_json::Value::as_i64)
            .expect("which"),
    ];
    results.sort_unstable();
    assert_eq!(results, vec![1, 2]);

    let mut refresh_requests = 0;
    for _ in 0..5 {
        if receiver.recv().expect("recorded").path == "/auth.refresh" {
            refresh_requests += 1;
        }
    }
    assert_eq!(refresh_requests, 1);
    assert_eq!(unwrap_credentials(&store).access_token, token("new_access"));
}

#[test]
fn separate_clients_on_one_store_share_single_flight() {
    let originals = Barrier::new(2);
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (joined_sender, joined) = std::sync::mpsc::channel();
    let (origin, receiver) = serve_with(
        &[
            response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
            response("HTTP/1.1 401 Unauthorized", "{\"error\":\"invalid_token\"}"),
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("new_access", "new_refresh"),
            ),
            response("HTTP/1.1 200 OK", "{\"which\":1}"),
            response("HTTP/1.1 200 OK", "{\"which\":2}"),
        ],
        move |index| {
            if index < 2 {
                originals.wait();
            }
            if index == 2 {
                arrived.send(()).unwrap();
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let store = MemoryStore::new(&origin, credentials("old_access", "old_refresh"));
    client::observe_refresh_joins(&(store.clone() as Arc<dyn SessionStore>), joined_sender);
    let build = || {
        HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
            .expect("valid origin")
            .with_session(store.clone())
            .expect("valid session")
    };
    let first_client = Arc::new(build());
    let second_client = Arc::new(build());
    let first = {
        let client = first_client.clone();
        std::thread::spawn(move || client.invoke("catalog.find", &json!({})))
    };
    let second = {
        let client = second_client.clone();
        std::thread::spawn(move || client.invoke("catalog.find", &json!({})))
    };
    arrival
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    joined
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    release.send(()).unwrap();
    let results: Vec<i64> = [first, second]
        .into_iter()
        .map(|handle| {
            handle
                .join()
                .expect("thread result")
                .expect("call result")
                .get("which")
                .and_then(serde_json::Value::as_i64)
                .expect("which")
        })
        .collect();
    let mut sorted = results;
    sorted.sort_unstable();
    assert_eq!(sorted, vec![1, 2]);

    let mut refresh_requests = 0;
    for _ in 0..5 {
        if receiver.recv().expect("recorded").path == "/auth.refresh" {
            refresh_requests += 1;
        }
    }
    assert_eq!(refresh_requests, 1);
    assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn rejects_wrong_origin_store_before_any_request() {
    let (origin, receiver) = serve(&[response("HTTP/1.1 200 OK", "{}")]);
    let store = MemoryStore::new(
        "https://elsewhere.example.com",
        credentials("access", "refresh"),
    );
    let client = HttpTransport::new(&origin, Some(std::time::Duration::from_secs(10)))
        .expect("valid origin");
    let error = match client.with_session(store) {
        Err(ClientError { message, .. }) => message,
        Ok(_) => panic!("a wrong-origin store must not attach"),
    };
    assert_eq!(error, "session store is bound to a different origin");
    assert!(
        receiver.try_recv().is_err(),
        "no credential or request may reach another origin"
    );
}

#[test]
fn unknown_refresh_blocks_later_calls_on_the_same_store() {
    for (name, reply, save_failure) in [
        ("disconnect", String::new(), None),
        (
            "truncated-401",
            response("HTTP/1.1 401 Unauthorized", "{}")
                .replace("content-length: 2", "content-length: 100"),
            None,
        ),
        ("non-json", response("HTTP/1.1 200 OK", "not JSON"), None),
        (
            "malformed-401",
            response("HTTP/1.1 401 Unauthorized", "{}"),
            None,
        ),
        (
            "non-json-401",
            response("HTTP/1.1 401 Unauthorized", "not JSON"),
            None,
        ),
        (
            "rate-limited",
            response(
                "HTTP/1.1 429 Too Many Requests",
                r#"{"error":"rate_limited"}"#,
            ),
            None,
        ),
        (
            "server-error",
            response(
                "HTTP/1.1 500 Internal Server Error",
                r#"{"error":"internal_error"}"#,
            ),
            None,
        ),
        (
            "invalid-credentials",
            response("HTTP/1.1 200 OK", "{}"),
            None,
        ),
        (
            "save-failure",
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("rotated", "rotated_refresh"),
            ),
            Some(ClientError::local("could not save session".into())),
        ),
        (
            "save-401",
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("rotated", "rotated_refresh"),
            ),
            Some({
                let mut error = ClientError::new("unauthenticated", None, false);
                error.operation_error = Some(client::OperationError {
                    code: "invalid_token".into(),
                    status: 401,
                    response_message: None,
                    fields: Vec::new(),
                });
                error
            }),
        ),
    ] {
        let originals = Barrier::new(2);
        let (arrived, arrival) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let held = Mutex::new(held);
        let (joined_sender, joined) = std::sync::mpsc::channel();
        let (origin, receiver) = serve_with(
            &[
                response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
                response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
                reply,
                response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
                response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
            ],
            move |index| {
                if index < 2 {
                    originals.wait();
                }
                if index == 2 {
                    arrived.send(()).unwrap();
                    held.lock().unwrap().recv().unwrap();
                }
            },
        );
        let initial = credentials(
            &format!("old_access_{name}"),
            &format!("old_refresh_{name}"),
        );
        let store = Arc::new(MemoryStore {
            origin: origin.clone(),
            state: Mutex::new(Some(initial.clone())),
            save_failure,
            ..MemoryStore::default()
        });
        let client = HttpTransport::new(&origin, None)
            .unwrap()
            .with_session(store.clone())
            .unwrap();
        client::observe_refresh_joins(&(store.clone() as Arc<dyn SessionStore>), joined_sender);
        let first_client = client.clone();
        let first = std::thread::spawn(move || first_client.invoke("catalog.find", &json!({})));
        let second_client = client.clone();
        let second = std::thread::spawn(move || second_client.invoke("catalog.find", &json!({})));
        arrival
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        joined
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        release.send(()).unwrap();
        let first_error = first.join().unwrap().unwrap_err();
        let second_error = second.join().unwrap().unwrap_err();
        assert_eq!(
            (
                &first_error.code,
                first_error.status,
                first_error.outcome_unknown
            ),
            (
                &second_error.code,
                second_error.status,
                second_error.outcome_unknown
            ),
            "{name}: all participants must receive the refresh failure"
        );
        assert!(first_error.outcome_unknown, "{name}");
        let later = HttpTransport::new(&origin, None)
            .unwrap()
            .with_session(store.clone())
            .unwrap();
        let error = later.invoke("catalog.find", &json!({})).unwrap_err();
        assert!(!error.outcome_unknown, "{name}: later calls fail locally");
        assert_eq!(
            operation_status_and_code(error),
            (None, "unauthenticated".into()),
            "{name}"
        );
        assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 1, "{name}");
        assert!(
            store.current() == initial,
            "{name}: credentials must remain"
        );
        assert!(store.cleared.lock().unwrap().is_empty(), "{name}");

        *store.state.lock().unwrap() = Some(credentials("new_login", "new_login_refresh"));
        assert_eq!(
            later.invoke("catalog.find", &json!({})).unwrap(),
            json!({"ok":true})
        );
        let paths: Vec<_> = (0..5).map(|_| receiver.recv().unwrap().path).collect();
        assert_eq!(
            paths,
            [
                "/catalog.find",
                "/catalog.find",
                "/auth.refresh",
                "/catalog.find",
                "/catalog.find"
            ]
        );
    }
}

#[test]
fn timed_out_refresh_is_not_automatically_sent_again() {
    let (release, held) = std::sync::mpsc::channel();
    let held = Mutex::new(held);
    let (origin, receiver) = serve_with(
        &[
            response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
            response(
                "HTTP/1.1 200 OK",
                &refresh_body("rotated", "rotated_refresh"),
            ),
            response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        ],
        move |index| {
            if index == 1 {
                held.lock().unwrap().recv().unwrap();
            }
        },
    );
    let store = MemoryStore::new(&origin, credentials("old_access", "old_refresh"));
    let client = HttpTransport::new(&origin, Some(std::time::Duration::from_millis(100)))
        .unwrap()
        .with_session(store.clone())
        .unwrap();
    assert_safe_protocol(
        &client.invoke("catalog.find", &json!({})).unwrap_err(),
        "Could not complete the request. Check your connection and confirm the operation outcome before trying again.",
    );
    release.send(()).unwrap();
    assert_eq!(
        operation_status_and_code(client.invoke("catalog.find", &json!({})).unwrap_err()),
        (None, "unauthenticated".into())
    );
    assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 1);
    let paths: Vec<_> = (0..3).map(|_| receiver.recv().unwrap().path).collect();
    assert_eq!(paths, ["/catalog.find", "/auth.refresh", "/catalog.find"]);
}

#[test]
fn only_valid_401_error_envelopes_clear_expected_credentials() {
    for (index, body) in [
        r#"{"error":"invalid_response"}"#,
        r#"{"error":"invalid_token"}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let (origin, receiver) = serve(&[
            response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
            response("HTTP/1.1 401 Unauthorized", body),
        ]);
        let expected = credentials(
            &format!("old_access_{index}"),
            &format!("old_refresh_{index}"),
        );
        let store = MemoryStore::new(&origin, expected.clone());
        let client = HttpTransport::new(&origin, None)
            .unwrap()
            .with_session(store.clone())
            .unwrap();
        let (status, code) =
            operation_status_and_code(client.invoke("catalog.find", &json!({})).unwrap_err());
        assert_eq!(status, Some(401));
        assert_eq!(
            code,
            if body.contains("invalid_token") {
                "invalid_token"
            } else {
                "invalid_response"
            }
        );
        assert!(store.state.lock().unwrap().is_none());
        assert!(store.cleared.lock().unwrap().as_slice() == [expected]);
        assert_eq!(receiver.recv().unwrap().path, "/catalog.find");
        assert_eq!(receiver.recv().unwrap().path, "/auth.refresh");
    }
}

#[test]
fn stale_refresh_failure_preserves_new_login() {
    for (index, reply) in [
        response("HTTP/1.1 401 Unauthorized", "{}"),
        response("HTTP/1.1 200 OK", "{}"),
    ]
    .into_iter()
    .enumerate()
    {
        let (arrived, arrival) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let held = Mutex::new(held);
        let (origin, receiver) = serve_with(
            &[
                response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
                reply,
                response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
            ],
            move |index| {
                if index == 1 {
                    arrived.send(()).unwrap();
                    held.lock().unwrap().recv().unwrap();
                }
            },
        );
        let store = MemoryStore::new(
            &origin,
            credentials(
                &format!("old_access_{index}"),
                &format!("old_refresh_{index}"),
            ),
        );
        let client = HttpTransport::new(&origin, None)
            .unwrap()
            .with_session(store.clone())
            .unwrap();
        let first = client.clone();
        let call = std::thread::spawn(move || first.invoke("catalog.find", &json!({})));
        arrival
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let login = credentials("new_login", "new_login_refresh");
        *store.state.lock().unwrap() = Some(login.clone());
        release.send(()).unwrap();
        let error = call.join().unwrap().unwrap_err();
        assert_eq!(error.code, "internal");
        assert_eq!(error.status, Some(if index == 0 { 401 } else { 200 }));
        assert!(error.outcome_unknown);
        assert!(store.current() == login);
        assert_eq!(
            client.invoke("catalog.find", &json!({})).unwrap(),
            json!({"ok":true})
        );
        assert_eq!(receiver.recv().unwrap().path, "/catalog.find");
        assert_eq!(receiver.recv().unwrap().path, "/auth.refresh");
        assert_eq!(receiver.recv().unwrap().path, "/catalog.find");
        assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn reopened_store_cannot_reuse_an_uncertain_refresh_token() {
    let (origin, receiver) = serve(&[
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        String::new(),
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
    ]);
    let initial = credentials("old_access", "old_refresh");
    let first_store = MemoryStore::new(&origin, initial.clone());
    let first = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(first_store)
        .unwrap();
    assert!(first.invoke("catalog.find", &json!({})).is_err());
    drop(first);
    let reopened = MemoryStore::new(&origin, initial);
    let later = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(reopened.clone())
        .unwrap();
    assert_eq!(
        operation_status_and_code(later.invoke("catalog.find", &json!({})).unwrap_err()),
        (None, "unauthenticated".into())
    );
    assert_eq!(receiver.recv().unwrap().path, "/catalog.find");
    assert_eq!(receiver.recv().unwrap().path, "/auth.refresh");
    assert_eq!(receiver.recv().unwrap().path, "/catalog.find");
}

#[test]
fn token_stays_blocked_until_store_persistence_is_confirmed() {
    let (origin, receiver) = serve(&[
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("rotated", "rotated_refresh"),
        ),
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        response("HTTP/1.1 200 OK", r#"{"ok":true}"#),
    ]);
    let initial = credentials("old_access", "old_refresh");
    let (arrived, arrival) = std::sync::mpsc::channel();
    let release = Arc::new(Barrier::new(2));
    let store = Arc::new(MemoryStore {
        origin: origin.clone(),
        state: Mutex::new(Some(initial.clone())),
        save_barrier: Some((arrived, release.clone())),
        ..MemoryStore::default()
    });
    let first = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store.clone())
        .unwrap();
    let (done, completed) = std::sync::mpsc::channel();
    let call =
        std::thread::spawn(move || done.send(first.invoke("catalog.find", &json!({}))).unwrap());
    arrival
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let other = MemoryStore::new(&origin, initial);
    let later = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(other)
        .unwrap();
    assert_eq!(
        operation_status_and_code(later.invoke("catalog.find", &json!({})).unwrap_err()),
        (None, "unauthenticated".into())
    );
    release.wait();
    assert_eq!(
        completed
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap(),
        json!({"ok":true})
    );
    call.join().unwrap();
    assert_eq!(store.refresh_calls.load(Ordering::SeqCst), 1);
    let paths: Vec<_> = (0..4).map(|_| receiver.recv().unwrap().path).collect();
    assert_eq!(
        paths,
        [
            "/catalog.find",
            "/auth.refresh",
            "/catalog.find",
            "/catalog.find"
        ]
    );
}

#[test]
fn debug_credentials_hide_tokens() {
    let initial = credentials("old_access", "old_refresh");
    let debug = format!("{initial:?}");
    assert!(!debug.contains(&initial.access_token));
    assert!(!debug.contains(&initial.refresh_token));
}

#[test]
fn store_errors_hide_tokens() {
    let initial = credentials("old_access", "old_refresh");
    let (origin, receiver) = serve(&[
        response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#),
        response(
            "HTTP/1.1 200 OK",
            &refresh_body("rotated", "rotated_refresh"),
        ),
    ]);
    let store = Arc::new(MemoryStore {
        origin: origin.clone(),
        save_failure: Some(ClientError::local(format!(
            "storage failed: {}",
            initial.refresh_token
        ))),
        state: Mutex::new(Some(initial)),
        ..MemoryStore::default()
    });
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store)
        .unwrap();
    let error = client.invoke("catalog.find", &json!({})).unwrap_err();
    assert!(error.to_string() == "session refresh failed");
    assert_eq!(receiver.recv().unwrap().path, "/catalog.find");
    assert_eq!(receiver.recv().unwrap().path, "/auth.refresh");
}

fn panicking_store_notifies_waiters(panic_refresh: bool) {
    struct PanicStore {
        inner: Arc<MemoryStore>,
        panic_refresh: bool,
        arrived: std::sync::mpsc::Sender<()>,
        release: Arc<Barrier>,
    }
    impl SessionStore for PanicStore {
        fn bound_origin(&self) -> String {
            self.inner.bound_origin()
        }
        fn credentials(&self) -> SessionCredentials {
            self.inner.credentials()
        }
        fn refresh(
            &self,
            operation: &mut dyn FnMut(
                SessionCredentials,
            ) -> Result<SessionCredentials, ClientError>,
        ) -> Result<SessionCredentials, ClientError> {
            if self.panic_refresh {
                self.arrived.send(()).unwrap();
                self.release.wait();
                panic!("intentional refresh panic");
            }
            self.inner.refresh(operation)
        }
        fn clear(&self, _expected: &SessionCredentials) {
            self.arrived.send(()).unwrap();
            self.release.wait();
            panic!("intentional clear panic");
        }
    }
    let mut replies =
        vec![response("HTTP/1.1 401 Unauthorized", r#"{"error":"invalid_token"}"#); 4];
    if !panic_refresh {
        replies.push(replies[0].clone());
    }
    let (origin, receiver) = serve(&replies);
    let (arrived, arrival) = std::sync::mpsc::channel();
    let release = Arc::new(Barrier::new(2));
    let store: Arc<dyn SessionStore> = Arc::new(PanicStore {
        inner: MemoryStore::new(&origin, credentials("old_access", "old_refresh")),
        panic_refresh,
        arrived,
        release: release.clone(),
    });
    let (joined_sender, joined) = std::sync::mpsc::channel();
    client::observe_refresh_joins(&store, joined_sender);
    let client = HttpTransport::new(&origin, None)
        .unwrap()
        .with_session(store)
        .unwrap();
    let (done, results) = std::sync::mpsc::channel();
    let spawn = |is_leader| {
        let client = client.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                client.invoke("catalog.find", &json!({}))
            }))
            .map_err(|_| ());
            done.send((is_leader, outcome)).unwrap();
        })
    };
    let leader = spawn(true);
    arrival
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let waiters = [spawn(false), spawn(false)];
    for _ in 0..2 {
        joined
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
    }
    release.wait();
    for _ in 0..3 {
        let (is_leader, outcome) = results
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("flight must finish");
        assert!(outcome.is_ok(), "SDK must recover store panic");
        let error = outcome.unwrap().expect_err("refresh must fail");
        if is_leader {
            assert!(
                matches!(error, ClientError { message, .. } if message == "session refresh failed")
            );
        } else {
            assert_eq!(
                operation_status_and_code(error),
                (None, "unauthenticated".into())
            );
        }
    }
    leader.join().unwrap();
    for waiter in waiters {
        waiter.join().unwrap();
    }
    let later = spawn(false);
    let (_, outcome) = results
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("later call must finish");
    assert_eq!(
        operation_status_and_code(outcome.unwrap().unwrap_err()),
        (None, "unauthenticated".into())
    );
    later.join().unwrap();
    let paths: Vec<_> = (0..replies.len())
        .map(|_| receiver.recv().unwrap().path)
        .collect();
    assert_eq!(
        paths
            .iter()
            .filter(|path| path.as_str() == "/auth.refresh")
            .count(),
        usize::from(!panic_refresh)
    );
}

#[test]
fn refresh_panic_notifies_waiters_and_blocks_later_calls() {
    panicking_store_notifies_waiters(true);
}

#[test]
fn clear_panic_notifies_waiters_and_blocks_later_calls() {
    panicking_store_notifies_waiters(false);
}
