use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{ClientError, HttpTransport, SessionBackend, device, invalid_token_error};

/// Source and actual storage time of a generated read result.
#[derive(Debug, Default)]
pub struct ReadMetadata {
    pub from_cache: bool,
    pub pending: bool,
    pub stored_at: Option<String>,
}

impl HttpTransport {
    pub(super) fn read_offline(
        &self,
        operation: &str,
        input: &Value,
        revision: &str,
        public: bool,
        decode: &mut dyn FnMut(Value) -> Result<Value, ClientError>,
    ) -> Result<ReadMetadata, ClientError> {
        let backend = self.session_store().map_err(storage_error)?;
        let Some(SessionBackend::Device(store)) = backend.as_ref() else {
            decode(self.invoke_operation(operation, input, public)?)?;
            return Ok(ReadMetadata::default());
        };
        let credentials = store
            .read()
            .and_then(|snapshot| snapshot.credentials())
            .map_err(storage_error)?;
        let Some(expires) = crate::date_time::parse_rfc3339(&credentials.expires_at) else {
            if credentials.is_empty() {
                decode(self.invoke_operation(operation, input, public)?)?;
                return Ok(ReadMetadata::default());
            }
            return Err(storage_error(device::error("corrupt")));
        };
        let mut canonical = input.clone();
        canonical.sort_all_objects();
        let material = serde_json::to_vec(&(&credentials.user_id, operation, revision, canonical))
            .map_err(|_| ClientError::local("invalid operation request".into()))?;
        let key = hex::encode(Sha256::digest(material));
        let backend = SessionBackend::Device(store.clone());
        let validated = match self.invoke_session_operation(
            operation,
            input,
            public,
            &backend,
            Some(credentials.clone()),
        ) {
            Ok(value) => Some(decode(value)?),
            Err(error) if error.connection_lost => None,
            Err(error) => return Err(error),
        };
        let now = OffsetDateTime::now_utc();
        for _ in 0..3 {
            let mut snapshot = store.read().map_err(storage_error)?;
            let current = snapshot.credentials().map_err(storage_error)?;
            credentials.require_same_session(&current)?;
            if !snapshot.refreshing.is_empty() {
                return Err(invalid_token_error());
            }
            let previous = snapshot.observed_at;
            let now_millis = (now.unix_timestamp_nanos() / 1_000_000) as i64;
            snapshot.observed_at = now_millis.max(previous);
            let from_cache = validated.is_none();
            let expired = from_cache
                && (now_millis < previous
                    || expires.unix_timestamp_nanos() / 1_000_000
                        <= i128::from(snapshot.observed_at));
            let saved = if let Some(value) = validated.as_ref() {
                let stored_at = now
                    .format(&Rfc3339)
                    .map_err(|_| storage_error(device::error("corrupt")))?;
                snapshot.reads.insert(
                    key.clone(),
                    device::ReadEntry {
                        stored_at: stored_at.clone(),
                        output: value.clone(),
                    },
                );
                Some(stored_at)
            } else if !expired {
                snapshot
                    .reads
                    .get(&key)
                    .map(|entry| {
                        if crate::date_time::parse_rfc3339(&entry.stored_at).is_none() {
                            return Err(storage_error(device::error("corrupt")));
                        }
                        decode(entry.output.clone())
                            .map_err(|_| storage_error(device::error("corrupt")))?;
                        Ok(entry.stored_at.clone())
                    })
                    .transpose()?
            } else {
                None
            };
            if !store
                .replace(snapshot.generation, snapshot)
                .map_err(storage_error)?
            {
                continue;
            }
            store.ensure_usable().map_err(storage_error)?;
            if expired {
                return Err(invalid_token_error());
            }
            let stored_at = saved.ok_or_else(|| {
                let mut error = ClientError::new("offline_cache_miss", None, false);
                error.message = "No cached result for this operation and input.".into();
                error
            })?;
            return Ok(ReadMetadata {
                from_cache,
                pending: false,
                stored_at: Some(stored_at),
            });
        }
        Err(storage_error(device::error("unavailable")))
    }
}

fn storage_error(error: ClientError) -> ClientError {
    if !error.message.starts_with("device_storage_") {
        return error;
    }
    let reason = match error.code.as_str() {
        "data_loss" | "unimplemented" => "data_loss",
        "resource_exhausted" => "resource_exhausted",
        _ => "failed_precondition",
    };
    let mut error = ClientError::new("offline_storage_error", None, false);
    error.reason = Some(reason);
    error.message = "Could not use offline storage.".into();
    error
}
