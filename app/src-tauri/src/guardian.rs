//! Client for the Guardian service IPC socket, acting as the `guardian-app` principal.
//!
//! The webview never supplies filesystem paths or command strings: the socket and token
//! locations are derived from `$HOME`, and the only client-provided values are an
//! authorization identifier (validated here) and a monitoring policy document (validated
//! by the Guardian service).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

const DATA_DIRECTORY: &str = "Library/Application Support/app.disk-guardian";
const SOCKET_FILE: &str = "guardian.sock";
const TOKEN_FILE: &str = "guardian-app.ipc-token";
const MAX_RESPONSE_BYTES: u64 = 1_048_576;
const TIMEOUT: Duration = Duration::from_secs(5);

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A failure surfaced to the webview as a compact `{"code","message"}` JSON string.
#[derive(Debug)]
pub struct GuardianError {
    code: String,
    message: String,
}

impl GuardianError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.to_owned(), message: message.into() }
    }

    fn into_payload(self) -> String {
        json!({ "code": self.code, "message": self.message }).to_string()
    }
}

type GuardianResult<T> = Result<T, GuardianError>;

fn data_directory() -> GuardianResult<PathBuf> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| GuardianError::new("socket_unavailable", "HOME is not set"))?;
    Ok(PathBuf::from(home).join(DATA_DIRECTORY))
}

fn read_token(directory: &PathBuf) -> GuardianResult<String> {
    let raw = std::fs::read_to_string(directory.join(TOKEN_FILE))
        .map_err(|error| GuardianError::new("token_unavailable", error.to_string()))?;
    let token = raw.trim().to_owned();
    if !is_ipc_token(&token) {
        return Err(GuardianError::new("token_invalid", "IPC token contents are invalid"));
    }
    Ok(token)
}

fn is_ipc_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Guardian accepts `[A-Za-z0-9._-]{1,128}` for both request and authorization identifiers.
fn is_safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Guardian assigns preview identifiers from a slightly wider alphabet than request and
/// authorization identifiers: `[A-Za-z0-9._:-]{1,128}`.
fn is_safe_preview_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

fn next_request_id() -> String {
    let prefix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    let sequence = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("guardian-app-{prefix:08x}-{sequence}")
}

/// Builds the single-line request body sent to the Guardian socket.
fn encode_request(token: &str, request_id: &str, request_type: &str, fields: Map<String, Value>) -> String {
    let mut request = Map::new();
    request.insert("version".to_owned(), json!(1));
    request.insert("type".to_owned(), json!(request_type));
    request.insert("requestId".to_owned(), json!(request_id));
    request.insert("token".to_owned(), json!(token));
    request.extend(fields);
    format!("{}\n", Value::Object(request))
}

/// Maps a Guardian response object onto its `data` payload or a structured failure.
fn decode_response(line: &str, request_id: &str) -> GuardianResult<Value> {
    let response: Value = serde_json::from_str(line)
        .map_err(|error| GuardianError::new("protocol_error", error.to_string()))?;
    if response.get("version") != Some(&json!(1)) {
        return Err(GuardianError::new("protocol_error", "unsupported response version"));
    }
    match response.get("requestId") {
        Some(Value::String(value)) if value == request_id => {}
        _ => return Err(GuardianError::new("protocol_error", "response requestId does not match")),
    }
    if response.get("ok") == Some(&json!(true)) {
        return response
            .get("data")
            .cloned()
            .ok_or_else(|| GuardianError::new("protocol_error", "response is missing data"));
    }
    let error = response.get("error");
    let code = error
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("protocol_error");
    let message = error
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("Guardian rejected the request");
    Err(GuardianError::new(code, message))
}

fn exchange(request_type: &str, fields: Map<String, Value>) -> GuardianResult<Value> {
    let directory = data_directory()?;
    let token = read_token(&directory)?;
    let request_id = next_request_id();
    let body = encode_request(&token, &request_id, request_type, fields);

    let stream = UnixStream::connect(directory.join(SOCKET_FILE))
        .map_err(|error| GuardianError::new("socket_unavailable", error.to_string()))?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(TIMEOUT)))
        .map_err(|error| GuardianError::new("socket_unavailable", error.to_string()))?;

    let mut writer = &stream;
    writer
        .write_all(body.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(socket_write_error)?;

    let mut line = String::new();
    BufReader::new((&stream).take(MAX_RESPONSE_BYTES))
        .read_line(&mut line)
        .map_err(socket_write_error)?;
    if line.is_empty() {
        return Err(GuardianError::new("protocol_error", "Guardian closed the connection"));
    }
    decode_response(line.trim_end(), &request_id)
}

fn socket_write_error(error: std::io::Error) -> GuardianError {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            GuardianError::new("timeout", "Guardian IPC request timed out")
        }
        _ => GuardianError::new("protocol_error", error.to_string()),
    }
}

async fn call(request_type: &'static str, fields: Map<String, Value>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || exchange(request_type, fields))
        .await
        .unwrap_or_else(|error| Err(GuardianError::new("protocol_error", error.to_string())))
        .map_err(GuardianError::into_payload)
}

fn authorization_fields(authorization_id: String) -> Result<Map<String, Value>, String> {
    if !is_safe_identifier(&authorization_id) {
        return Err(GuardianError::new("protocol_error", "authorizationId is invalid").into_payload());
    }
    let mut fields = Map::new();
    fields.insert("authorizationId".to_owned(), json!(authorization_id));
    Ok(fields)
}

#[tauri::command]
pub async fn guardian_get_status() -> Result<Value, String> {
    call("get_status", Map::new()).await
}

#[tauri::command]
pub async fn guardian_get_diagnostics() -> Result<Value, String> {
    call("get_diagnostics", Map::new()).await
}

#[tauri::command]
pub async fn guardian_get_runs() -> Result<Value, String> {
    call("get_runs", Map::new()).await
}

#[tauri::command]
pub async fn guardian_get_security_status() -> Result<Value, String> {
    call("get_security_status", Map::new()).await
}

#[tauri::command]
pub async fn guardian_get_monitoring_policy() -> Result<Value, String> {
    call("get_monitoring_policy", Map::new()).await
}

#[tauri::command]
pub async fn guardian_update_monitoring_policy(
    expected_revision: u64,
    policy: Value,
) -> Result<Value, String> {
    let mut fields = Map::new();
    fields.insert("expectedRevision".to_owned(), json!(expected_revision));
    fields.insert("policy".to_owned(), policy);
    call("update_monitoring_policy", fields).await
}

#[tauri::command]
pub async fn guardian_start_scan(authorization_id: String) -> Result<Value, String> {
    call("start_scan", authorization_fields(authorization_id)?).await
}

#[tauri::command]
pub async fn guardian_cancel_run(authorization_id: String) -> Result<Value, String> {
    call("cancel_run", authorization_fields(authorization_id)?).await
}

/// The selection is passed through untouched: Guardian resolves the candidate keys against
/// its own root table and validates them, and the webview never supplies absolute paths.
#[tauri::command]
pub async fn guardian_create_cleanup_preview(entries: Value) -> Result<Value, String> {
    let mut fields = Map::new();
    fields.insert("entries".to_owned(), entries);
    call("create_cleanup_preview", fields).await
}

#[tauri::command]
pub async fn guardian_get_cleanup_preview(preview_ref: String) -> Result<Value, String> {
    if !is_safe_preview_ref(&preview_ref) {
        return Err(GuardianError::new("protocol_error", "previewRef is invalid").into_payload());
    }
    let mut fields = Map::new();
    fields.insert("previewRef".to_owned(), json!(preview_ref));
    call("get_cleanup_preview", fields).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_a_single_line_request_with_the_guardian_envelope() {
        let mut fields = Map::new();
        fields.insert("authorizationId".to_owned(), json!("authorization-1"));
        let body = encode_request(&"a".repeat(64), "request-1", "start_scan", fields);
        assert!(body.ends_with('\n'));
        assert_eq!(body.matches('\n').count(), 1);
        let request: Value = serde_json::from_str(body.trim_end()).unwrap();
        assert_eq!(request["version"], json!(1));
        assert_eq!(request["type"], json!("start_scan"));
        assert_eq!(request["requestId"], json!("request-1"));
        assert_eq!(request["token"], json!("a".repeat(64)));
        assert_eq!(request["authorizationId"], json!("authorization-1"));
    }

    #[test]
    fn generated_request_ids_are_unique_and_wire_safe() {
        let first = next_request_id();
        let second = next_request_id();
        assert_ne!(first, second);
        for id in [first, second] {
            assert!(is_safe_identifier(&id), "{id} is not a safe identifier");
        }
    }

    #[test]
    fn returns_the_data_payload_for_an_accepted_request() {
        let line = r#"{"version":1,"requestId":"request-1","ok":true,"data":{"health":"ok"}}"#;
        let data = decode_response(line, "request-1").unwrap();
        assert_eq!(data, json!({ "health": "ok" }));
    }

    #[test]
    fn preserves_the_guardian_error_code_and_message() {
        let line = r#"{"version":1,"requestId":"request-1","ok":false,"error":{"code":"authorization_failed","message":"client is not authorized for this request type"}}"#;
        let error = decode_response(line, "request-1").unwrap_err().into_payload();
        assert_eq!(
            error,
            r#"{"code":"authorization_failed","message":"client is not authorized for this request type"}"#
        );
    }

    #[test]
    fn rejects_malformed_and_mismatched_responses() {
        for line in ["not json", r#"{"version":2,"requestId":"request-1","ok":true,"data":1}"#] {
            let error = decode_response(line, "request-1").unwrap_err();
            assert_eq!(error.code, "protocol_error");
        }
        let mismatched = r#"{"version":1,"requestId":"other","ok":true,"data":1}"#;
        assert_eq!(decode_response(mismatched, "request-1").unwrap_err().code, "protocol_error");
    }

    #[test]
    fn validates_tokens_and_client_supplied_identifiers() {
        assert!(is_ipc_token(&"a1".repeat(32)));
        assert!(!is_ipc_token(&"A".repeat(64)));
        assert!(!is_ipc_token(&"a".repeat(63)));
        assert!(is_safe_identifier("authorization-1.v2_x"));
        assert!(!is_safe_identifier(""));
        assert!(!is_safe_identifier("../escape"));
        assert!(!is_safe_identifier(&"a".repeat(129)));
    }

    #[test]
    fn validates_preview_references() {
        assert!(is_safe_preview_ref("preview:2026-08-08.v1_a-b"));
        assert!(is_safe_preview_ref(&"a".repeat(128)));
        assert!(!is_safe_preview_ref(""));
        assert!(!is_safe_preview_ref("../escape"));
        assert!(!is_safe_preview_ref("preview ref"));
        assert!(!is_safe_preview_ref(&"a".repeat(129)));
        // The colon is accepted here but not by the identifier alphabet.
        assert!(!is_safe_identifier("preview:1"));
    }

    #[test]
    fn encodes_the_cleanup_preview_request_envelopes() {
        let entries = json!([{ "scopeId": "user.caches", "relativePath": "example/blob", "kind": "file" }]);
        let mut fields = Map::new();
        fields.insert("entries".to_owned(), entries.clone());
        let body = encode_request(&"a".repeat(64), "request-1", "create_cleanup_preview", fields);
        let request: Value = serde_json::from_str(body.trim_end()).unwrap();
        assert_eq!(request["type"], json!("create_cleanup_preview"));
        assert_eq!(request["entries"], entries);

        let mut fields = Map::new();
        fields.insert("previewRef".to_owned(), json!("preview:1"));
        let body = encode_request(&"a".repeat(64), "request-2", "get_cleanup_preview", fields);
        let request: Value = serde_json::from_str(body.trim_end()).unwrap();
        assert_eq!(request["type"], json!("get_cleanup_preview"));
        assert_eq!(request["previewRef"], json!("preview:1"));
    }

    #[test]
    fn maps_timeouts_onto_the_timeout_code() {
        let timed_out = std::io::Error::new(std::io::ErrorKind::WouldBlock, "would block");
        assert_eq!(socket_write_error(timed_out).code, "timeout");
    }
}
