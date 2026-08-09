//! Client for the Guardian service IPC socket, acting as the `guardian-app` principal.
//!
//! The webview never supplies filesystem paths or command strings: the socket and token
//! locations are derived from `$HOME`, and the only client-provided values are an
//! authorization identifier (validated here) and a monitoring policy document (validated
//! by the Guardian service).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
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

/// Reads the IPC token only from a path that cannot have been substituted: the
/// containing directory and the file itself must both be owner-only and neither may
/// be a symlink. The open uses `O_NOFOLLOW` so the check and the read cannot be
/// separated by a swap.
fn read_token(directory: &Path) -> GuardianResult<String> {
    validate_directory(directory)?;

    let path = directory.join(TOKEN_FILE);
    reject_symlink(&path, "IPC token")?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(no_follow_flag())
        .open(&path)
        .map_err(|error| GuardianError::new("token_unavailable", error.to_string()))?;
    validate_regular_owner_only(&file, "IPC token")?;

    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|error| GuardianError::new("token_unavailable", error.to_string()))?;
    let token = raw.trim().to_owned();
    if !is_ipc_token(&token) {
        return Err(GuardianError::new("token_invalid", "IPC token contents are invalid"));
    }
    Ok(token)
}

/// The data directory holds the token and the socket, so a permissive or substituted
/// directory would defeat every check made on its contents.
fn validate_directory(path: &Path) -> GuardianResult<()> {
    reject_symlink(path, "IPC directory")?;
    let metadata = fs::metadata(path)
        .map_err(|error| GuardianError::new("socket_unavailable", error.to_string()))?;
    if !metadata.is_dir() {
        return Err(GuardianError::new("socket_unavailable", "IPC directory is not a directory"));
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(GuardianError::new("socket_unavailable", "IPC directory must have mode 0700"));
    }
    if metadata.uid() != effective_uid() {
        return Err(GuardianError::new(
            "socket_unavailable",
            "IPC directory is not owned by the current user",
        ));
    }
    Ok(())
}

/// Refuses to connect to anything that is not the Guardian service's own owner-only
/// socket, so a planted regular file or another user's socket cannot impersonate it.
fn validate_socket(path: &Path) -> GuardianResult<()> {
    reject_symlink(path, "IPC socket")?;
    let metadata = fs::metadata(path)
        .map_err(|error| GuardianError::new("socket_unavailable", error.to_string()))?;
    if !metadata.file_type().is_socket() {
        return Err(GuardianError::new("socket_unavailable", "IPC socket path is not a Unix socket"));
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(GuardianError::new("socket_unavailable", "IPC socket must have mode 0600"));
    }
    if metadata.uid() != effective_uid() {
        return Err(GuardianError::new(
            "socket_unavailable",
            "IPC socket is not owned by the current user",
        ));
    }
    Ok(())
}

fn reject_symlink(path: &Path, label: &str) -> GuardianResult<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| GuardianError::new("socket_unavailable", error.to_string()))?;
    if metadata.file_type().is_symlink() {
        return Err(GuardianError::new(
            "socket_unavailable",
            format!("{label} must not be a symlink"),
        ));
    }
    Ok(())
}

/// Checked against the open descriptor rather than the path, so the file that was
/// validated is necessarily the file that is read.
fn validate_regular_owner_only(file: &File, label: &str) -> GuardianResult<()> {
    let metadata = file
        .metadata()
        .map_err(|error| GuardianError::new("token_unavailable", error.to_string()))?;
    if !metadata.is_file() {
        return Err(GuardianError::new("token_invalid", format!("{label} is not a regular file")));
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(GuardianError::new("token_invalid", format!("{label} must have mode 0600")));
    }
    if metadata.uid() != effective_uid() {
        return Err(GuardianError::new(
            "token_invalid",
            format!("{label} is not owned by the current user"),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn no_follow_flag() -> i32 {
    0x0000_0100
}

#[cfg(not(target_os = "macos"))]
fn no_follow_flag() -> i32 {
    0x0002_0000
}

fn effective_uid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments, has no preconditions, and cannot fail.
    unsafe { geteuid() }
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

    let socket_path = directory.join(SOCKET_FILE);
    validate_socket(&socket_path)?;
    let stream = UnixStream::connect(&socket_path)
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

    /// Builds a data directory that passes every check, so each test can spoil
    /// exactly one property and attribute the rejection to it.
    fn valid_directory() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let token = directory.path().join(TOKEN_FILE);
        std::fs::write(&token, "a1".repeat(32)).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        directory
    }

    #[test]
    fn reads_a_token_from_an_owner_only_directory() {
        let directory = valid_directory();
        assert_eq!(read_token(directory.path()).unwrap(), "a1".repeat(32));
    }

    #[test]
    fn rejects_a_group_or_world_readable_token() {
        for mode in [0o640, 0o604, 0o666] {
            let directory = valid_directory();
            let token = directory.path().join(TOKEN_FILE);
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(mode)).unwrap();
            let error = read_token(directory.path()).unwrap_err();
            assert_eq!(error.code, "token_invalid", "accepted token mode {mode:o}");
        }
    }

    #[test]
    fn rejects_a_permissive_data_directory() {
        for mode in [0o755, 0o777, 0o750] {
            let directory = valid_directory();
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode))
                .unwrap();
            let error = read_token(directory.path()).unwrap_err();
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            assert_eq!(error.code, "socket_unavailable", "accepted directory mode {mode:o}");
        }
    }

    #[test]
    fn refuses_to_follow_a_symlinked_token() {
        let directory = valid_directory();
        let elsewhere = tempfile::tempdir().unwrap();
        let planted = elsewhere.path().join("planted-token");
        std::fs::write(&planted, "b2".repeat(32)).unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o600)).unwrap();

        let token = directory.path().join(TOKEN_FILE);
        std::fs::remove_file(&token).unwrap();
        std::os::unix::fs::symlink(&planted, &token).unwrap();

        let error = read_token(directory.path()).unwrap_err();
        assert_eq!(error.code, "socket_unavailable");
        assert!(error.message.contains("symlink"), "unexpected message: {}", error.message);
    }

    #[test]
    fn rejects_a_socket_path_that_is_not_a_socket() {
        let directory = valid_directory();
        let socket = directory.path().join(SOCKET_FILE);
        std::fs::write(&socket, b"").unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();

        let error = validate_socket(&socket).unwrap_err();
        assert_eq!(error.code, "socket_unavailable");
        assert!(error.message.contains("not a Unix socket"), "{}", error.message);
    }

    #[test]
    fn accepts_an_owner_only_socket_and_rejects_a_permissive_one() {
        let directory = valid_directory();
        let socket = directory.path().join(SOCKET_FILE);
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_socket(&socket).is_ok());

        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(validate_socket(&socket).unwrap_err().code, "socket_unavailable");
    }

    #[test]
    fn reports_a_missing_token_as_unavailable_not_invalid() {
        let directory = valid_directory();
        std::fs::remove_file(directory.path().join(TOKEN_FILE)).unwrap();
        assert_eq!(read_token(directory.path()).unwrap_err().code, "socket_unavailable");
    }

    /// Checks the validators against the real service rather than a fixture, so a
    /// rule that is too strict for the daemon's own layout fails here instead of in
    /// the app. Requires a running Guardian: `cargo test -- --ignored`.
    #[test]
    #[ignore = "requires a running Guardian service"]
    fn accepts_the_live_guardian_directory_socket_and_token() {
        let directory = data_directory().unwrap();
        validate_directory(&directory).expect("live data directory rejected");
        read_token(&directory).expect("live IPC token rejected");
        validate_socket(&directory.join(SOCKET_FILE)).expect("live IPC socket rejected");
    }

    #[test]
    fn maps_timeouts_onto_the_timeout_code() {
        let timed_out = std::io::Error::new(std::io::ErrorKind::WouldBlock, "would block");
        assert_eq!(socket_write_error(timed_out).code, "timeout");
    }
}
