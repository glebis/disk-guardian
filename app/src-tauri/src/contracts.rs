//! Personal Contracts review navigation.
//!
//! The webview may only ask to open the compiled Personal Contracts origin,
//! optionally focused on one bounded identifier. It can never supply a URL,
//! path, credential, or any other authority material (spec §8.2, §9).

use tauri_plugin_opener::OpenerExt;

/// Compiled exact origin of the local Personal Contracts application.
const CONTRACTS_ORIGIN: &str = "http://localhost:8080";
const CONTRACTS_PATH: &str = "/contracts";

fn error(code: &str, message: &str) -> String {
    serde_json::json!({ "code": code, "message": message }).to_string()
}

/// Matches Personal Contracts' selector rule: ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$
fn valid_focus(focus: &str) -> bool {
    let mut chars = focus.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    focus.len() <= 128
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

pub fn review_url(focus: Option<&str>) -> Result<String, String> {
    match focus {
        None => Ok(format!("{CONTRACTS_ORIGIN}{CONTRACTS_PATH}")),
        Some(id) if valid_focus(id) => Ok(format!("{CONTRACTS_ORIGIN}{CONTRACTS_PATH}?focus={id}")),
        Some(_) => Err(error(
            "invalid_focus",
            "focus must match the Personal Contracts selector rule",
        )),
    }
}

#[tauri::command]
pub async fn guardian_open_contracts_review(
    app: tauri::AppHandle,
    focus: Option<String>,
) -> Result<(), String> {
    let url = review_url(focus.as_deref())?;
    app.opener()
        .open_url(&url, None::<&str>)
        .map_err(|cause| error("open_failed", &cause.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_compiled_review_url() {
        assert_eq!(review_url(None).unwrap(), "http://localhost:8080/contracts");
        assert_eq!(
            review_url(Some("authorization-1a.b:c-2")).unwrap(),
            "http://localhost:8080/contracts?focus=authorization-1a.b:c-2"
        );
    }

    #[test]
    fn rejects_selector_injection() {
        for bad in ["", "-leading", "a b", "a/../x", "a?x=1", "a#f", "https://evil", &"a".repeat(129)] {
            assert!(review_url(Some(bad)).is_err(), "accepted {bad:?}");
        }
    }
}
