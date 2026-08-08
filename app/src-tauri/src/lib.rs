mod contracts;
mod guardian;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            contracts::guardian_open_contracts_review,
            guardian::guardian_get_status,
            guardian::guardian_get_diagnostics,
            guardian::guardian_get_runs,
            guardian::guardian_get_security_status,
            guardian::guardian_get_monitoring_policy,
            guardian::guardian_update_monitoring_policy,
            guardian::guardian_start_scan,
            guardian::guardian_cancel_run,
            guardian::guardian_create_cleanup_preview,
            guardian::guardian_get_cleanup_preview,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Disk Guardian");
}
