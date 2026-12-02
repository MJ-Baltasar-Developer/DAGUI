// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use auditor_db::DbPool;
use dagui_lib::{ActiveGraphState, export_typescript_bindings, specta_builder, stream_commands};
use tauri::Manager;

fn main() {
    let builder = specta_builder();

    #[cfg(debug_assertions)]
    export_typescript_bindings(&builder);

    let specta_handler = builder.invoke_handler();
    let stream_handler: Box<dyn Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync> =
        Box::new(tauri::generate_handler![
            stream_commands::stream_synthetic_graph,
            stream_commands::parse_and_stream_lockfile,
            stream_commands::stream_github_repo,
            stream_commands::run_github_deep_usage,
            stream_commands::toggle_cluster_view,
            stream_commands::run_full_audit,
            stream_commands::set_audit_lens,
        ]);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(move |invoke: tauri::ipc::Invoke<tauri::Wry>| {
            match invoke.message.command() {
                "stream_synthetic_graph"
                | "parse_and_stream_lockfile"
                | "stream_github_repo"
                | "run_github_deep_usage"
                | "toggle_cluster_view"
                | "run_full_audit"
                | "set_audit_lens" => stream_handler(invoke),
                _ => specta_handler(invoke),
            }
        })
        .setup(move |app| {
            builder.mount_events(app);

            let app_data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("Failed to resolve app_data_dir: {e}"))?;
            let db_path = app_data_dir.join("dagui.db");
            let db_pool = DbPool::open(&db_path)?;

            app.manage(db_pool);
            app.manage(ActiveGraphState::default());

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running DAGUI Tauri application");
}
