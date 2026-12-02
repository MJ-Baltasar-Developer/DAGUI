---
trigger: glob
pattern: "src-tauri/**/*.rs, src/**/*.ts, src/**/*.tsx"
---
# Tauri IPC and Security Enforcements

- **Lane 1 (Control):** `invoke` + `tauri-specta` (`ErrorHandlingMode::Result`) for small JSON configs and UI state. All Rust I/O commands must be `async`.
- **Lane 2 (Streaming):** `tauri::ipc::Channel` for `Float32Array` coordinates, layout ticks, and progress updates.
- **Lane 3 (Bulk Data):** `register_asynchronous_uri_scheme_protocol` for full graph topologies.
- **Secrets:** `keyring` (v3) crate (`apple-native`, `windows-native`) must handle all GitHub PATs natively inside Rust. The frontend submits a token once via command, and it never persists in JS memory.