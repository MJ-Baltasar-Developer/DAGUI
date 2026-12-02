# Dependencies Auditor - Core Architecture Invariants

**Stack:** Tauri v2 (Rust), React 19, TypeScript, Vite.
**Target OS:** Windows 10/11, macOS (Linux explicitly deferred).
**Target Ecosystems:** JS/TS, Rust, Python, Go.
**Data Model:** Full offline OSV vulnerability mirroring via embedded SQLite (`rusqlite` WAL mode).

## Hard Constraints
1. **IPC Bandwidth:** Never return raw byte arrays (`Vec<u8>`) over `invoke()`. Use `tauri::ipc::Channel` for high-throughput scan streams and custom URI schemes for bulk graph >2MB payloads. Use `tauri-specta` (v2 RC) strictly for typed JSON RPC commands.
2. **Graphics Engine:** Use Three.js `WebGPURenderer` + TSL (`RenderPipeline` + `bloom()`) via R3F. Mandate native `THREE.InstancedMesh` (single draw call) for graph nodes — `@three.ez/instanced-mesh` (`InstancedMesh2` v0.3.16) is WebGL2-only (`getContext()` / `onBeforeCompile`) and incompatible with `WebGPURenderer`. Legacy `ShaderMaterial` and `EffectComposer` are banned.
3. **Security:** Never store GitHub PATs or credentials in `localStorage`, `tauri-plugin-store`, or Stronghold. Use Rust's `keyring` crate.
4. **Sidecars:** No bundled binaries (no Syft/Trivy). Use native Rust `petgraph` parsers for the 4 MVP ecosystems.
5. **Backups & Verification:** Create a verified Git commit/tag (or `.backups/` snapshot) before major milestones, and run `cargo clippy --workspace --all-targets`, `cargo test --workspace`, and `npm run build` before completion.
6. **CI/CD:** Maintain `.github/workflows/ci.yml` (formatting, lints, workspace tests, frontend build across Windows + macOS) in every project.