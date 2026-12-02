---
name: scaffold-session-1
description: Initializes the Tauri v2, React 19, and Rust SQLite workspace for the Dependencies Auditor.
---
# Scaffold Session 1

1. Initialize the workspace using `create-tauri-app` (v2) with React, TypeScript, and Vite.
2. In `src-tauri/Cargo.toml`, add `rusqlite` (bundled feature), `keyring` (v3, apple-native/windows-native features), `tokio` (full), `tauri-specta` (v2 RC), `specta`, and `petgraph`.
3. In `package.json`, install `three` (latest), `@react-three/fiber`, `@three.ez/instanced-mesh`, and `zustand`.
4. Configure Vite and Tauri configs to align the `src-tauri` output cleanly, avoiding lockfile collision bugs.
5. In `src-tauri/src/main.rs`, set up the SQLite connection pool in Tauri state and initialize the schema for `projects`, `packages`, `graph_edges`, and `audit_findings`.
6. Expose a basic typed ping command via `tauri-specta` to verify end-to-end TypeScript bindings generation.
7. Scaffold a placeholder R3F `Canvas` component in `App.tsx` explicitly requesting the `WebGPURenderer`.