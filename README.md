<p align="center">
  <img src="docs/assets/dagui-banner.jpg" alt="DAGUI — 3D Dependencies Auditor" width="100%" />
</p>

<h1 align="center">DAGUI — 3D Dependencies Auditor</h1>

<p align="center">
  <strong>Explore, audit, and secure your project's dependencies in an interactive 3D/2D spatial workspace.</strong><br/>
  Built with Rust, Tauri v2, React 19, Three.js WebGPU, and embedded SQLite — no external scanners or cloud accounts required.
</p>

<p align="center">
  <a href="#-download--install-v003">Download v0.0.3</a> •
  <a href="#-how-to-scan-your-own-local-project">How to Use</a> •
  <a href="#-features">Features</a> •
  <a href="#-supported-ecosystems">Supported Ecosystems</a> •
  <a href="docs/DAGUI_CHEATSHEET.md">Quick-Start Cheat Sheet</a> •
  <a href="#-build-from-source">Build from Source</a>
</p>

---

## Preview

<p align="center">
  <img src="docs/assets/dagui-workspace.jpg" alt="DAGUI Workspace — Left Menu, 3D Sphere, and Right Project Health Report" width="96%" />
  <br/>
  <em>Full Workspace: Toggleable Obsidian Menu (left), interactive 3D Dependency Sphere (center), and Midnight-Teal Project Health Report (right).</em>
</p>

<p align="center">
  <img src="docs/assets/dagui-immersive-3d.jpg" alt="DAGUI Full-Screen 3D Sphere — 688 Rust Crates" width="96%" />
  <br/>
  <em>Immersive 3D Mode: Tuck both side panels away with one click to explore large graphs (688+ packages) across polyglot ecosystems.</em>
</p>

> **Why DAGUI?** Modern apps routinely pull in hundreds of hidden sub-dependencies. Instead of digging through giant text lockfiles, DAGUI renders your entire dependency tree as an interactive 3D sphere, 2D map, or searchable table—showing **what your code actually uses**, **which packages have security bugs or risky licenses**, and **safer modern alternatives**.

---

## Download & Install (`v0.0.3`)

Grab the pre-built desktop installer from the **[Releases](../../releases)** page:

| Platform | Installer | Notes |
| :--- | :--- | :--- |
| **Windows 10 / 11 (x64)** | `DAGUI_0.0.3_x64-setup.exe` or `DAGUI_0.0.3_x64_en-US.msi` | Double-click to install; uses native WebView2 (no admin rights needed for `.exe`) |
| **macOS (Apple Silicon & Intel)** | `DAGUI_0.0.3_universal.dmg` | Drag **DAGUI** into Applications |

> **Note for Windows Beta Testers (SmartScreen):** Because DAGUI is a new open-source student project and does not yet have a paid commercial Authenticode certificate, Windows Defender SmartScreen may show *"Windows protected your PC"* on first launch. Click **`More info`** → **`Run anyway`** to install. All installers are built transparently from this public repository via [GitHub Actions](../../actions/workflows/release.yml).

---

## How to Scan Your Own Local Project

1. **Launch DAGUI** after installing.
2. Make sure your project folder has its dependency file ready (for example: `package-lock.json` from `npm install`, `Cargo.lock` from `cargo build`, `go.mod`, `uv.lock`, `poetry.lock`, `pyproject.toml`, or `requirements.txt`).
3. In the left **Menu** panel (click **`◧ Menu`** at the top if hidden), go to **Open Local Project** and click **`Open Folder`** *(recommended)*:
   - Select the **root folder** of your project repository (not just a single file) — this lets DAGUI auto-detect **all** languages in your repo (e.g., both `CARGO` and `NPM` tabs at the top) **and** scan your actual source code to see which packages are **Used in Code** vs. **Unused**.
   - *(Tip: If you only want to inspect a standalone lockfile without source scanning, click **`Open Lockfile`** instead.)*
4. Open the right **`Report ◨`** panel, pick **How Will You Share This App?** (e.g., *Closed-Source App* or *Web App / SaaS*), and click **`Run Security & Health Scan`** to check:
   - **Known Security Bugs (CVEs)** & actively exploited warnings
   - **Suspicious Code Behavior** & auto-run install scripts
   - **License Compatibility** for your project
   - **Package Maintenance Health** (abandoned or outdated libraries)
5. **Explore & Fix:**
   - Switch lenses in the top bar (**`Usage`** • **`Security`** • **`Behavior`** • **`Licenses`** • **`Health`**) and toggle **`Issues Only`** to spotlight problems.
   - Click any dot in **3D View** (or switch to **`Table`** view) to see **Why Is This Installed?**, exact **`file:line`** usage in your code, and **Safer / Modern Alternatives**.
   - Under **Export Reports** in the right panel, click **`Export SBOM (.json)`** or **`Export Licenses (.txt)`** to save ready-to-attach documentation for your thesis or release.

> **Want to check a GitHub repo without downloading it?** Paste `owner/repo` (or any GitHub URL) into **Scan a GitHub Repo** on the left Menu and click **`Scan`**.

---

## Features

### 1. Three Interactive Views (60 FPS on 10,000+ Packages)
- **3D View:** Hardware-accelerated Three.js `WebGPURenderer` sphere with importance-weighted concentric shells, smooth hover previews, and 1-click **Chain Isolation** (Gold = *Why is this installed?* • Cyan = *What it pulls in*).
- **2D Map:** Smooth orthographic flattening for zero-occlusion dependency path tracing.
- **Table View:** Sortable, searchable table of every package with instant **Show in 3D View** navigation.
- **Full Mouse, Touch & Gamepad Support:** Works seamlessly on laptops, touchscreens, and handheld PCs (pinch-to-zoom, 2-finger pan, twin-stick orbit/pan).

### 2. Five Audit Lenses
Switch lenses anytime from the top bar and toggle **Issues Only** to spotlight problems:

| Lens | What It Checks |
| :--- | :--- |
| **Usage** | Scans your real source code (OXC for JS/TS, Tree-sitter for Rust/Python/Go) to flag **Used in Code**, **Unused**, and **Not Listed in Config** packages—complete with `file:line` call-sites. |
| **Security** | Checks **OSV.dev**, **CISA KEV** (actively exploited bugs), and **FIRST EPSS** exploit probability, prioritized by whether your code actually imports the vulnerable package. Supports **1-click Offline Security DB** mirroring in SQLite. |
| **Behavior** | Embedded pure-Rust **YARA-X** rules separate normal system/network access from suspicious behavior (webhook exfiltration, credential reads, install scripts, external Git/tarball URLs). |
| **Licenses** | Evaluates **SPDX** expressions against your sharing model (*Closed-Source App*, *Web App / SaaS*, *GPL v2/v3*) and traces copyleft conflicts up the tree. |
| **Health** | Combines **OpenSSF Scorecard** (`deps.dev`) and **CHAOSS** metrics (`ecosyste.ms`: Maintainer Bus Factor, Years Behind / Libyear, archived/deprecated status) cached 24h in SQLite. |

### 3. Safer Alternatives, Scan History & Compliance Exports
- **Safer / Modern Alternatives (Anti-Slopsquatting):** Instant built-in replacement suggestions across JS/TS, Rust, Python, and Go, plus live registry-verified peer discovery strictly filtered by age (`≥ 90 days`), adoption, verified source repo, and zero malware advisories.
- **Compare Past Scans:** Every project scan auto-saves a lightweight SQLite snapshot so you can diff `+ Added`, `- Removed`, version changes, and security bug deltas over time.
- **1-Click Reports:** Export a spec-compliant **CycloneDX 1.6 SBOM (`*.cdx.json`)** or a grouped **`THIRD_PARTY_LICENSES.txt`** attribution bundle directly from the Report panel.

---

## Supported Ecosystems

| Ecosystem | Supported Manifests & Lockfiles | Source Code Import Scanner |
| :--- | :--- | :--- |
| **JavaScript / TypeScript** | `package-lock.json` | Native Rust (`oxc_parser`) |
| **Rust** | `Cargo.lock` | Native Rust (`tree-sitter-rust`) |
| **Python** | `uv.lock`, `poetry.lock`, `pyproject.toml`, `requirements.txt` | Native Rust (`tree-sitter-python`) |
| **Go** | `go.mod` | Native Rust (`tree-sitter-go`) |

*Polyglot repositories (e.g., Rust + npm in the same folder) are auto-detected and switchable via top-bar pills. You can also scan public or private **GitHub repositories** directly without cloning them locally.*

---

## Controls

| Action | Mouse / Keyboard | Touchscreen | Controller / Gamepad |
| :--- | :--- | :--- | :--- |
| **Orbit 3D View** | Left-drag | 1-finger drag | Right Stick |
| **Pan Camera** | Right-drag / Shift + Left-drag | 2-finger drag | Left Stick |
| **Zoom In / Out** | Scroll wheel | 2-finger pinch | `RT` / `LT` |
| **Inspect Package** | Left-click dot | Tap dot | Tap or Search |
| **Clear Selection** | Click empty space or `×` | Tap empty space | `B` button |
| **Reset Camera** | **Reset Camera** button | **Reset Camera** | `Y` button |

For a full plain-English walkthrough, see **[docs/DAGUI_CHEATSHEET.md](docs/DAGUI_CHEATSHEET.md)**.

---

## Build from Source

### Prerequisites
- **Node.js 22+** & `npm`
- **Rust (stable)** + platform build tools (Visual Studio C++ Build Tools on Windows; Xcode CLT on macOS)

### Run in Development
```bash
npm install
npm run tauri dev
```

### Build Desktop Installer
```bash
npm run tauri build
```

### Run Full Verification Suite
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm run build
```

---

## Architecture Highlights
- **Zero Sidecar Binaries:** All lockfile parsing, AST scanning, YARA-X rules, SPDX evaluation, and SQLite mirroring run natively in a 7-crate Rust workspace (`auditor-core`, `auditor-layout`, `auditor-ingest`, `auditor-usage`, `auditor-engines`, `auditor-db`, `src-tauri`).
- **Two-Lane IPC:** Typed JSON-RPC via `tauri-specta` + raw zero-copy binary graph streaming via `tauri::ipc::Channel`.
- **Secure Credential Storage:** Optional GitHub Personal Access Tokens are stored strictly in the OS Credential Manager / Keychain (`keyring`), never in `localStorage` or plaintext files.
