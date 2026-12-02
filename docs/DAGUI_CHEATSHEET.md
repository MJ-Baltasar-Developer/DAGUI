# DAGUI — Quick-Start & Visual Reading Cheat Sheet

A plain-English reference for launching, navigating, and reading everything inside **DAGUI (Dependencies Auditor)**.

---

## 1. Launching the App

From PowerShell:
```powershell
cd C:\Users\balta\Desktop\DAGUI
npm run tauri dev
```
*(If `cargo` isn't recognized in an older terminal window, run `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"` first.)*

---

## 2. Navigation Controls (Mouse + Legion Go Touch & Gamepad)

| Action | Mouse / Keyboard | Legion Go Touchscreen | Legion Go Controller |
| :--- | :--- | :--- | :--- |
| **Orbit 3D Sphere** | Left-drag | 1-finger drag | Right Stick |
| **Pan Camera** | Right-drag or Shift + Left-drag | 2-finger drag | Left Stick |
| **Zoom In / Out** | Scroll wheel | 2-finger pinch | `RT` (Zoom In) / `LT` (Zoom Out) |
| **Inspect & Isolate Node** | Left-click a dot | Tap a dot | Tap screen or search |
| **Hover Preview** | Hover near any dot (18px snap) | — | — |
| **Clear Selection** | Click empty space or `×` | Tap empty space | `B` button |
| **Reset Camera** | **Reset View** button | **Reset View** button | `Y` button |
| **Hug Dashboard Away** | Click `‹` / `›` tab on left edge | Tap `‹` / `›` tab | Tap `‹` / `›` tab |

---

## 3. Loading Projects & Switching Views

- **Open Project Folder (Recommended for local repos):** Auto-detects **all** lockfiles (`Cargo.lock`, `package-lock.json`, `go.mod`, `uv.lock`, `poetry.lock`, `pyproject.toml`, `requirements.txt`), runs the **AST Usage Mapper** (OXC + Tree-sitter) to find real source-code call-sites, and runs local YARA-X & SPDX checks.
- **Polyglot Ecosystem Pills (Top Bar):** When a repo has multiple ecosystems (e.g. `CARGO 603` | `NPM 87`), tap a pill to switch instantly.
- **GitHub Zero-Clone Audit:** Type `owner/repo` or a full GitHub URL and click **Audit** to fetch just the lockfile via the GitHub Git Trees API (no clone required). Store a GitHub PAT in **OS Keyring & Diagnostics** (saved in Windows Credential Manager) to raise the rate limit from `60/hr` to `5,000/hr`.
- **View Modes (Top Bar):**
  - **3D Sphere:** Interactive JARVIS concentric holographic globe.
  - **2D Tactical:** Smoothly flattens the sphere to 2D Orthographic for zero-occlusion path auditing.
  - **Audit Matrix:** Sortable, filterable table of every package with CVEs, leakage flags, licenses, and a **Fly To** button to jump straight to that node in 3D.

---

## 4. How to Read the JARVIS Holographic Sphere

### Spatial Shells (Core → Outer)
- **Glowing Core (`r = 0`):** Your root project / workspace crates.
- **Inner Shell (Closest to Core):** Most important dependencies (direct dependencies, most-depended-upon hubs, and actively imported packages).
- **Mid & Outer Shells:** Transitive dependencies and peripheral leaves further down the tree.
- **Large Violet Nodes (`Leiden Super-Nodes`):** On large graphs (>300 nodes), tightly linked transitive communities auto-collapse into a single violet node so you don't get a tangled cobweb. Click it → **Expand Leiden Cluster** (or click **Expand All** in the left dashboard).

### When You Click Any Node (Chain Isolation)
All unrelated nodes dim into the background, and two paths light up:
- **White Node:** The package you selected.
- **Gold Path (`#fbbf24`):** **Shortest Ancestor Chain** from your root project to this package — shows *which direct dependency pulled it in* and controls its version.
- **Electric Cyan Path (`#22d3ee`):** **Downstream Transitive Chain** — everything this package pulls in beneath it.

---

## 5. How to Read the 5 Audit Lenses & Badges

Switch lenses anytime in the top **Orbital Command Bar**, and toggle **Flagged Only** to dim clean packages and spotlight only problems.

### Lens 1: `Usage` ("What does it do in my project?")
| Color / Badge | Meaning |
| :--- | :--- |
| **Cyan (`Root`)** | Your project itself. |
| **Emerald (`Active Direct`)** | Declared directly in your manifest **and** actively imported in your source files (Node Inspector shows exact imported symbols and `file:line` call-sites). |
| **Amber (`Unused Bloat`)** | Declared directly, but zero static imports were found in scanned source files. Potential bloat to remove *(note: CLI/config tools or dynamic imports may still use it)*. |
| **Coral/Red (`Phantom / Ghost`)** | Imported in your code without being declared directly in your manifest — fragile if a transitive package updates and removes it. |
| **Blue / Indigo (`Transitive Only`)** | Pulled in indirectly by another dependency (not imported directly by your code). |
| **Violet (`Leiden Cluster`)** | Collapsed community of transitive packages. |

### Lens 2: `CVEs` (Engine 1A — Security Advisories)
Click **Run Full Audit** in the right-hand **Mission Audit Brief** to scan against `OSV.dev`, **CISA KEV**, and **FIRST EPSS** (or click **Sync Offline OSV Mirror** + toggle **Offline: ON** for air-gapped scans).
- **Emerald:** `0` known CVEs.
- **Amber:** Moderate/Low advisory.
- **Crimson:** High/Critical CVE or **CISA KEV** (confirmed actively exploited in the wild).
- **Reachability Tiers (in Node Inspector):**
  - **`Tier C (Active Call-Site)`** — Highest priority: vulnerable package is actively imported by your code.
  - **`Tier B (Transitive Prod)`** — In production dependency tree, not directly imported.
  - **`Tier A (Dev Only)`** — Only used in dev/test/build scope.
- **EPSS %:** Estimated probability (0–100%) that this CVE will be exploited in the wild in the next 30 days.

### Lens 3: `Leakage` (Engine 1B — Behavioral & Supply-Chain Hygiene)
Separates **neutral capabilities** from **real threat indicators**:
- **Emerald:** No risky behaviors detected.
- **Sky Blue (`CAP_*`):** Neutral capability detected by YARA-X (e.g. `CAP_NETWORK_EGRESS`, `CAP_PROCESS_SHELL_EXEC`, `CAP_ENV_VARS_READ`). Normal for HTTP clients or build tools.
- **Amber (`Install Script` / `Git URL`):** Runs `preinstall`/`postinstall` scripts on install or pulls from a non-registry URL.
- **Crimson (`THREAT_*`):** High-risk indicator (hardcoded Discord/Telegram/webhook exfiltration, `.npmrc`/`.ssh`/AWS credential reads, or high-entropy obfuscated base64+eval).
- **Risk-Accept (Pin SHA-256):** Approves a reviewed package pinned to its exact SHA-256 hash in SQLite — if a future version changes code/checksum, the alert automatically re-triggers!

### Lens 4: `Licenses` (Engine 2 — SPDX & OSADL Compatibility)
Choose your **Distribution Profile** in the right-hand **Mission Audit Brief** (`Proprietary Binary`, `Proprietary Dynamic`, `Hosted SaaS`, `GPL-2.0`, `GPL-3.0`):
- **Emerald (`Clear`):** Compatible with your profile (dual licenses like `MIT OR GPL-3.0` automatically pick the cleanest branch).
- **Amber (`Conditional / Review`):** Weak copyleft (e.g. `LGPL` static linking, `MPL-2.0`) or a parent pulling in a downstream copyleft conflict.
- **Crimson (`Conflict`):** Incompatible copyleft (e.g. `GPL-3.0` in a Proprietary Binary, `AGPL-3.0` in Hosted SaaS, or `Apache-2.0` in a strict `GPL-2.0-only` project).
- **Slate (`Unclassified`):** License not listed in the lockfile — click **Run Full Audit** (online) to hydrate missing licenses from `deps.dev`, or enter a manual **Pin Override** (SHA-256 pinned).

### Lens 5: `Health` (Engine 3 — OpenSSF Scorecard & CHAOSS Maintenance)
Click **Run Full Audit** (Online + Cache) to assemble maintenance signals from `deps.dev` (OpenSSF Scorecard) and `ecosyste.ms` (CHAOSS Bus Factor, Libyear, and archived status), cached 24h in SQLite:
- **Emerald (`Healthy`):** Actively maintained with healthy Scorecard and release cadence.
- **Amber (`Aging / High Libyear`):** Installed version trails the latest release by `> 1.5` libyears or has a moderate Scorecard (`< 6.0/10`).
- **Crimson (`At Risk / Bus Factor`):** Source repository is archived, package is deprecated, Scorecard `< 4.0/10`, or single-maintainer Bus Factor (`1`) combined with `> 2.0` libyears of lag.
- **Slate (`Unchecked`):** Not yet audited online or unindexed.

---

## 6. Better Alternatives, Graph Diffing & Compliance Exports
- **Better Alternatives (Anti-Slopsquatting):** Inside the **Node Inspector**, curated **Tier 1** replacements (`e18e` JS/TS, `blessed.rs`/RustSec Rust, Python, Go) appear instantly with migration caveats. Click **Find Registry-Verified Peers (Tier 2)** to query live `ecosyste.ms` peers strictly filtered by anti-slopsquatting gates (`≥ 90 days` package age, established adoption, verified source repo, not deprecated, zero `MAL-*` advisories).
- **Historical Graph Diffing:** Every local/GitHub scan auto-saves a snapshot in SQLite WAL. Use **Compare vs. prior snapshot** in the right-hand **Mission Audit Brief** to see `+ Added`, `- Removed`, `Version Changed`, and `Node / Edge / CVE Deltas`.
- **1-Click Compliance Exports:** In the **Mission Audit Brief**, click **Export CycloneDX 1.6** (`*.cdx.json` with full PURLs, hashes, licenses, and edges) or **Export LICENSES.txt** (`THIRD_PARTY_LICENSES.txt` attribution bundle).

---

## 7. Theme & Diagnostics
- **Theme Switcher (`System` | `Dark` | `Light`):** Located at the top of the left Dashboard; adapts both the UI panels and the 3D holographic backdrop.
- **OS Keyring & Diagnostics:** Collapsible section at the bottom of the left Dashboard to store/clear your GitHub PAT in Windows Credential Manager and verify SQLite WAL health (`ping`).
