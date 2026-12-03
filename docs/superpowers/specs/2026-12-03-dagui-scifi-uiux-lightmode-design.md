# DAGUI Sci-Fi UI/UX Elevation & Daylight Tactical Blueprint Light Mode

**Date:** 2026-12-03  
**Approach Selected:** Approach A — Daylight Tactical Blueprint + Full HUD Polish  
**Stack:** Tauri v2, React 19, TypeScript, Vite, Three.js `WebGPURenderer` + TSL (`RenderPipeline` + `bloom()`), native `THREE.InstancedMesh`

---

## 1. Intent & Why

DAGUI is a local-first, offline-capable 3D Dependencies Auditor desktop app with a distinctive sci-fi holographic telemetry identity. Currently:
1. **Light Mode 3D Sphere is nearly invisible:** Node colors are multiplied by `1.32×` HDR (and `1.75×` pure white on hover/selection) with `toneMapped: false`, washing them into the pale `#e8f1fb` sky dome. Concentric wireframe shells sit at `0.09–0.11` opacity, edges are light sky-cyan at `0.055–0.22` opacity, and toggling theme does not re-apply graph buffer colors.
2. **UI/UX polish gaps:** Default `index.html` title (`Tauri + React + Typescript`), raw Unicode glyphs (`◧`, `◨`, `‹`, `›`, `✓`, `⚠`, `−`, `+`) instead of crisp vector icons, Light Mode contrast bugs (`Issues Only` active pink-on-light text, faint panel separation), hardcoded `AuditMatrixView` gutters (`left: 360px; right: 372px`) that ignore collapsed drawers, no startup empty-state onboarding overlay, and missing keyboard accessibility (`:focus-visible`, `prefers-reduced-motion`, `Esc` / `/` shortcuts).

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Unmistakable Light Mode 3D Sphere ("Daylight Tactical Blueprint"):** High-contrast architectural blueprint backdrop, visible concentric wireframe shells and equatorial/meridian telemetry rings, theme-aware jewel/ink node colors, obsidian/indigo hover & selection highlights, and crisp slate-cobalt edges with gold/teal chain isolation.
- **Reactive Theme Sync:** Switching between `Auto`, `Dark`, and `Light` immediately re-tints all instanced nodes, edges, rings, and backdrops without reloading the graph.
- **Cohesive Sci-Fi HUD Polish (Dark & Light):**
  - `IBM Plex Sans` + `JetBrains Mono` typography with `tabular-nums` for telemetry/FPS/counts.
  - Lightweight, zero-dependency inline SVG icon library (`src/components/Icons.tsx`, consistent `1.5px` stroke, `aria-hidden="true"`).
  - Sleek floating **Empty-State Mission Launch Card** centered over the sphere when no project is loaded (*Open Project Folder*, *Scan GitHub Repo*, *Load 10k Demo*).
  - Responsive `AuditMatrixView` insets that smoothly expand when left/right drawers are collapsed.
  - Full WCAG 4.5:1 text contrast in both modes, crisp tactical `:focus-visible` rings, `prefers-reduced-motion` support, and keyboard shortcuts (`Esc` to close/clear selection, `/` to focus package search).
- **Zero Architecture Regressions:** Strictly preserve `WebGPURenderer` + TSL `RenderPipeline`, native `THREE.InstancedMesh` (single draw call), `tauri::ipc::Channel`, and zero new npm packages.

### Non-Goals
- No Rust backend, IPC schema, or Tauri command changes.
- No replacement of DAGUI's sci-fi holographic identity with a flat corporate style.
- No external icon library npm installs (keeps bundle lean and offline-safe).

### Anti-Goals
- Never break Dark Mode bloom or degrade 60 FPS performance on 10k-node graphs.
- Never introduce `ShaderMaterial`, `EffectComposer`, or `@three.ez/instanced-mesh`.
- Never obscure the 3D sphere once a project is loaded (empty-state overlay disappears automatically on load).

## 3. Approaches Considered

| Approach | Summary | Trade-off |
| :--- | :--- | :--- |
| **A. Daylight Tactical Blueprint + Full HUD Polish *(Selected)*** | Re-engineer Light Mode 3D scene as a high-contrast tactical blueprint + elevate typography, inline SVG icons, empty-state launch card, responsive Table insets, and a11y/shortcuts across both modes. | Touches `GraphScene.tsx`, `App.tsx`, `App.css`, `index.html`, and 4 components; delivers a complete, cohesive upgrade with zero new dependencies. |
| **B. Targeted Light Mode Sphere & Contrast Fix** | Fix only `GraphScene.tsx` Light Mode visibility and broken CSS contrast tokens. | Fastest diff, but leaves Unicode icons, default fonts, and blank empty state unchanged. |
| **C. Light Mode HUD + Always-Dark 3D Viewport** | Light Mode drawers/bars with a permanently dark 3D canvas. | Avoids light-canvas color remapping, but breaks visual unity in daytime/projector Light Mode. |

## 4. Detailed Design

### 4.1 3D Scene — Daylight Tactical Blueprint (`src/scene/GraphScene.tsx`)
- **Theme Ref + Reactive Re-tint:** Track `themeRef.current = theme` and trigger `applyHighlightColors()` inside a `useEffect([theme])` so toggling Dark ↔ Light immediately updates `InstancedMesh` instance colors and `LineSegments` vertex colors.
- **Backdrop Dome (`backdropMaterial`):**
  - Dark Mode: unchanged (`#0c2142` horizon glow → `#030712` deep space).
  - Light Mode: crisp cool-slate drafting surface (`#c7dbf2` subtle horizon band → `#eaf1fa` zenith) with `scene.background = "#e4edf8"`.
- **Concentric Sphere Shells & Telemetry Rings:**
  - Outer icosahedron (`r=22.4`): Light Mode `#1d4ed8` at `opacity: 0.24` (vs `0.09` previously).
  - Inner icosahedron (`r=7.6`): Light Mode `#0369a1` at `opacity: 0.28` (vs `0.11` previously).
  - Equatorial rings (`r=7.5`, `13.6`, `22.1`): Light Mode `#0284c7` / `#1d4ed8` / `#4338ca` at `opacity: 0.52 / 0.36 / 0.28`.
  - Ambient spatial telemetry dust: Light Mode `#1e40af` at `opacity: 0.42`.
- **Theme-Aware `applyHighlightColors()`:**
  - **Dark Mode:** preserves existing HDR `1.32×` node bloom, `0xffffff * 1.75` selected, `0xfbbf24 * 1.55` ancestors, `0x22d3ee * 1.4` downstream, `0.14×` dimmed.
  - **Light Mode:**
    - Normal nodes: convert `colors[i]` to HSL and clamp/darken lightness to `0.28–0.44` with boosted saturation (`min(1, s * 1.15)`) so every lens palette (cyan, emerald, amber, rose, purple, slate) renders as a crisp, saturated ink-jewel dot against the light blueprint.
    - Selected node: deep obsidian-indigo `#0f172a` (high contrast focal point).
    - Hovered node: vibrant electric cobalt `#1d4ed8`.
    - Ancestor chain: deep burnt amber `#b45309`.
    - Downstream chain: deep ocean teal `#0e7490`.
    - Unrelated dimmed nodes: soft blueprint mist `#94a3b8` blended gently so the isolated chain pops cleanly without turning unrelated nodes into harsh black dots.
    - Edges: normal edges `#1e3a5f` at `opacity: 0.16–0.38` (scaled by edge count); ancestor edges `#d97706`, downstream edges `#0891b2`, dimmed edges `#cbd5e1`.

### 4.2 Design Tokens, Typography & Sci-Fi HUD (`index.html`, `src/App.css`)
- **Title & Fonts:** Update `index.html` title to `DAGUI — 3D Dependencies Auditor` and include Google Fonts links for `IBM Plex Sans` (400/500/600/700) and `JetBrains Mono` (400/500/600/700) with clean local system fallbacks (so offline desktop usage degrades gracefully with zero layout shift).
- **Light Mode CSS Tokens:**
  - Sharper panel separation (`--bg-panel-left: rgba(248, 250, 253, 0.94)`, `--bg-panel-right: rgba(240, 250, 249, 0.95)`, crisp borders `rgba(30, 64, 175, 0.18)` / `rgba(13, 148, 136, 0.28)`).
  - Fix `.orbital-filter-on` in Light Mode (`color: #be123c; background: rgba(225, 29, 72, 0.14); border-color: rgba(225, 29, 72, 0.45)`).
  - Add subtle sci-fi corner-tick / HUD hairline accents on primary panels and the empty-state card.
  - Apply `font-variant-numeric: tabular-nums` on FPS, node counts, and telemetry grids.
- **Accessibility & Motion:**
  - Global `:focus-visible` tactical ring (`outline: 2px solid var(--text-accent); outline-offset: 2px`).
  - `@media (prefers-reduced-motion: reduce)` disables drawer transitions and pulse animations.

### 4.3 Vector Icon System (`src/components/Icons.tsx`)
- Create a small, self-contained inline SVG icon component set (`1.5px` stroke, `currentColor`, `aria-hidden="true"`):
  - `PanelLeftIcon`, `PanelRightIcon`, `ChevronLeftIcon`, `ChevronRightIcon`, `PlusIcon`, `MinusIcon`, `FolderIcon`, `FileCodeIcon`, `SparklesIcon`, `GitBranchIcon`, `SearchIcon`, `CubeIcon`, `MapIcon`, `TableIcon`, `ShieldIcon`, `AlertTriangleIcon`, `CheckIcon`, `CloseIcon`, `RotateCcwIcon`, `RefreshIcon`, `DownloadIcon`, `SlidersIcon`, `SunIcon`, `MoonIcon`, `MonitorIcon`.
- Replace raw Unicode glyphs in `App.tsx`, `OrbitalCommandBar.tsx`, `MissionAuditBrief.tsx`, `NodeInspector.tsx`, and `AuditMatrixView.tsx`.

### 4.4 Empty-State Mission Launch Card & Responsive Matrix (`src/App.tsx`, `src/components/AuditMatrixView.tsx`)
- **Empty-State Overlay:** Rendered centered over the canvas only when `!graphSummary && !isLoading && viewMode !== "matrix"`. Compact tactical glass card showing DAGUI title/subtitle, 3 quick-start actions (*Open Project Folder*, *Load 10k Demo Graph*, *Focus GitHub Repo Input*), and a subtle offline/local-first badge.
- **Responsive `AuditMatrixView`:** Pass `leftOpen` and `rightOpen` props to `AuditMatrixView` so `.matrix-backdrop` dynamically adjusts its `left` (`312px` vs `24px`) and `right` (`328px` vs `24px`) insets with smooth transition.
- **Keyboard Shortcuts:**
  - `Escape`: Clear selected node / close inspector.
  - `/` (when not typing in an input): Open left drawer if collapsed and focus the package search input (or GitHub input if no graph is loaded).

## 5. Verification Plan
Before completion, run the full verification gate per `AGENTS.md`:
1. `npm run build` (`tsc && vite build`)
2. `cargo clippy --workspace --all-targets`
3. `cargo test --workspace`
4. Visual & interactive verification in dev server / browser across both **Dark Mode** and **Light Mode** (confirming 3D sphere visibility, node/edge readability, empty state, drawers, and Table view).
