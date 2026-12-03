# DAGUI Sci-Fi UI/UX Elevation & Daylight Tactical Blueprint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix Light Mode 3D sphere/node/edge visibility by turning Light Mode into a high-contrast Daylight Tactical Blueprint, and elevate DAGUI's sci-fi HUD with `IBM Plex Sans` + `JetBrains Mono`, inline SVG icons, a startup empty-state launch card, responsive Table insets, and keyboard/contrast accessibility.

**Architecture:** All changes live in the React 19 / TypeScript / Three.js WebGPU frontend (`index.html`, `src/scene/GraphScene.tsx`, `src/App.css`, `src/App.tsx`, and `src/components/*`). The 3D scene stays 100% `WebGPURenderer` + TSL `RenderPipeline` + single-draw-call `THREE.InstancedMesh`; no Rust backend or IPC schemas change, and zero new npm dependencies are added.

**Tech Stack:** React 19, TypeScript, Vite, Three.js (`three/webgpu` + `three/tsl`), CSS custom properties.

**Spec:** `docs/superpowers/specs/2026-12-03-dagui-scifi-uiux-lightmode-design.md`

## Global Constraints

- **WebGPU + TSL Native:** Keep `WebGPURenderer`, TSL `RenderPipeline` + `bloom()`, and native `THREE.InstancedMesh` (single draw call). Never use `ShaderMaterial`, `EffectComposer`, or `@three.ez/instanced-mesh`.
- **Zero New Dependencies:** Inline SVG icons in `src/components/Icons.tsx`; Google Fonts link with local system fallbacks so offline desktop usage never breaks.
- **Verification Gate:** Must pass `npm run build`, `cargo clippy --workspace --all-targets`, and `cargo test --workspace` before completion.

## Review Focus

- **Live Theme Switching Without Graph Reload:** Toggling `Auto` / `Dark` / `Light` while a graph is loaded must immediately re-tint all instanced nodes, edges, rings, and sky dome without resetting camera or selection state.
- **Chain Isolation Readability in Both Modes:** Clicking a node in Light Mode must make the selected node (`#0f172a`), Gold ancestors (`#b45309`), and Teal downstream chain (`#0e7490`) pop clearly while softly muting unrelated nodes (`#94a3b8`) instead of turning them harsh black.
- **Empty-State Overlay Lifecycle:** The centered Mission Launch Card must appear when no graph is loaded (`!graphSummary && !isLoading && viewMode !== "matrix"`) and disappear immediately once loading starts or a graph/table is active.
- **Keyboard Shortcut Safety:** Pressing `/` while typing inside an `<input>`, `<textarea>`, or `<select>` must NOT hijack focus; pressing `Escape` must cleanly clear node selection.
- **Drawer-Collapse Matrix Expansion:** Collapsing either or both side drawers in `Table` (`matrix`) view must dynamically expand `.matrix-backdrop` without overlapping the drawer handles or top orbital bar.

---

### Task 1: Daylight Tactical Blueprint 3D Scene (`src/scene/GraphScene.tsx`)

**Files:**
- Modify: `src/scene/GraphScene.tsx:88-167,536-643,1017-1089`

**Interfaces:**
- Consumes: `GraphSceneProps` (`theme: ResolvedTheme`, `viewMode: SpatialViewMode`, `autoRotate: boolean`)
- Produces: Reactive theme-aware `GraphScene` rendering Daylight Tactical Blueprint in Light Mode and HDR Bloom Hologram in Dark Mode.

- [ ] **Step 1: Add `themeRef` and reactive re-tint effect in `src/scene/GraphScene.tsx`**
  - Track `const themeRef = useRef<ResolvedTheme>(theme); themeRef.current = theme;`.
  - Add a `useEffect(() => { applyHighlightColors(); }, [theme]);` so switching themes immediately re-tints `InstancedMesh` and `LineSegments` without rebuilding geometry or moving the camera.

- [ ] **Step 2: Upgrade Light Mode backdrop, dust, concentric wireframe shells, and equatorial rings**
  - `scene.background`: `#e4edf8` (light) vs `#040917` (dark).
  - `backdropMaterial`: `horizonGlow = "#c7dbf2"`, `deepSpace = "#eaf1fa"` in light mode.
  - Dust `pointsMaterial`: `#1e40af` at `opacity: 0.42` in light mode.
  - Outer icosahedron (`r=22.4`): `#1d4ed8` at `opacity: 0.24` in light mode.
  - Inner icosahedron (`r=7.6`): `#0369a1` at `opacity: 0.28` in light mode.
  - Equatorial rings (`7.5`, `13.6`, `22.1`): `#0284c7` (`0.52`), `#1d4ed8` (`0.36`), `#4338ca` (`0.28`) in light mode.

- [ ] **Step 3: Make `applyHighlightColors()` theme-aware**
  - Keep Dark Mode colors/multipliers (`1.32`, `0xffffff * 1.75`, `0xfbbf24 * 1.55`, `0x22d3ee * 1.4`, `0.14`) intact.
  - In Light Mode (`isLight = themeRef.current === "light"`):
    - Selected node: `#0f172a` (deep obsidian).
    - Hovered node: `#1d4ed8` (electric cobalt).
    - Normal node: `color.setHex(colors[i])`, convert via `getHSL(hsl)` and set `setHSL(hsl.h, Math.min(1, hsl.s * 1.15), Math.min(0.42, Math.max(0.24, hsl.l * 0.68)))` using a single scratch `hsl = { h: 0, s: 0, l: 0 }` object (zero per-node allocations).
    - Ancestor node: `#b45309`; Downstream node: `#0e7490`; Dimmed unrelated node: `#94a3b8`.
    - Edges: normal `#1e3a5f` (`r=0.12, g=0.23, b=0.37`) with opacity `edgeCount > 1200 ? 0.14 : edgeCount > 300 ? 0.22 : 0.36`; ancestor `#d97706`; downstream `#0891b2`; hovered `#1d4ed8`; dimmed `#cbd5e1`.

- [ ] **Step 4: Verify TypeScript compilation**
  - Run: `npm run build`
  - Expected: Exit code 0 with zero TypeScript or Vite errors.

---

### Task 2: Typography, Inline SVG Icon Library & Sci-Fi CSS Tokens (`index.html`, `src/components/Icons.tsx`, `src/App.css`)

**Files:**
- Modify: `index.html`
- Create: `src/components/Icons.tsx`
- Modify: `src/App.css`

**Interfaces:**
- Produces: Named SVG icon components in `src/components/Icons.tsx` (`PanelLeftIcon`, `PanelRightIcon`, `ChevronLeftIcon`, `ChevronRightIcon`, `PlusIcon`, `MinusIcon`, `FolderIcon`, `FileCodeIcon`, `SparklesIcon`, `GitBranchIcon`, `SearchIcon`, `CubeIcon`, `MapIcon`, `TableIcon`, `AlertTriangleIcon`, `CheckIcon`, `CloseIcon`, `RotateCcwIcon`, `RefreshIcon`, `DownloadIcon`, `SunIcon`, `MoonIcon`, `MonitorIcon`), each accepting `{ size?: number; className?: string }`.
- Produces: CSS classes `.empty-launch-overlay`, `.empty-launch-card`, `.matrix-backdrop-left-closed`, `.matrix-backdrop-right-closed`, and upgraded Light/Dark CSS custom properties in `src/App.css`.

- [ ] **Step 1: Update `index.html`**
  - Change `<title>` to `DAGUI — 3D Dependencies Auditor`.
  - Add `<link rel="preconnect" href="https://fonts.googleapis.com" />`, `<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />`, and stylesheet link for `IBM Plex Sans:wght@400;500;600;700` and `JetBrains Mono:wght@400;500;600;700`.

- [ ] **Step 2: Create `src/components/Icons.tsx`**
  - Implement clean `1.5px`-stroke inline SVG icons with `aria-hidden="true"`, `stroke="currentColor"`, `fill="none"`, `strokeLinecap="round"`, `strokeLinejoin="round"`, default `size = 14`.

- [ ] **Step 3: Upgrade `src/App.css`**
  - Update `:root` font stack to `"IBM Plex Sans", Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif` and monospace elements to `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` with `font-variant-numeric: tabular-nums`.
  - Refine `:root[data-theme="light"]` tokens for crisp surface elevation (`--bg-app: #e4edf8`, `--bg-panel-left: rgba(248, 250, 253, 0.96)`, `--bg-panel-right: rgba(240, 250, 249, 0.96)`, `--border-panel-left: rgba(29, 78, 216, 0.2)`, `--text-accent: #0369a1`, `--text-accent-soft: #1d4ed8`).
  - Fix `.orbital-filter-on` in Light Mode (`background: rgba(225, 29, 72, 0.14); border-color: rgba(225, 29, 72, 0.52); color: #be123c;`).
  - Add `.empty-launch-overlay` + `.empty-launch-card` (with sci-fi corner ticks via `::before`/`::after`).
  - Update `.matrix-backdrop` to default to `left: 312px; right: 328px; transition: left 240ms cubic-bezier(0.22, 1, 0.36, 1), right 240ms cubic-bezier(0.22, 1, 0.36, 1);` with `.matrix-backdrop-left-closed { left: 28px; }` and `.matrix-backdrop-right-closed { right: 28px; }`.
  - Add global `:focus-visible` tactical focus ring and `@media (prefers-reduced-motion: reduce)` rule.

- [ ] **Step 4: Verify TypeScript compilation**
  - Run: `npm run build`
  - Expected: Exit code 0.

---

### Task 3: Wire Icons, Empty-State Launch Card, Responsive Table & Keyboard Shortcuts

**Files:**
- Modify: `src/components/OrbitalCommandBar.tsx`
- Modify: `src/components/AuditMatrixView.tsx`
- Modify: `src/components/MissionAuditBrief.tsx`
- Modify: `src/components/NodeInspector.tsx`
- Modify: `src/App.tsx`

**Interfaces:**
- Consumes: Icons from `src/components/Icons.tsx` and new CSS classes from `src/App.css`.
- Updates `AuditMatrixViewProps` to accept `leftOpen: boolean` and `rightOpen: boolean`.

- [ ] **Step 1: Upgrade `src/components/OrbitalCommandBar.tsx`**
  - Replace `◧` / `◨` with `PanelLeftIcon` / `PanelRightIcon`, add `CubeIcon`, `MapIcon`, `TableIcon` to view mode tabs, and `AlertTriangleIcon` to `Issues Only`.
  - Make `LENS_LEGEND` dots crisp in both themes (keep dot glow subtle).

- [ ] **Step 2: Upgrade `src/components/AuditMatrixView.tsx`**
  - Accept `leftOpen: boolean` and `rightOpen: boolean` props and apply `matrix-backdrop-left-closed` / `matrix-backdrop-right-closed` classes to `.matrix-backdrop`.

- [ ] **Step 3: Upgrade `src/components/MissionAuditBrief.tsx` & `src/components/NodeInspector.tsx`**
  - Replace raw `−` / `+` accordion toggles with `MinusIcon` / `PlusIcon`, `✓` / `⚠` with `CheckIcon` / `AlertTriangleIcon`, and `×` close button with `CloseIcon` (keeping accessible `aria-label`).

- [ ] **Step 4: Upgrade `src/App.tsx`**
  - Replace drawer handle arrows `‹` / `›` with `ChevronLeftIcon` / `ChevronRightIcon`, theme switcher labels with `MonitorIcon` / `MoonIcon` / `SunIcon`, and section action buttons with `FolderIcon`, `FileCodeIcon`, `SparklesIcon`, `RotateCcwIcon`, `PlusIcon`, `MinusIcon`.
  - Add refs for search input (`searchInputRef`) and GitHub input (`githubInputRef`).
  - Add global `keydown` effect: `Escape` clears selected node (`handleSelectNode(null)`); `/` (when focus is not inside `INPUT`, `TEXTAREA`, or `SELECT`) opens left drawer and focuses `searchInputRef` (if graph loaded) or `githubInputRef`.
  - Render the centered **Empty-State Mission Launch Card** when `!graphSummary && !isLoading && viewMode !== "matrix"` with buttons for *Open Project Folder*, *Load Demo Graph (10k Pkgs)*, and *Scan a GitHub Repo* (opens left drawer + focuses GitHub input).
  - Pass `leftOpen={!hudCollapsed}` and `rightOpen={!rightCollapsed}` to `<AuditMatrixView />`.

- [ ] **Step 5: Verify build**
  - Run: `npm run build`
  - Expected: Exit code 0.

---

### Task 4: Full Verification Gate & Live Visual Check

**Files:**
- None (verification only)

- [ ] **Step 1: Run full workspace verification gate**
  - Run `npm run build`
  - Run `cargo clippy --workspace --all-targets`
  - Run `cargo test --workspace`
  - Expected: All three commands exit with code 0 and zero warnings/failures.

- [ ] **Step 2: Verify Light & Dark Mode rendering**
  - Confirm `dist/` builds cleanly and all UI/UX checklist items from the spec are satisfied.
