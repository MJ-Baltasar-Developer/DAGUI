import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Canvas } from "@react-three/fiber";
import type * as THREE from "three";
import { WebGPURenderer } from "three/webgpu";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AlternativeRecommendation,
  AuditLens,
  DistributionProfile,
  GraphDiffReport,
  ScanSnapshotMeta,
} from "./bindings";
import { commands } from "./bindings";
import { AuditMatrixView } from "./components/AuditMatrixView";
import {
  ChevronLeftIcon,
  ChevronRightIcon,
  FileCodeIcon,
  FolderIcon,
  GitBranchIcon,
  MinusIcon,
  MonitorIcon,
  MoonIcon,
  PlusIcon,
  RotateCcwIcon,
  SparklesIcon,
  SunIcon,
} from "./components/Icons";
import { MissionAuditBrief } from "./components/MissionAuditBrief";
import { NodeInspector } from "./components/NodeInspector";
import { OrbitalCommandBar } from "./components/OrbitalCommandBar";
import {
  requestFlyToNode,
  requestResetCamera,
  setGraphHighlight,
} from "./graph/GraphBuffers";
import {
  loadGithubRepo,
  loadLockfileGraph,
  loadSyntheticGraph,
  runFullAuditStream,
  runGithubDeepUsage,
  setAuditLensStream,
  toggleClusterView,
  type StreamLoadResult,
} from "./graph/binaryProtocol";
import { GraphScene, type ProjectedLabel } from "./scene/GraphScene";
import {
  useAuditorStore,
  type ThemeMode,
  type ViewMode,
} from "./store/useAuditorStore";
import "./App.css";

export function App() {
  const rendererBackend = useAuditorStore((s) => s.rendererBackend);
  const viewMode = useAuditorStore((s) => s.viewMode);
  const themeMode = useAuditorStore((s) => s.themeMode);
  const resolvedTheme = useAuditorStore((s) => s.resolvedTheme);
  const clusteredMode = useAuditorStore((s) => s.clusteredMode);
  const autoRotate = useAuditorStore((s) => s.autoRotate);
  const activeLens = useAuditorStore((s) => s.activeLens);
  const onlyRisky = useAuditorStore((s) => s.onlyRisky);
  const distributionProfile = useAuditorStore((s) => s.distributionProfile);
  const offlineOnly = useAuditorStore((s) => s.offlineOnly);

  const fps = useAuditorStore((s) => s.fps);
  const isLoading = useAuditorStore((s) => s.isLoading);
  const isDeepScanning = useAuditorStore((s) => s.isDeepScanning);
  const isAuditing = useAuditorStore((s) => s.isAuditing);
  const isSyncingOsv = useAuditorStore((s) => s.isSyncingOsv);
  const graphSummary = useAuditorStore((s) => s.graphSummary);
  const auditSummary = useAuditorStore((s) => s.auditSummary);
  const transferMs = useAuditorStore((s) => s.transferMs);
  const graphError = useAuditorStore((s) => s.graphError);
  const nodeList = useAuditorStore((s) => s.nodeList);
  const hoveredNode = useAuditorStore((s) => s.hoveredNode);
  const selectedNode = useAuditorStore((s) => s.selectedNode);
  const searchQuery = useAuditorStore((s) => s.searchQuery);
  const pingResult = useAuditorStore((s) => s.pingResult);
  const pingError = useAuditorStore((s) => s.pingError);
  const hasGithubToken = useAuditorStore((s) => s.hasGithubToken);
  const keyringMessage = useAuditorStore((s) => s.keyringMessage);

  const setRendererBackend = useAuditorStore((s) => s.setRendererBackend);
  const setViewMode = useAuditorStore((s) => s.setViewMode);
  const toggleViewMode = useAuditorStore((s) => s.toggleViewMode);
  const setThemeMode = useAuditorStore((s) => s.setThemeMode);
  const setResolvedTheme = useAuditorStore((s) => s.setResolvedTheme);
  const toggleAutoRotate = useAuditorStore((s) => s.toggleAutoRotate);
  const setOfflineOnly = useAuditorStore((s) => s.setOfflineOnly);
  const setLoading = useAuditorStore((s) => s.setLoading);
  const setDeepScanning = useAuditorStore((s) => s.setDeepScanning);
  const setAuditing = useAuditorStore((s) => s.setAuditing);
  const setSyncingOsv = useAuditorStore((s) => s.setSyncingOsv);
  const setGraphLoaded = useAuditorStore((s) => s.setGraphLoaded);
  const setAuditSummary = useAuditorStore((s) => s.setAuditSummary);
  const setGraphError = useAuditorStore((s) => s.setGraphError);
  const setHoveredNode = useAuditorStore((s) => s.setHoveredNode);
  const setSelectedNode = useAuditorStore((s) => s.setSelectedNode);
  const setSearchQuery = useAuditorStore((s) => s.setSearchQuery);
  const setPingResult = useAuditorStore((s) => s.setPingResult);
  const setPingError = useAuditorStore((s) => s.setPingError);
  const setKeyringStatus = useAuditorStore((s) => s.setKeyringStatus);

  const [tokenInput, setTokenInput] = useState("");
  const [githubInput, setGithubInput] = useState("");
  const [showSystemTools, setShowSystemTools] = useState(false);
  const [hudCollapsed, setHudCollapsed] = useState(false);
  const [rightCollapsed, setRightCollapsed] = useState(true);
  const [projectedLabels, setProjectedLabels] = useState<ProjectedLabel[]>([]);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [snapshots, setSnapshots] = useState<ScanSnapshotMeta[]>([]);
  const [selectedSnapshotId, setSelectedSnapshotId] = useState("");
  const [diffReport, setDiffReport] = useState<GraphDiffReport | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const githubInputRef = useRef<HTMLInputElement>(null);

  // Resolve System / Dark / Light theme and sync document attribute
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const next =
        themeMode === "system" ? (mq.matches ? "dark" : "light") : themeMode;
      setResolvedTheme(next);
      document.documentElement.dataset.theme = next;
    };
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [themeMode, setResolvedTheme]);

  // Initial OS keyring + host environment summary load
  useEffect(() => {
    commands
      .hasGithubToken()
      .then((res) => {
        if (res.status === "ok") {
          setKeyringStatus(res.data, null);
        } else {
          setKeyringStatus(false, res.error);
        }
      })
      .catch(() => {
        setKeyringStatus(false, "Tauri IPC unavailable");
      });

    commands
      .getProjectAuditSummary()
      .then((res) => {
        if (res.status === "ok") {
          setAuditSummary(res.data);
        }
      })
      .catch(() => {});

    commands
      .listScanSnapshots()
      .then((res) => {
        if (res.status === "ok") {
          setSnapshots(res.data);
        }
      })
      .catch(() => {});
  }, [setKeyringStatus, setAuditSummary]);

  const finishGraphLoad = useCallback(
    async ({ summary, transferMs: ms }: StreamLoadResult) => {
      const [listRes, auditRes, snapRes] = await Promise.all([
        commands.getNodeIndexList(),
        commands.getProjectAuditSummary(),
        commands.listScanSnapshots(),
      ]);
      const items = listRes.status === "ok" ? listRes.data : [];
      const auditSum = auditRes.status === "ok" ? auditRes.data : null;
      if (snapRes.status === "ok") {
        setSnapshots(snapRes.data);
      }
      setSelectedSnapshotId("");
      setDiffReport(null);
      setExportMessage(null);
      setGraphLoaded(summary, ms, items, auditSum);
    },
    [setGraphLoaded]
  );

  const handleSelectNode = useCallback(
    async (index: number | null, flyTo = false) => {
      if (index === null) {
        setSelectedNode(null);
        setGraphHighlight(null);
        return;
      }

      if (flyTo) {
        requestFlyToNode(index);
      }

      try {
        const res = await commands.getNodeDetails(index);
        if (res.status === "ok") {
          setSelectedNode(res.data);
          setRightCollapsed(false);
          setGraphHighlight(
            index,
            res.data.ancestor_node_indices,
            res.data.downstream_node_indices
          );
        } else {
          setGraphError(res.error);
        }
      } catch (err) {
        setGraphError(err instanceof Error ? err.message : String(err));
      }
    },
    [setSelectedNode, setGraphError]
  );

  // Global keyboard shortcuts: Esc clears selection; '/' opens left drawer & focuses search
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isTyping =
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if (e.key === "Escape" && !isTyping) {
        handleSelectNode(null);
        return;
      }

      if (e.key === "/" && !isTyping && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        setHudCollapsed(false);
        requestAnimationFrame(() => {
          if (searchInputRef.current) {
            searchInputRef.current.focus();
          } else {
            githubInputRef.current?.focus();
          }
        });
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleSelectNode]);

  const handleLocateIn3D = useCallback(
    (index: number) => {
      setViewMode("3d");
      handleSelectNode(index, true);
    },
    [setViewMode, handleSelectNode]
  );

  const handleHoverNode = useCallback(
    (index: number | null, x: number, y: number) => {
      if (index === null) {
        setHoveredNode(null);
        return;
      }
      const list = useAuditorStore.getState().nodeList;
      const item = list[index];
      if (item) {
        setHoveredNode({ item, x, y });
      }
    },
    [setHoveredNode]
  );

  async function handleLoadSynthetic(nodeCount: number) {
    setLoading(true);
    try {
      const result = await loadSyntheticGraph(nodeCount, clusteredMode);
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleLoadLockfilePath(path: string) {
    setLoading(true);
    try {
      const result = await loadLockfileGraph(path, clusteredMode);
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleOpenFolder() {
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        title: "Select Project Folder (with Lockfile + Source Code)",
      });
      if (!selected || Array.isArray(selected)) return;
      await handleLoadLockfilePath(selected);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleOpenLockfile() {
    try {
      const selected = await open({
        multiple: false,
        title: "Select Lockfile (Cargo.lock, package-lock.json, go.mod, uv.lock, poetry.lock, pyproject.toml, requirements.txt)",
        filters: [
          {
            name: "Dependency Lockfiles",
            extensions: ["lock", "json", "mod", "toml", "txt"],
          },
        ],
      });
      if (!selected || Array.isArray(selected)) return;
      await handleLoadLockfilePath(selected);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleGithubAudit() {
    const repo = githubInput.trim();
    if (!repo) return;
    setLoading(true);
    try {
      const result = await loadGithubRepo(repo, clusteredMode);
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleGithubDeepUsage() {
    setDeepScanning(true);
    try {
      const result = await runGithubDeepUsage();
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleToggleClustered() {
    if (!graphSummary) return;
    setLoading(true);
    try {
      const result = await toggleClusterView(!graphSummary.is_clustered);
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleExpandCluster(clusterId: number) {
    setLoading(true);
    try {
      const result = await toggleClusterView(true, clusterId);
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRunFullAudit() {
    if (!graphSummary) return;
    setAuditing(true);
    try {
      const { auditSummary: newAudit, transferMs: ms } =
        await runFullAuditStream(distributionProfile, offlineOnly);
      const [listRes, snapRes] = await Promise.all([
        commands.getNodeIndexList(),
        commands.listScanSnapshots(),
      ]);
      const items = listRes.status === "ok" ? listRes.data : [];
      if (snapRes.status === "ok") {
        setSnapshots(snapRes.data);
      }
      setGraphLoaded(
        {
          ...graphSummary,
          audited: true,
          active_lens: newAudit.active_lens,
          vuln_count: newAudit.total_vuln_count,
          threat_count: newAudit.threat_alert_count,
          license_conflict_count: newAudit.license_conflict_count,
        },
        ms,
        items,
        newAudit
      );
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleApplyLens(
    nextLens: AuditLens,
    nextOnlyRisky: boolean,
    nextProfile: DistributionProfile
  ) {
    useAuditorStore.getState().setActiveLens(nextLens);
    useAuditorStore.getState().setOnlyRisky(nextOnlyRisky);
    useAuditorStore.getState().setDistributionProfile(nextProfile);

    if (!graphSummary) return;
    try {
      const result = await setAuditLensStream(
        nextLens,
        nextOnlyRisky,
        nextProfile
      );
      await finishGraphLoad(result);
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleApproveFinding(
    purl: string,
    approvalKind: string,
    note: string
  ) {
    try {
      const res = await commands.approvePackageFinding(purl, approvalKind, note);
      if (res.status === "error") {
        setGraphError(res.error);
        return;
      }
      // Refresh sphere colors + active node inspector
      const currentIdx = selectedNode?.index ?? null;
      const lensRes = await setAuditLensStream(
        activeLens,
        onlyRisky,
        distributionProfile
      );
      await finishGraphLoad(lensRes);
      if (currentIdx !== null) {
        await handleSelectNode(currentIdx, false);
      }
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleSyncOfflineOsv() {
    const eco = graphSummary?.ecosystem;
    if (!eco) return;
    setSyncingOsv(true);
    setSyncMessage(null);
    try {
      const res = await commands.syncOfflineOsvDb(eco);
      setSyncingOsv(false);
      if (res.status === "ok") {
        setSyncMessage(
          `Indexed ${res.data.toLocaleString()} ${eco} OSV advisories into SQLite WAL.`
        );
        const sumRes = await commands.getProjectAuditSummary();
        if (sumRes.status === "ok") {
          setAuditSummary(sumRes.data);
        }
      } else {
        setGraphError(res.error);
      }
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleDiscoverAlternatives(
    nodeIndex: number
  ): Promise<AlternativeRecommendation[]> {
    try {
      const res = await commands.discoverNodeAlternatives(nodeIndex);
      if (res.status === "ok") {
        return res.data;
      }
      setGraphError(res.error);
      return [];
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
      return [];
    }
  }

  async function handleSelectSnapshotDiff(snapshotId: string) {
    setSelectedSnapshotId(snapshotId);
    if (!snapshotId) {
      setDiffReport(null);
      return;
    }
    try {
      const res = await commands.diffAgainstSnapshot(snapshotId);
      if (res.status === "ok") {
        setDiffReport(res.data);
      } else {
        setGraphError(res.error);
      }
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleExportCycloneDx() {
    setExportMessage(null);
    try {
      const target = await save({
        title: "Save CycloneDX 1.6 SBOM",
        defaultPath: "dagui-sbom.cdx.json",
        filters: [{ name: "CycloneDX JSON SBOM", extensions: ["json"] }],
      });
      if (!target) return;
      const res = await commands.exportCyclonedxSbom(target);
      if (res.status === "ok") {
        setExportMessage(
          `Exported CycloneDX 1.6 SBOM (${res.data.toLocaleString()} components).`
        );
      } else {
        setGraphError(res.error);
      }
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleExportLicenses() {
    setExportMessage(null);
    try {
      const target = await save({
        title: "Save THIRD_PARTY_LICENSES.txt",
        defaultPath: "THIRD_PARTY_LICENSES.txt",
        filters: [{ name: "Text Document", extensions: ["txt"] }],
      });
      if (!target) return;
      const res = await commands.exportThirdPartyLicenses(target);
      if (res.status === "ok") {
        setExportMessage(
          `Exported THIRD_PARTY_LICENSES.txt (${res.data.toLocaleString()} packages).`
        );
      } else {
        setGraphError(res.error);
      }
    } catch (err) {
      setGraphError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handlePing() {
    try {
      const res = await commands.ping();
      if (res.status === "ok") {
        setPingResult(res.data);
      } else {
        setPingError(res.error);
      }
    } catch (err) {
      setPingError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleStoreToken() {
    const value = tokenInput.trim();
    if (!value) return;
    setTokenInput("");
    try {
      const res = await commands.storeGithubToken(value);
      if (res.status === "ok") {
        setKeyringStatus(true, "Stored in OS Credential Manager");
      } else {
        setKeyringStatus(Boolean(hasGithubToken), res.error);
      }
    } catch (err) {
      setKeyringStatus(
        Boolean(hasGithubToken),
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  async function handleClearToken() {
    try {
      const res = await commands.clearGithubToken();
      if (res.status === "ok") {
        setKeyringStatus(false, "Cleared from OS Credential Manager");
      } else {
        setKeyringStatus(Boolean(hasGithubToken), res.error);
      }
    } catch (err) {
      setKeyringStatus(
        Boolean(hasGithubToken),
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  const searchMatches = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q || nodeList.length === 0 || viewMode === "matrix") return [];
    return nodeList
      .filter((n) => n.name.toLowerCase().includes(q))
      .slice(0, 8);
  }, [searchQuery, nodeList, viewMode]);

  const spatialMode = viewMode === "2d" ? "2d" : "3d";

  return (
    <main className="auditor-shell">
      <div
        className={`dashboard-drawer ${hudCollapsed ? "dashboard-drawer-closed" : ""}`}
      >
        <aside className="hud-overlay">
          <div className="hud-header">
            <div className="hud-title">DAGUI // Menu</div>
            <div className="hud-header-right">
              <span className="hud-fps">{fps} FPS</span>
            </div>
          </div>

          <div className="hud-meta">
            <span className="hud-badge">{rendererBackend}</span>
            {graphSummary?.rate_limit && (
              <span className="hud-badge hud-badge-rate">
                GitHub {graphSummary.rate_limit.remaining}/
                {graphSummary.rate_limit.limit}
              </span>
            )}
          </div>

          <div className="theme-segmented" role="group" aria-label="Theme">
            {(["system", "dark", "light"] as ThemeMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                className={`theme-seg-btn ${themeMode === mode ? "theme-seg-active" : ""}`}
                onClick={() => setThemeMode(mode)}
              >
                {mode === "system" ? (
                  <>
                    <MonitorIcon size={12} /> Auto
                  </>
                ) : mode === "dark" ? (
                  <>
                    <MoonIcon size={12} /> Dark
                  </>
                ) : (
                  <>
                    <SunIcon size={12} /> Light
                  </>
                )}
              </button>
            ))}
          </div>

          <div className="hud-section">
            <div className="hud-section-label">Scan a GitHub Repo</div>
            <div className="hud-keyring-row">
              <input
                ref={githubInputRef}
                type="text"
                className="hud-input"
                value={githubInput}
                onChange={(e) => setGithubInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleGithubAudit();
                }}
                placeholder="owner/repo or GitHub link"
              />
              <button
                className="hud-button hud-button-primary hud-button-sm"
                type="button"
                disabled={isLoading || !githubInput.trim()}
                onClick={handleGithubAudit}
              >
                Scan
              </button>
            </div>
            {graphSummary?.can_deep_scan_github && (
              <button
                className="hud-button hud-button-accent"
                type="button"
                disabled={isDeepScanning}
                onClick={handleGithubDeepUsage}
              >
                {isDeepScanning
                  ? "Scanning Source Files..."
                  : "Scan Source Code Imports (Deep Check)"}
              </button>
            )}
          </div>

          <div className="hud-section">
            <div className="hud-section-label">Open Local Project</div>
            <div className="hud-btn-row">
              <button
                className="hud-button hud-button-primary"
                type="button"
                disabled={isLoading}
                onClick={handleOpenFolder}
              >
                <FolderIcon size={13} />
                Open Folder
              </button>
              <button
                className="hud-button"
                type="button"
                disabled={isLoading}
                onClick={handleOpenLockfile}
              >
                <FileCodeIcon size={13} />
                Lockfile
              </button>
            </div>
            <button
              className="hud-button"
              type="button"
              disabled={isLoading}
              onClick={() => handleLoadSynthetic(10_000)}
            >
              <SparklesIcon size={13} />
              {isLoading ? "Loading Graph..." : "Load Demo Graph (10k Pkgs)"}
            </button>
          </div>

          <div className="hud-section">
            <div className="hud-section-label">Camera &amp; Search</div>
            <div className="hud-btn-row">
              <button
                className="hud-button"
                type="button"
                onClick={toggleViewMode}
              >
                {spatialMode === "3d" ? "Switch to 2D" : "Switch to 3D"}
              </button>
              <button
                className="hud-button"
                type="button"
                disabled={!graphSummary || graphSummary.total_full_nodes <= 300}
                onClick={handleToggleClustered}
              >
                {graphSummary?.is_clustered ? "Ungroup All" : "Group Packages"}
              </button>
            </div>
            <div className="hud-btn-row">
              <button
                className="hud-button"
                type="button"
                onClick={() => requestResetCamera()}
              >
                <RotateCcwIcon size={12} />
                Reset Camera
              </button>
              <button
                className={`hud-button ${autoRotate ? "hud-button-primary" : ""}`}
                type="button"
                onClick={toggleAutoRotate}
              >
                Auto-Spin: {autoRotate ? "ON" : "OFF"}
              </button>
            </div>

            {nodeList.length > 0 && (
              <div className="search-wrap">
                <input
                  ref={searchInputRef}
                  type="text"
                  className="hud-input"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={`Search ${nodeList.length.toLocaleString()} packages... (/)`}
                />
                {searchMatches.length > 0 && (
                  <div className="search-dropdown">
                    {searchMatches.map((item) => (
                      <button
                        key={item.index}
                        type="button"
                        className="search-item"
                        onClick={() => {
                          setSearchQuery("");
                          handleSelectNode(item.index, true);
                        }}
                      >
                        <span>{item.name}</span>
                        <span className="search-ver">{item.version}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {graphSummary && (
            <div className="hud-telemetry">
              <div
                className="hud-telemetry-title"
                title={graphSummary.source_label}
              >
                {graphSummary.source_label}
              </div>
              <div className="hud-telemetry-grid">
                <span>Language:</span>
                <strong>{graphSummary.ecosystem}</strong>
                <span>Shown / Total Pkgs:</span>
                <strong>
                  {graphSummary.node_count.toLocaleString()} /{" "}
                  {graphSummary.total_full_nodes.toLocaleString()}
                </strong>
                <span>Links / Groups:</span>
                <strong>
                  {graphSummary.edge_count.toLocaleString()} /{" "}
                  {graphSummary.cluster_count.toLocaleString()}
                </strong>
                {graphSummary.usage_scanned && (
                  <>
                    <span>Used / Unused / Unlisted:</span>
                    <strong>
                      {graphSummary.active_direct_count} /{" "}
                      {graphSummary.unused_bloat_count} /{" "}
                      {graphSummary.phantom_count}
                    </strong>
                  </>
                )}
                <span>Load Speed:</span>
                <strong>
                  {graphSummary.layout_ms}ms &bull; {transferMs ?? 0}ms
                </strong>
              </div>
            </div>
          )}

          {graphError && <pre className="hud-status hud-error">{graphError}</pre>}

          <div className="hud-section">
            <button
              type="button"
              className="hud-section-toggle"
              onClick={() => setShowSystemTools((v) => !v)}
            >
              <span>
                GitHub Token &amp; System Check{" "}
                <span className={`hud-pill ${hasGithubToken ? "hud-pill-ok" : ""}`}>
                  {hasGithubToken ? "Saved" : "Optional"}
                </span>
              </span>
              <span>{showSystemTools ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
            </button>

            {showSystemTools && (
              <>
                <div className="hud-keyring-row">
                  <input
                    type="password"
                    className="hud-input"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="GitHub token (ghp_...)"
                  />
                  <button
                    className="hud-button hud-button-sm"
                    type="button"
                    onClick={handleStoreToken}
                  >
                    Save
                  </button>
                  <button
                    className="hud-button hud-button-sm"
                    type="button"
                    onClick={handleClearToken}
                  >
                    Remove
                  </button>
                </div>
                {keyringMessage && <div className="hud-hint">{keyringMessage}</div>}
                <button className="hud-button" type="button" onClick={handlePing}>
                  Test Local Database Connection
                </button>
                {pingResult && (
                  <pre className="hud-status">
                    {JSON.stringify(pingResult, null, 2)}
                  </pre>
                )}
                {pingError && (
                  <pre className="hud-status hud-error">{pingError}</pre>
                )}
              </>
            )}
          </div>
        </aside>

        <button
          type="button"
          className="dashboard-handle"
          onClick={() => setHudCollapsed((v) => !v)}
          title={hudCollapsed ? "Open Dashboard" : "Hug Dashboard Away"}
          aria-label={hudCollapsed ? "Open Dashboard" : "Close Dashboard"}
        >
          <span className="dashboard-handle-arrow">
            {hudCollapsed ? (
              <ChevronRightIcon size={15} />
            ) : (
              <ChevronLeftIcon size={15} />
            )}
          </span>
        </button>
      </div>

      {/* Top Orbital Command Bar (Toggle Drawers + Polyglot Pills + 3D/2D/Matrix + 5 Audit Lenses + Legend) */}
      <OrbitalCommandBar
        polyglotLockfiles={auditSummary?.polyglot_lockfiles ?? []}
        activeSourceLabel={graphSummary?.source_label ?? null}
        viewMode={viewMode}
        activeLens={activeLens}
        onlyRisky={onlyRisky}
        leftOpen={!hudCollapsed}
        rightOpen={!rightCollapsed}
        hasSelectedNode={Boolean(selectedNode)}
        onToggleLeft={() => setHudCollapsed((v) => !v)}
        onToggleRight={() => setRightCollapsed((v) => !v)}
        onSelectLockfile={handleLoadLockfilePath}
        onChangeViewMode={(m: ViewMode) => setViewMode(m)}
        onChangeLens={(lens: AuditLens) =>
          handleApplyLens(lens, onlyRisky, distributionProfile)
        }
        onToggleOnlyRisky={() =>
          handleApplyLens(activeLens, !onlyRisky, distributionProfile)
        }
      />

      {/* Always-visible non-overlapping screen-space labels for root + direct dependencies */}
      {viewMode !== "matrix" &&
        projectedLabels.length > 0 &&
        nodeList.length > 0 && (
          <div className="projected-labels-layer">
            {projectedLabels.map((lbl) => {
              const item = nodeList[lbl.index];
              if (!item) return null;
              return (
                <div
                  key={lbl.index}
                  className={`projected-label ${lbl.isRoot ? "projected-label-root" : ""}`}
                  style={{ left: lbl.x + 9, top: lbl.y - 8 }}
                >
                  {item.name}
                </div>
              );
            })}
          </div>
        )}

      {/* Empty-State Mission Launch Card (disappears once a graph loads) */}
      {!graphSummary && !isLoading && viewMode !== "matrix" && (
        <div className="empty-launch-overlay">
          <div className="empty-launch-card">
            <div>
              <div className="empty-launch-kicker">
                DAGUI // 3D Dependencies Auditor
              </div>
              <div className="empty-launch-title">
                Initialize Dependency Telemetry
              </div>
              <p className="empty-launch-desc">
                Inspect lockfiles, trace AST source imports, audit offline OSV
                vulnerabilities &amp; licenses — 100% locally with zero code
                upload.
              </p>
            </div>

            <div className="empty-launch-actions">
              <button
                type="button"
                className="hud-button hud-button-primary"
                onClick={handleOpenFolder}
              >
                <FolderIcon size={13} />
                Open Project Folder
              </button>
              <button
                type="button"
                className="hud-button"
                onClick={() => handleLoadSynthetic(10_000)}
              >
                <SparklesIcon size={13} />
                Load 10k Demo Sphere
              </button>
            </div>

            <button
              type="button"
              className="hud-button"
              onClick={() => {
                setHudCollapsed(false);
                requestAnimationFrame(() => githubInputRef.current?.focus());
              }}
            >
              <GitBranchIcon size={13} />
              Scan a GitHub Repository
            </button>

            <div className="empty-launch-footer">
              <span>JS/TS &bull; Rust &bull; Python &bull; Go</span>
              <strong>SQLite WAL Offline DB</strong>
            </div>
          </div>
        </div>
      )}

      {/* Tabular Audit Matrix View (when viewMode === "matrix") */}
      {viewMode === "matrix" && (
        <AuditMatrixView
          nodes={nodeList}
          onlyRisky={onlyRisky}
          searchQuery={searchQuery}
          leftOpen={!hudCollapsed}
          rightOpen={!rightCollapsed}
          onSelectNode={(idx) => handleSelectNode(idx, false)}
          onLocateIn3D={handleLocateIn3D}
        />
      )}

      {/* Right Collapsible Drawer: Selected Node Inspector OR Mission Audit Brief */}
      <div
        className={`right-drawer ${rightCollapsed ? "right-drawer-closed" : ""}`}
      >
        <button
          type="button"
          className="right-drawer-handle"
          onClick={() => setRightCollapsed((v) => !v)}
          title={rightCollapsed ? "Open Audit / Inspector Panel" : "Hide Right Panel"}
          aria-label={rightCollapsed ? "Open Right Panel" : "Close Right Panel"}
        >
          <span className="dashboard-handle-arrow">
            {rightCollapsed ? (
              <ChevronLeftIcon size={15} />
            ) : (
              <ChevronRightIcon size={15} />
            )}
          </span>
        </button>

        {selectedNode ? (
          <NodeInspector
            key={selectedNode.purl}
            details={selectedNode}
            inMatrixView={viewMode === "matrix"}
            onClose={() => handleSelectNode(null)}
            onSelectIndex={(idx, flyTo) => handleSelectNode(idx, flyTo)}
            onExpandCluster={handleExpandCluster}
            onApproveFinding={handleApproveFinding}
            onDiscoverAlternatives={handleDiscoverAlternatives}
            onLocateIn3D={handleLocateIn3D}
          />
        ) : (
          <MissionAuditBrief
            summary={auditSummary}
            hasGraph={Boolean(graphSummary)}
            activeEcosystem={graphSummary?.ecosystem ?? null}
            profile={distributionProfile}
            offlineOnly={offlineOnly}
            isAuditing={isAuditing}
            isSyncingOsv={isSyncingOsv}
            syncMessage={syncMessage}
            snapshots={snapshots}
            selectedSnapshotId={selectedSnapshotId}
            diffReport={diffReport}
            exportMessage={exportMessage}
            onChangeProfile={(p: DistributionProfile) =>
              handleApplyLens(activeLens, onlyRisky, p)
            }
            onToggleOfflineOnly={() => setOfflineOnly(!offlineOnly)}
            onRunAudit={handleRunFullAudit}
            onSyncOsv={handleSyncOfflineOsv}
            onSelectSnapshotDiff={handleSelectSnapshotDiff}
            onExportCycloneDx={handleExportCycloneDx}
            onExportLicenses={handleExportLicenses}
          />
        )}
      </div>

      {hoveredNode && viewMode !== "matrix" && (
        <div
          className="hover-tooltip"
          style={{
            left: Math.min(hoveredNode.x + 16, window.innerWidth - 260),
            top: Math.min(hoveredNode.y + 16, window.innerHeight - 108),
          }}
        >
          <div className="hover-tooltip-name">{hoveredNode.item.name}</div>
          <div className="hover-tooltip-meta">
            v{hoveredNode.item.version} &bull; {hoveredNode.item.ecosystem} &bull;
            Depth {hoveredNode.item.depth}
            {hoveredNode.item.declared_license
              ? ` • ${hoveredNode.item.declared_license}`
              : ""}
          </div>
          <div className="hover-tooltip-hint">
            {hoveredNode.item.vuln_count > 0
              ? `${hoveredNode.item.vuln_count} CVE(s) • `
              : ""}
            Click to inspect &amp; isolate chain
          </div>
        </div>
      )}

      {viewMode !== "matrix" && (
        <div className="nav-hint">
          Drag / R-Stick: Orbit &bull; 2-Finger / Right-drag / L-Stick: Pan &bull;
          Pinch / Scroll / LT-RT: Zoom &bull; Click: Inspect &bull; Esc: Clear &bull; /: Search
        </div>
      )}

      <Canvas
        dpr={[1, 2]}
        gl={async (props) => {
          const renderer = new WebGPURenderer({
            canvas: props.canvas as HTMLCanvasElement,
            antialias: true,
            alpha: false,
          });
          await renderer.init();
          const backend = renderer.backend as { isWebGPUBackend?: boolean };
          setRendererBackend(
            backend?.isWebGPUBackend
              ? "WebGPURenderer"
              : "WebGPURenderer (WebGL 2 Fallback)"
          );
          return renderer as unknown as THREE.WebGLRenderer;
        }}
      >
        <GraphScene
          viewMode={spatialMode}
          theme={resolvedTheme}
          autoRotate={autoRotate}
          onSelectNode={(idx) => handleSelectNode(idx, false)}
          onHoverNode={handleHoverNode}
          onProjectedLabels={setProjectedLabels}
        />
      </Canvas>
    </main>
  );
}

export default App;
