import { create } from "zustand";
import type {
  AuditLens,
  DistributionProfile,
  GraphSummary,
  NodeInspectorDetails,
  NodePickItem,
  PingResponse,
  ProjectAuditSummary,
} from "../bindings";

export type ViewMode = "3d" | "2d" | "matrix";
export type SpatialViewMode = "3d" | "2d";
export type ThemeMode = "system" | "dark" | "light";
export type ResolvedTheme = "dark" | "light";

export interface HoverTooltipState {
  item: NodePickItem;
  x: number;
  y: number;
}

const initialThemeMode = (): ThemeMode => {
  try {
    const saved = localStorage.getItem("dagui-theme");
    if (saved === "light" || saved === "dark" || saved === "system") {
      return saved;
    }
  } catch {
    // Ignore storage errors
  }
  return "system";
};

interface AuditorState {
  rendererBackend: string;
  viewMode: ViewMode;
  themeMode: ThemeMode;
  resolvedTheme: ResolvedTheme;
  clusteredMode: boolean;
  autoRotate: boolean;
  activeLens: AuditLens;
  onlyRisky: boolean;
  distributionProfile: DistributionProfile;
  offlineOnly: boolean;

  fps: number;
  isLoading: boolean;
  isDeepScanning: boolean;
  isAuditing: boolean;
  isSyncingOsv: boolean;
  graphSummary: GraphSummary | null;
  auditSummary: ProjectAuditSummary | null;
  transferMs: number | null;
  graphError: string | null;

  nodeList: NodePickItem[];
  hoveredNode: HoverTooltipState | null;
  selectedNode: NodeInspectorDetails | null;
  searchQuery: string;

  pingResult: PingResponse | null;
  pingError: string | null;
  hasGithubToken: boolean | null;
  keyringMessage: string | null;

  setRendererBackend: (backend: string) => void;
  setViewMode: (mode: ViewMode) => void;
  toggleViewMode: () => void;
  setThemeMode: (mode: ThemeMode) => void;
  setResolvedTheme: (theme: ResolvedTheme) => void;
  setClusteredMode: (clustered: boolean) => void;
  toggleAutoRotate: () => void;
  setActiveLens: (lens: AuditLens) => void;
  setOnlyRisky: (onlyRisky: boolean) => void;
  setDistributionProfile: (profile: DistributionProfile) => void;
  setOfflineOnly: (offlineOnly: boolean) => void;
  setFps: (fps: number) => void;
  setLoading: (loading: boolean) => void;
  setDeepScanning: (scanning: boolean) => void;
  setAuditing: (auditing: boolean) => void;
  setSyncingOsv: (syncing: boolean) => void;
  setGraphLoaded: (
    summary: GraphSummary,
    transferMs: number,
    nodeList: NodePickItem[],
    auditSummary: ProjectAuditSummary | null
  ) => void;
  setAuditSummary: (summary: ProjectAuditSummary | null) => void;
  setGraphError: (error: string | null) => void;
  setHoveredNode: (hovered: HoverTooltipState | null) => void;
  setSelectedNode: (details: NodeInspectorDetails | null) => void;
  setSearchQuery: (query: string) => void;
  setPingResult: (result: PingResponse | null) => void;
  setPingError: (error: string | null) => void;
  setKeyringStatus: (hasToken: boolean, message?: string | null) => void;
}

export const useAuditorStore = create<AuditorState>((set) => ({
  rendererBackend: "Initializing WebGPURenderer...",
  viewMode: "3d",
  themeMode: initialThemeMode(),
  resolvedTheme: "dark",
  clusteredMode: true,
  autoRotate: false,
  activeLens: "Usage",
  onlyRisky: false,
  distributionProfile: "ProprietaryStatic",
  offlineOnly: false,

  fps: 0,
  isLoading: false,
  isDeepScanning: false,
  isAuditing: false,
  isSyncingOsv: false,
  graphSummary: null,
  auditSummary: null,
  transferMs: null,
  graphError: null,

  nodeList: [],
  hoveredNode: null,
  selectedNode: null,
  searchQuery: "",

  pingResult: null,
  pingError: null,
  hasGithubToken: null,
  keyringMessage: null,

  setRendererBackend: (rendererBackend) => set({ rendererBackend }),
  setViewMode: (viewMode) => set({ viewMode }),
  toggleViewMode: () =>
    set((state) => ({
      viewMode: state.viewMode === "3d" ? "2d" : "3d",
    })),
  setThemeMode: (themeMode) => {
    try {
      localStorage.setItem("dagui-theme", themeMode);
    } catch {
      // Ignore storage errors
    }
    set({ themeMode });
  },
  setResolvedTheme: (resolvedTheme) => set({ resolvedTheme }),
  setClusteredMode: (clusteredMode) => set({ clusteredMode }),
  toggleAutoRotate: () => set((state) => ({ autoRotate: !state.autoRotate })),
  setActiveLens: (activeLens) => set({ activeLens }),
  setOnlyRisky: (onlyRisky) => set({ onlyRisky }),
  setDistributionProfile: (distributionProfile) => set({ distributionProfile }),
  setOfflineOnly: (offlineOnly) => set({ offlineOnly }),
  setFps: (fps) => set({ fps }),
  setLoading: (isLoading) => set({ isLoading }),
  setDeepScanning: (isDeepScanning) => set({ isDeepScanning }),
  setAuditing: (isAuditing) => set({ isAuditing }),
  setSyncingOsv: (isSyncingOsv) => set({ isSyncingOsv }),
  setGraphLoaded: (graphSummary, transferMs, nodeList, auditSummary) =>
    set({
      graphSummary,
      transferMs,
      nodeList,
      auditSummary,
      clusteredMode: graphSummary.is_clustered,
      activeLens: graphSummary.active_lens,
      onlyRisky: graphSummary.only_risky,
      graphError: null,
      isLoading: false,
      isDeepScanning: false,
      isAuditing: false,
      hoveredNode: null,
      selectedNode: null,
    }),
  setAuditSummary: (auditSummary) => set({ auditSummary }),
  setGraphError: (graphError) =>
    set({
      graphError,
      isLoading: false,
      isDeepScanning: false,
      isAuditing: false,
      isSyncingOsv: false,
    }),
  setHoveredNode: (hoveredNode) => set({ hoveredNode }),
  setSelectedNode: (selectedNode) => set({ selectedNode }),
  setSearchQuery: (searchQuery) => set({ searchQuery }),
  setPingResult: (pingResult) => set({ pingResult, pingError: null }),
  setPingError: (pingError) => set({ pingError }),
  setKeyringStatus: (hasGithubToken, keyringMessage = null) =>
    set({ hasGithubToken, keyringMessage }),
}));
