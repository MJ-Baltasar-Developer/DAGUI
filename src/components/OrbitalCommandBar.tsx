import type { AuditLens, DiscoveredLockfile } from "../bindings";
import type { ViewMode } from "../store/useAuditorStore";
import {
  AlertTriangleIcon,
  CubeIcon,
  MapIcon,
  PanelLeftIcon,
  PanelRightIcon,
  TableIcon,
} from "./Icons";

interface OrbitalCommandBarProps {
  polyglotLockfiles: DiscoveredLockfile[];
  activeSourceLabel: string | null;
  viewMode: ViewMode;
  activeLens: AuditLens;
  onlyRisky: boolean;
  leftOpen: boolean;
  rightOpen: boolean;
  hasSelectedNode: boolean;
  onToggleLeft: () => void;
  onToggleRight: () => void;
  onSelectLockfile: (path: string) => void;
  onChangeViewMode: (mode: ViewMode) => void;
  onChangeLens: (lens: AuditLens) => void;
  onToggleOnlyRisky: () => void;
}

const LENS_LEGEND: Record<
  AuditLens,
  Array<{ label: string; color: string }>
> = {
  Usage: [
    { label: "Your App", color: "#38bdf8" },
    { label: "Used in Code", color: "#34d399" },
    { label: "Unused", color: "#fbbf24" },
    { label: "Not Listed in Config", color: "#fb7185" },
    { label: "Package Group", color: "#a855f7" },
  ],
  Security: [
    { label: "Safe (0 Bugs)", color: "#10b981" },
    { label: "Medium Risk", color: "#f59e0b" },
    { label: "High Risk / Exploited", color: "#f43f5e" },
  ],
  Leakage: [
    { label: "Safe", color: "#10b981" },
    { label: "Normal Access", color: "#38bdf8" },
    { label: "Install Script / External Link", color: "#f59e0b" },
    { label: "Suspicious Behavior", color: "#f43f5e" },
  ],
  Licenses: [
    { label: "Allowed", color: "#10b981" },
    { label: "Needs Review", color: "#f59e0b" },
    { label: "License Conflict", color: "#f43f5e" },
    { label: "Unknown", color: "#64748b" },
  ],
  Health: [
    { label: "Active", color: "#10b981" },
    { label: "Outdated", color: "#f59e0b" },
    { label: "Abandoned / Risky", color: "#f43f5e" },
    { label: "Not Checked", color: "#64748b" },
  ],
};

export function OrbitalCommandBar({
  polyglotLockfiles,
  activeSourceLabel,
  viewMode,
  activeLens,
  onlyRisky,
  leftOpen,
  rightOpen,
  hasSelectedNode,
  onToggleLeft,
  onToggleRight,
  onSelectLockfile,
  onChangeViewMode,
  onChangeLens,
  onToggleOnlyRisky,
}: OrbitalCommandBarProps) {
  const legendItems = LENS_LEGEND[activeLens];
  const isWide = !leftOpen || !rightOpen;

  return (
    <header className={`orbital-bar ${isWide ? "orbital-bar-wide" : ""}`}>
      <div className="orbital-row">
        <div className="orbital-group">
          <button
            type="button"
            className={`orbital-tab ${leftOpen ? "orbital-tab-active" : ""}`}
            onClick={onToggleLeft}
            title="Show or hide the left Menu panel"
          >
            <PanelLeftIcon size={13} />
            Menu
          </button>
          <button
            type="button"
            className={`orbital-tab ${rightOpen ? "orbital-tab-lens" : ""}`}
            onClick={onToggleRight}
            title="Show or hide the right Report / Details panel"
          >
            {hasSelectedNode ? "Details" : "Report"}
            <PanelRightIcon size={13} />
          </button>
        </div>

        {polyglotLockfiles.length > 0 && (
          <div className="orbital-group">
            {polyglotLockfiles.map((lf) => {
              const isCurrent =
                activeSourceLabel !== null &&
                activeSourceLabel.endsWith(lf.file_name);
              return (
                <button
                  key={lf.path}
                  type="button"
                  className={`orbital-pill ${isCurrent ? "orbital-pill-active" : ""}`}
                  onClick={() => onSelectLockfile(lf.path)}
                  title={lf.path}
                >
                  <span className="orbital-eco">{lf.ecosystem.toUpperCase()}</span>
                  <span className="orbital-count">
                    {lf.node_count.toLocaleString()}
                  </span>
                </button>
              );
            })}
          </div>
        )}

        <div className="orbital-group">
          {(
            [
              ["3d", "3D View"],
              ["2d", "2D Map"],
              ["matrix", "Table"],
            ] as Array<[ViewMode, string]>
          ).map(([mode, label]) => (
            <button
              key={mode}
              type="button"
              className={`orbital-tab ${viewMode === mode ? "orbital-tab-active" : ""}`}
              onClick={() => onChangeViewMode(mode)}
            >
              {mode === "3d" ? (
                <CubeIcon size={13} />
              ) : mode === "2d" ? (
                <MapIcon size={13} />
              ) : (
                <TableIcon size={13} />
              )}
              {label}
            </button>
          ))}
        </div>

        <div className="orbital-group">
          {(
            [
              ["Usage", "Usage"],
              ["Security", "Security"],
              ["Leakage", "Behavior"],
              ["Licenses", "Licenses"],
              ["Health", "Health"],
            ] as Array<[AuditLens, string]>
          ).map(([lens, label]) => (
            <button
              key={lens}
              type="button"
              className={`orbital-tab ${activeLens === lens ? "orbital-tab-lens" : ""}`}
              onClick={() => onChangeLens(lens)}
            >
              {label}
            </button>
          ))}

          <button
            type="button"
            className={`orbital-filter ${onlyRisky ? "orbital-filter-on" : ""}`}
            onClick={onToggleOnlyRisky}
            title="Dim safe packages and highlight only ones with warnings or issues"
          >
            <AlertTriangleIcon size={12} />
            Issues Only
          </button>
        </div>
      </div>

      <div className="orbital-legend">
        {legendItems.map((it) => (
          <span key={it.label} className="legend-item">
            <span
              className="legend-dot"
              style={{ background: it.color, boxShadow: `0 0 6px ${it.color}` }}
            />
            {it.label}
          </span>
        ))}
      </div>
    </header>
  );
}
