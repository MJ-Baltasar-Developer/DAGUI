import { useState } from "react";
import type {
  DistributionProfile,
  GraphDiffReport,
  ProjectAuditSummary,
  ScanSnapshotMeta,
} from "../bindings";
import { AlertTriangleIcon, CheckIcon, MinusIcon, PlusIcon } from "./Icons";

interface MissionAuditBriefProps {
  summary: ProjectAuditSummary | null;
  hasGraph: boolean;
  activeEcosystem: string | null;
  profile: DistributionProfile;
  offlineOnly: boolean;
  isAuditing: boolean;
  isSyncingOsv: boolean;
  syncMessage: string | null;
  snapshots: ScanSnapshotMeta[];
  selectedSnapshotId: string;
  diffReport: GraphDiffReport | null;
  exportMessage: string | null;
  onChangeProfile: (p: DistributionProfile) => void;
  onToggleOfflineOnly: () => void;
  onRunAudit: () => void;
  onSyncOsv: () => void;
  onSelectSnapshotDiff: (snapshotId: string) => void;
  onExportCycloneDx: () => void;
  onExportLicenses: () => void;
}

const PROFILE_LABELS: Array<[DistributionProfile, string]> = [
  ["ProprietaryStatic", "Closed-Source App (Bundled)"],
  ["ProprietaryDynamic", "Closed-Source App (Separate Libs)"],
  ["HostedSaaS", "Web App / Online Service (SaaS)"],
  ["OpenSourceGpl2", "Open Source (GPL v2)"],
  ["OpenSourceGpl3", "Open Source (GPL v3)"],
];

export function MissionAuditBrief({
  summary,
  hasGraph,
  activeEcosystem,
  profile,
  offlineOnly,
  isAuditing,
  isSyncingOsv,
  syncMessage,
  snapshots,
  selectedSnapshotId,
  diffReport,
  exportMessage,
  onChangeProfile,
  onToggleOfflineOnly,
  onRunAudit,
  onSyncOsv,
  onSelectSnapshotDiff,
  onExportCycloneDx,
  onExportLicenses,
}: MissionAuditBriefProps) {
  const [openSec, setOpenSec] = useState<Record<string, boolean>>({
    security: true,
    health: false,
    licenses: false,
    hygiene: false,
    diff: false,
    exports: true,
    env: false,
  });
  const toggle = (key: string) =>
    setOpenSec((prev) => ({ ...prev, [key]: !prev[key] }));

  return (
    <aside className="inspector-panel">
      <div className="inspector-header">
        <div>
          <div className="inspector-name">Project Health Report</div>
          <div className="inspector-sub">
            Click any dot in 3D to inspect • Expand sections below
          </div>
        </div>
      </div>

      <div className="inspector-section">
        <div className="hud-section-label">How Will You Share This App?</div>
        <select
          className="hud-select"
          value={profile}
          onChange={(e) =>
            onChangeProfile(e.target.value as DistributionProfile)
          }
        >
          {PROFILE_LABELS.map(([val, label]) => (
            <option key={val} value={val}>
              {label}
            </option>
          ))}
        </select>

        <div className="hud-btn-row">
          <button
            type="button"
            className="hud-button hud-button-primary"
            disabled={!hasGraph || isAuditing}
            onClick={onRunAudit}
          >
            {isAuditing
              ? "Scanning..."
              : summary?.audited
                ? "Re-Scan Project"
                : "Run Security & Health Scan"}
          </button>
          <button
            type="button"
            className={`hud-button ${offlineOnly ? "hud-button-accent" : ""}`}
            onClick={onToggleOfflineOnly}
            title="Use only downloaded local databases with no internet connection"
          >
            {offlineOnly ? "Offline Only" : "Online Mode"}
          </button>
        </div>

        {activeEcosystem && activeEcosystem !== "synthetic" && (
          <button
            type="button"
            className="hud-button"
            disabled={isSyncingOsv}
            onClick={onSyncOsv}
          >
            {isSyncingOsv
              ? `Downloading ${activeEcosystem} database...`
              : `Download Offline Security DB (${activeEcosystem})`}
          </button>
        )}
        {syncMessage && <div className="hud-hint">{syncMessage}</div>}
      </div>

      {summary && hasGraph && (
        <>
          <div className="inspector-section">
            <button
              type="button"
              className="accordion-row"
              onClick={() => toggle("security")}
            >
              <span>Security &amp; Behavior</span>
              <span className="accordion-meta">
                <span
                  className={summary.total_vuln_count === 0 ? "txt-ok" : "txt-err"}
                >
                  {summary.total_vuln_count} Bugs
                </span>
                <span>{openSec.security ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
              </span>
            </button>
            {openSec.security && (
              <>
                <div className="brief-checks">
                  <div className="brief-check-row">
                    <span>Known Security Bugs (CVEs)</span>
                    <strong
                      className={
                        summary.total_vuln_count === 0 ? "txt-ok" : "txt-err"
                      }
                    >
                      {summary.total_vuln_count} ({summary.reachable_tier_c_vulns}{" "}
                      Used in Code
                      {summary.kev_vuln_count > 0
                        ? ` • ${summary.kev_vuln_count} Exploited`
                        : ""}
                      )
                    </strong>
                  </div>
                  <div className="brief-check-row">
                    <span>Suspicious Code Alerts</span>
                    <strong
                      className={
                        summary.threat_alert_count === 0 ? "txt-ok" : "txt-err"
                      }
                    >
                      {summary.threat_alert_count}
                    </strong>
                  </div>
                  <div className="brief-check-row">
                    <span>Packages with System/Net Access</span>
                    <strong>{summary.capability_pkg_count}</strong>
                  </div>
                  <div className="brief-check-row">
                    <span>Saved Offline Advisories</span>
                    <strong>{summary.osv_cached_advisories.toLocaleString()}</strong>
                  </div>
                </div>
              </>
            )}
          </div>

          <div className="inspector-section">
            <button
              type="button"
              className="accordion-row"
              onClick={() => toggle("health")}
            >
              <span>Package Maintenance</span>
              <span className="accordion-meta">
                <span
                  className={
                    summary.health_at_risk_count === 0 ? "txt-ok" : "txt-err"
                  }
                >
                  {summary.health_at_risk_count} Risky
                </span>
                <span>{openSec.health ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
              </span>
            </button>
            {openSec.health && (
              <div className="brief-checks">
                <div className="brief-check-row">
                  <span>Actively Maintained</span>
                  <strong className="txt-ok">{summary.health_healthy_count}</strong>
                </div>
                <div className="brief-check-row">
                  <span>Outdated (&gt;1.5 yrs behind)</span>
                  <strong className="txt-warn">{summary.health_aging_count}</strong>
                </div>
                <div className="brief-check-row">
                  <span>Abandoned / High Risk</span>
                  <strong
                    className={
                      summary.health_at_risk_count === 0 ? "txt-ok" : "txt-err"
                    }
                  >
                    {summary.health_at_risk_count}
                  </strong>
                </div>
                <div className="brief-check-row">
                  <span>Not Checked Yet</span>
                  <strong>{summary.health_unknown_count}</strong>
                </div>
              </div>
            )}
          </div>

          <div className="inspector-section">
            <button
              type="button"
              className="accordion-row"
              onClick={() => toggle("licenses")}
            >
              <span>License Compatibility</span>
              <span className="accordion-meta">
                <span
                  className={
                    summary.license_conflict_count === 0 ? "txt-ok" : "txt-err"
                  }
                >
                  {summary.license_conflict_count} Conflicts
                </span>
                <span>{openSec.licenses ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
              </span>
            </button>
            {openSec.licenses && (
              <>
                <div className="brief-checks">
                  <div className="brief-check-row">
                    <span>Allowed for Your App</span>
                    <strong className="txt-ok">{summary.license_clear_count}</strong>
                  </div>
                  <div className="brief-check-row">
                    <span>Needs Manual Review</span>
                    <strong className="txt-warn">
                      {summary.license_conditional_count}
                    </strong>
                  </div>
                  <div className="brief-check-row">
                    <span>License Conflicts</span>
                    <strong
                      className={
                        summary.license_conflict_count === 0 ? "txt-ok" : "txt-err"
                      }
                    >
                      {summary.license_conflict_count}
                    </strong>
                  </div>
                  <div className="brief-check-row">
                    <span>Unknown License</span>
                    <strong>{summary.license_unknown_count}</strong>
                  </div>
                </div>
                <div className="hud-legal-note">
                  Automated license checks are helpful guidelines, not formal
                  legal advice.
                </div>
              </>
            )}
          </div>

          <div className="inspector-section">
            <button
              type="button"
              className="accordion-row"
              onClick={() => toggle("hygiene")}
            >
              <span>Install Safety</span>
              <span className="accordion-meta">
                <span
                  className={
                    summary.install_script_count + summary.git_or_tarball_count ===
                    0
                      ? "txt-ok"
                      : "txt-warn"
                  }
                >
                  {summary.install_script_count + summary.git_or_tarball_count} Flags
                </span>
                <span>{openSec.hygiene ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
              </span>
            </button>
            {openSec.hygiene && (
              <div className="brief-checks">
                <div className="brief-check-row">
                  <span>Locked Versions</span>
                  <strong
                    className={`inline-icon-text ${summary.lockfile_pinned ? "txt-ok" : "txt-warn"}`}
                  >
                    {summary.lockfile_pinned ? (
                      <>
                        <CheckIcon size={12} /> Locked
                      </>
                    ) : (
                      <>
                        <AlertTriangleIcon size={12} /> Unlocked
                      </>
                    )}
                  </strong>
                </div>
                <div className="brief-check-row">
                  <span>Auto-Run Install Scripts</span>
                  <strong
                    className={
                      summary.install_script_count === 0 ? "txt-ok" : "txt-warn"
                    }
                  >
                    {summary.install_script_count}
                  </strong>
                </div>
                <div className="brief-check-row">
                  <span>External Download Links</span>
                  <strong
                    className={
                      summary.git_or_tarball_count === 0 ? "txt-ok" : "txt-err"
                    }
                  >
                    {summary.git_or_tarball_count}
                  </strong>
                </div>
              </div>
            )}
          </div>

          <div className="inspector-section">
            <button
              type="button"
              className="accordion-row"
              onClick={() => toggle("diff")}
            >
              <span>Compare Past Scans ({snapshots.length})</span>
              <span className="accordion-meta">
                <span>{openSec.diff ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
              </span>
            </button>
            {openSec.diff &&
              (snapshots.length === 0 ? (
                <div className="hud-hint">
                  Past scans are saved automatically whenever you open a project.
                </div>
              ) : (
                <>
                  <select
                    className="hud-select"
                    value={selectedSnapshotId}
                    onChange={(e) => onSelectSnapshotDiff(e.target.value)}
                  >
                    <option value="">Pick a previous scan to compare...</option>
                    {snapshots.map((snap) => (
                      <option key={snap.id} value={snap.id}>
                        {snap.source_label} ({snap.node_count} pkgs •{" "}
                        {new Date(snap.created_at * 1000).toLocaleDateString()})
                      </option>
                    ))}
                  </select>
                  {diffReport && (
                    <div className="diff-summary-box">
                      <div className="brief-checks">
                        <div className="brief-check-row">
                          <span>Packages / Links Change</span>
                          <strong>
                            {diffReport.node_delta >= 0 ? "+" : ""}
                            {diffReport.node_delta} /{" "}
                            {diffReport.edge_delta >= 0 ? "+" : ""}
                            {diffReport.edge_delta}
                          </strong>
                        </div>
                        <div className="brief-check-row">
                          <span>Security Bugs Change</span>
                          <strong
                            className={
                              diffReport.vuln_delta > 0
                                ? "txt-err"
                                : diffReport.vuln_delta < 0
                                  ? "txt-ok"
                                  : ""
                            }
                          >
                            {diffReport.vuln_delta >= 0 ? "+" : ""}
                            {diffReport.vuln_delta}
                          </strong>
                        </div>
                        <div className="brief-check-row">
                          <span>Added / Removed / Updated</span>
                          <strong>
                            +{diffReport.added_packages.length} / -
                            {diffReport.removed_packages.length} / Δ
                            {diffReport.version_changes.length}
                          </strong>
                        </div>
                      </div>
                      {diffReport.added_packages.length > 0 && (
                        <div className="diff-chip-list">
                          {diffReport.added_packages.slice(0, 6).map((p) => (
                            <span
                              key={`add-${p}`}
                              className="usage-badge badge-active"
                            >
                              + {p}
                            </span>
                          ))}
                        </div>
                      )}
                      {diffReport.removed_packages.length > 0 && (
                        <div className="diff-chip-list">
                          {diffReport.removed_packages.slice(0, 6).map((p) => (
                            <span
                              key={`rem-${p}`}
                              className="usage-badge badge-phantom"
                            >
                              - {p}
                            </span>
                          ))}
                        </div>
                      )}
                      {diffReport.version_changes.length > 0 && (
                        <div className="diff-chip-list">
                          {diffReport.version_changes.slice(0, 6).map((vc) => (
                            <span
                              key={`chg-${vc.name}`}
                              className="usage-badge badge-unused"
                            >
                              {vc.name}: {vc.old_version} → {vc.new_version}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </>
              ))}
          </div>

          <div className="inspector-section">
            <button
              type="button"
              className="accordion-row"
              onClick={() => toggle("exports")}
            >
              <span>Export Reports</span>
              <span className="accordion-meta">
                <span>{openSec.exports ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
              </span>
            </button>
            {openSec.exports && (
              <>
                <div className="hud-btn-row">
                  <button
                    type="button"
                    className="hud-button hud-button-primary"
                    onClick={onExportCycloneDx}
                  >
                    Export SBOM (.json)
                  </button>
                  <button
                    type="button"
                    className="hud-button"
                    onClick={onExportLicenses}
                  >
                    Export Licenses (.txt)
                  </button>
                </div>
                {exportMessage && <div className="hud-hint">{exportMessage}</div>}
              </>
            )}
          </div>
        </>
      )}

      {summary?.environment && (
        <div className="inspector-section">
          <button
            type="button"
            className="accordion-row"
            onClick={() => toggle("env")}
          >
            <span>Installed Dev Tools</span>
            <span className="accordion-meta">
              <span>{openSec.env ? <MinusIcon size={12} /> : <PlusIcon size={12} />}</span>
            </span>
          </button>
          {openSec.env && (
            <div className="brief-checks brief-mono">
              <div className="brief-check-row">
                <span>cargo</span>
                <strong>{summary.environment.cargo ?? "—"}</strong>
              </div>
              <div className="brief-check-row">
                <span>node / npm</span>
                <strong>
                  {summary.environment.node ?? "—"} /{" "}
                  {summary.environment.npm ?? "—"}
                </strong>
              </div>
              <div className="brief-check-row">
                <span>go</span>
                <strong>{summary.environment.go ?? "—"}</strong>
              </div>
              <div className="brief-check-row">
                <span>git</span>
                <strong>{summary.environment.git ?? "Not on PATH"}</strong>
              </div>
            </div>
          )}
        </div>
      )}
    </aside>
  );
}
