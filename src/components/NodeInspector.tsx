import { useState } from "react";
import type {
  AlternativeRecommendation,
  NodeInspectorDetails,
  UsageStatus,
} from "../bindings";
import { CloseIcon } from "./Icons";

interface NodeInspectorProps {
  details: NodeInspectorDetails;
  inMatrixView: boolean;
  onClose: () => void;
  onSelectIndex: (index: number, flyTo?: boolean) => void;
  onExpandCluster: (clusterId: number) => void;
  onApproveFinding: (
    purl: string,
    approvalKind: string,
    note: string
  ) => Promise<void>;
  onDiscoverAlternatives: (
    nodeIndex: number
  ) => Promise<AlternativeRecommendation[]>;
  onLocateIn3D: (index: number) => void;
}

function usageBadgeMeta(
  status: UsageStatus,
  symbolCount: number,
  callSiteCount: number,
  isSuperNode: boolean,
  memberCount: number
): { label: string; cls: string; explanation: string } {
  if (isSuperNode) {
    return {
      label: "Package Group",
      cls: "badge-cluster",
      explanation: `Grouped bundle of ${memberCount} related sub-packages to keep the graph clean. Click Expand below to see each package inside.`,
    };
  }

  switch (status) {
    case "ActiveDirect":
      return {
        label: "Used in Code",
        cls: "badge-active",
        explanation:
          callSiteCount > 0
            ? `Listed in your project config and actively imported in your code (${symbolCount} item${symbolCount === 1 ? "" : "s"} across ${callSiteCount} place${callSiteCount === 1 ? "" : "s"}).`
            : "Listed in your project config and actively imported in your code.",
      };
    case "UnusedBloat":
      return {
        label: "Unused",
        cls: "badge-unused",
        explanation:
          "Listed in your project config, but no direct imports were found in your source files. You might be able to remove it (unless it's only used by build scripts or CLI tools).",
      };
    case "Phantom":
      return {
        label: "Not Listed in Config",
        cls: "badge-phantom",
        explanation:
          "Imported in your code without being listed in your package config — it only works right now because another library happens to include it.",
      };
    case "TransitiveOnly":
      return {
        label: "Sub-Dependency",
        cls: "badge-transitive",
        explanation:
          "Installed automatically because another package needs it. Check 'Why Is This Installed?' below to see which package pulled it in.",
      };
    default:
      return {
        label: "Not Scanned",
        cls: "badge-unknown",
        explanation:
          "Source code imports haven't been scanned yet. Use 'Open Project Folder' (or 'Scan Source Code Imports' for GitHub) to see where it's used.",
      };
  }
}

export function NodeInspector({
  details,
  inMatrixView,
  onClose,
  onSelectIndex,
  onExpandCluster,
  onApproveFinding,
  onDiscoverAlternatives,
  onLocateIn3D,
}: NodeInspectorProps) {
  const [clarifyLicense, setClarifyLicense] = useState(
    details.declared_license ?? "MIT"
  );
  const [peerResults, setPeerResults] = useState<
    AlternativeRecommendation[] | null
  >(null);
  const [isSearchingPeers, setIsSearchingPeers] = useState(false);

  const displayedRecommendations = peerResults ?? details.recommendations;

  const badge = usageBadgeMeta(
    details.usage_status,
    details.imported_symbols.length,
    details.call_sites.length,
    details.is_super_node,
    details.member_count
  );

  const threats = details.leakage_signals.filter((s) => s.is_threat);
  const capabilities = details.leakage_signals.filter((s) => !s.is_threat);

  return (
    <aside className="inspector-panel">
      <div className="inspector-header">
        <div>
          <div className="inspector-name">{details.name}</div>
          <div className="inspector-sub">
            v{details.version} &bull; {details.ecosystem} &bull; Depth{" "}
            {details.depth}
          </div>
        </div>
        <button
          className="inspector-close"
          type="button"
          onClick={onClose}
          title="Back to Mission Audit Brief (clear isolation)"
          aria-label="Close package details"
        >
          <CloseIcon size={14} />
        </button>
      </div>

      <div className="inspector-badges">
        <span className={`usage-badge ${badge.cls}`}>{badge.label}</span>
        {details.is_deprecated && (
          <span className="usage-badge badge-unused">Deprecated</span>
        )}
        {details.has_install_script && (
          <span className="usage-badge badge-unused">Install Script</span>
        )}
        {details.is_git_or_tarball && (
          <span className="usage-badge badge-phantom">Git / Tarball URL</span>
        )}
        {details.is_super_node && (
          <span className="usage-badge badge-cluster">
            Leiden Super-Node ({details.member_count} pkgs)
          </span>
        )}
      </div>

      <div className="inspector-explain">{badge.explanation}</div>

      <div className="inspector-purl" title={details.purl}>
        {details.purl}
      </div>

      {inMatrixView && (
        <button
          type="button"
          className="hud-button hud-button-primary"
          onClick={() => onLocateIn3D(details.index)}
        >
          Show in 3D View
        </button>
      )}

      {details.is_super_node && (
        <div className="inspector-section">
          <button
            className="hud-button hud-button-primary"
            type="button"
            onClick={() => onExpandCluster(details.cluster_id)}
          >
            Expand Package Group ({details.member_count} packages)
          </button>
          {details.cluster_sample_members.length > 0 && (
            <div className="inspector-chips">
              {details.cluster_sample_members.map((m) => (
                <span key={m} className="inspector-chip">
                  {m}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Engine 1A: Security Advisories */}
      {!details.is_super_node && (
        <div className="inspector-section">
          <div className="hud-section-label">
            Known Security Bugs ({details.vulnerabilities.length})
          </div>
          {details.vulnerabilities.length === 0 ? (
            <div className="hud-hint">
              No known security vulnerabilities found for v{details.version}.
            </div>
          ) : (
            <div className="callsite-list">
              {details.vulnerabilities.map((v) => (
                <div key={v.id} className="callsite-row vuln-card">
                  <div className="vuln-header">
                    <strong className="txt-err">{v.id}</strong>
                    <span className="usage-badge badge-phantom">
                      {v.severity}
                      {v.in_kev ? " • Exploited" : ""}
                    </span>
                  </div>
                  <div className="vuln-summary">{v.summary}</div>
                  <div className="callsite-syms">
                    Impact: {v.reachability}
                    {v.epss_score != null
                      ? ` • Exploit Chance ${(v.epss_score * 100).toFixed(1)}%`
                      : ""}
                    {v.fixed_version ? ` • Update to ${v.fixed_version}` : ""}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Engine 1B: Behavioral Leakage & Capabilities */}
      {!details.is_super_node &&
        (threats.length > 0 || capabilities.length > 0) && (
          <div className="inspector-section">
            <div className="hud-section-label">
              Code Behavior &amp; System Access
              {details.leakage_approved && (
                <span className="hud-pill hud-pill-ok">Marked Safe</span>
              )}
            </div>
            {threats.map((t) => (
              <div key={t.rule_id} className="callsite-row vuln-card">
                <strong className="txt-err">{t.rule_id}</strong>
                <span className="callsite-syms">{t.description}</span>
              </div>
            ))}
            {capabilities.length > 0 && (
              <div className="inspector-chips">
                {capabilities.map((c) => (
                  <span
                    key={c.rule_id}
                    className="inspector-chip"
                    title={c.description}
                  >
                    {c.rule_id}
                  </span>
                ))}
              </div>
            )}
            {!details.leakage_approved && threats.length > 0 && (
              <button
                type="button"
                className="hud-button"
                onClick={() =>
                  onApproveFinding(
                    details.purl,
                    "leakage",
                    "Reviewed & marked safe"
                  )
                }
              >
                Mark as Safe (For This Version)
              </button>
            )}
          </div>
        )}

      {/* Engine 2: SPDX & OSADL License Clearance */}
      {!details.is_super_node && details.depth > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">License Check</div>
          <div className="inspector-badges">
            <span
              className={`usage-badge ${
                details.license_status === "Conflict"
                  ? "badge-phantom"
                  : details.license_status === "Conditional"
                    ? "badge-unused"
                    : details.license_status === "Clear"
                      ? "badge-active"
                      : "badge-unknown"
              }`}
            >
              {details.declared_license ?? "Unknown"} &bull;{" "}
              {details.license_status}
            </span>
          </div>
          {details.license_reason && (
            <div className="hud-hint">{details.license_reason}</div>
          )}
          <div className="hud-keyring-row">
            <input
              type="text"
              className="hud-input"
              value={clarifyLicense}
              onChange={(e) => setClarifyLicense(e.target.value)}
              placeholder="Set license (e.g. MIT)"
            />
            <button
              type="button"
              className="hud-button hud-button-sm"
              onClick={() =>
                onApproveFinding(
                  details.purl,
                  "license",
                  clarifyLicense.trim() || "MIT"
                )
              }
            >
              Set License
            </button>
          </div>
        </div>
      )}

      {/* Session 4 (Engine 3): Maintenance Health — OpenSSF Scorecard & CHAOSS */}
      {!details.is_super_node && details.depth > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">Maintenance &amp; Health</div>
          {details.maintenance_health ? (
            <>
              <div className="inspector-badges">
                <span
                  className={`usage-badge ${
                    details.maintenance_health.status === "AtRisk"
                      ? "badge-phantom"
                      : details.maintenance_health.status === "Aging"
                        ? "badge-unused"
                        : details.maintenance_health.status === "Healthy"
                          ? "badge-active"
                          : "badge-unknown"
                  }`}
                >
                  {details.maintenance_health.status}
                  {details.maintenance_health.scorecard_overall != null
                    ? ` • Score ${details.maintenance_health.scorecard_overall.toFixed(1)}/10`
                    : ""}
                </span>
                {details.maintenance_health.libyear != null && (
                  <span className="inspector-chip">
                    {details.maintenance_health.libyear.toFixed(1)} yrs behind
                  </span>
                )}
                {details.maintenance_health.bus_factor != null && (
                  <span className="inspector-chip">
                    {details.maintenance_health.bus_factor} Maintainer
                    {details.maintenance_health.bus_factor === 1 ? "" : "s"}
                  </span>
                )}
              </div>
              <div className="hud-hint">
                {details.maintenance_health.status_reason}
                {details.maintenance_health.latest_version
                  ? ` (Latest: v${details.maintenance_health.latest_version})`
                  : ""}
              </div>
              {details.maintenance_health.checks.length > 0 && (
                <div className="inspector-chips">
                  {details.maintenance_health.checks.map((chk) => (
                    <span
                      key={chk.name}
                      className="inspector-chip"
                      title={chk.reason ?? chk.name}
                    >
                      {chk.name}:{" "}
                      {chk.score != null && chk.score >= 0
                        ? chk.score.toFixed(0)
                        : "—"}
                      /10
                    </span>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="hud-hint">
              Click 'Run Security &amp; Health Scan' in the Report panel to check
              maintenance score and release age.
            </div>
          )}
        </div>
      )}

      {/* Session 4 (Engine 4): Anti-Slopsquatting Better Alternatives */}
      {!details.is_super_node && details.depth > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">Safer / Modern Alternatives</div>
          {displayedRecommendations.length > 0 ? (
            <div className="callsite-list">
              {displayedRecommendations.map((rec, idx) => (
                <div key={`${rec.target_name}-${idx}`} className="callsite-row">
                  <div className="vuln-header">
                    <strong>{rec.target_name}</strong>
                    <span className="usage-badge badge-active">
                      {rec.category}
                    </span>
                  </div>
                  <div className="vuln-summary">{rec.reason}</div>
                  {rec.caveat && (
                    <div className="callsite-syms">Note: {rec.caveat}</div>
                  )}
                  {(rec.age_days != null || rec.dependents_count != null) && (
                    <div className="callsite-syms">
                      Verified:
                      {rec.age_days != null ? ` ${rec.age_days}d old` : ""}
                      {rec.dependents_count != null
                        ? ` • ${rec.dependents_count.toLocaleString()} projects use it`
                        : ""}
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="hud-hint">
              No built-in replacement suggestion for {details.name}.
            </div>
          )}
          <button
            type="button"
            className="hud-button"
            disabled={isSearchingPeers}
            onClick={async () => {
              setIsSearchingPeers(true);
              try {
                const found = await onDiscoverAlternatives(details.index);
                setPeerResults(found);
              } finally {
                setIsSearchingPeers(false);
              }
            }}
          >
            {isSearchingPeers
              ? "Searching Verified Packages..."
              : "Search Verified Alternatives Online"}
          </button>
        </div>
      )}

      {details.ancestor_chain.length > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">
            Why Is This Installed? ({details.ancestor_chain.length} steps)
          </div>
          <div className="chain-list">
            {details.ancestor_chain.map((step, i) => (
              <button
                key={`${step.index}-${i}`}
                type="button"
                className={`chain-item ${step.index === details.index ? "chain-item-active" : ""}`}
                onClick={() => onSelectIndex(step.index, true)}
              >
                <span className="chain-hop">{i}</span>
                <span className="chain-name">{step.name}</span>
                <span className="chain-ver">{step.version}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {details.imported_symbols.length > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">
            Imported Functions / Classes ({details.imported_symbols.length})
          </div>
          <div className="inspector-chips">
            {details.imported_symbols.slice(0, 18).map((sym) => (
              <span key={sym} className="inspector-chip inspector-chip-sym">
                {sym}
              </span>
            ))}
          </div>
        </div>
      )}

      {details.call_sites.length > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">
            Where It&apos;s Used in Your Code ({details.call_sites.length})
          </div>
          <div className="callsite-list">
            {details.call_sites.slice(0, 15).map((site, i) => (
              <div
                key={`${site.file_path}-${site.line}-${i}`}
                className="callsite-row"
              >
                <span className="callsite-file">
                  {site.file_path}:{site.line}
                </span>
                {site.symbols.length > 0 && (
                  <span className="callsite-syms">
                    {site.symbols.slice(0, 3).join(", ")}
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {details.direct_dependencies.length > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">
            Packages This Uses ({details.direct_dependencies.length})
          </div>
          <div className="inspector-chips">
            {details.direct_dependencies.slice(0, 20).map((dep) => (
              <button
                key={dep.index}
                type="button"
                className="inspector-chip inspector-chip-btn"
                onClick={() => onSelectIndex(dep.index, true)}
              >
                {dep.name}
              </button>
            ))}
          </div>
        </div>
      )}

      {details.direct_dependents.length > 0 && (
        <div className="inspector-section">
          <div className="hud-section-label">
            Used By These Packages ({details.direct_dependents.length})
          </div>
          <div className="inspector-chips">
            {details.direct_dependents.slice(0, 20).map((dep) => (
              <button
                key={dep.index}
                type="button"
                className="inspector-chip inspector-chip-btn"
                onClick={() => onSelectIndex(dep.index, true)}
              >
                {dep.name}
              </button>
            ))}
          </div>
        </div>
      )}
    </aside>
  );
}
