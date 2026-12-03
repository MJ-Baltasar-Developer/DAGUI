import { useMemo, useState } from "react";
import type { NodePickItem } from "../bindings";

interface AuditMatrixViewProps {
  nodes: NodePickItem[];
  onlyRisky: boolean;
  searchQuery: string;
  leftOpen: boolean;
  rightOpen: boolean;
  onSelectNode: (index: number) => void;
  onLocateIn3D: (index: number) => void;
}

type SortKey = "risk" | "name" | "depth" | "vulns" | "license";

export function AuditMatrixView({
  nodes,
  onlyRisky,
  searchQuery,
  leftOpen,
  rightOpen,
  onSelectNode,
  onLocateIn3D,
}: AuditMatrixViewProps) {
  const [sortBy, setSortBy] = useState<SortKey>("risk");

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const base = nodes.filter((n) => {
      if (n.depth === 0) return false;
      if (onlyRisky && !n.is_flagged) return false;
      if (q && !n.name.toLowerCase().includes(q) && !(n.declared_license ?? "").toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });

    base.sort((a, b) => {
      switch (sortBy) {
        case "vulns":
          return b.vuln_count - a.vuln_count || a.depth - b.depth;
        case "depth":
          return a.depth - b.depth || a.name.localeCompare(b.name);
        case "license":
          return (a.declared_license ?? "ZZZ").localeCompare(
            b.declared_license ?? "ZZZ"
          );
        case "name":
          return a.name.localeCompare(b.name);
        case "risk":
        default: {
          const score = (x: NodePickItem) =>
            (x.in_kev ? 1000 : 0) +
            x.vuln_count * 50 +
            x.threat_count * 40 +
            (x.license_status === "Conflict" ? 30 : 0) +
            (x.has_install_script ? 5 : 0);
          return score(b) - score(a) || a.depth - b.depth;
        }
      }
    });

    return base.slice(0, 600);
  }, [nodes, onlyRisky, searchQuery, sortBy]);

  return (
    <section
      className={`matrix-backdrop ${!leftOpen ? "matrix-backdrop-left-closed" : ""} ${!rightOpen ? "matrix-backdrop-right-closed" : ""}`}
    >
      <div className="matrix-container">
        <div className="matrix-toolbar">
          <div className="matrix-title">
            All Packages &bull; Showing {filtered.length.toLocaleString()} of{" "}
            {Math.max(0, nodes.length - 1).toLocaleString()}
          </div>
          <div className="matrix-sort-group">
            <span>Sort:</span>
            {(
              [
                ["risk", "Highest Risk"],
                ["vulns", "Security Bugs"],
                ["depth", "Level"],
                ["license", "License"],
                ["name", "Name"],
              ] as Array<[SortKey, string]>
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                className={`orbital-tab ${sortBy === k ? "orbital-tab-active" : ""}`}
                onClick={() => setSortBy(k)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="matrix-table-wrap">
          <table className="matrix-table">
            <thead>
              <tr>
                <th>Package</th>
                <th>Level</th>
                <th>Usage</th>
                <th>Security</th>
                <th>Behavior</th>
                <th>License</th>
                <th>Health</th>
                <th>3D</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((n) => (
                <tr
                  key={n.index}
                  className="matrix-row"
                  onClick={() => onSelectNode(n.index)}
                >
                  <td>
                    <div className="matrix-pkg-name">{n.name}</div>
                    <div className="matrix-pkg-sub">
                      v{n.version} &bull; {n.ecosystem}
                    </div>
                  </td>
                  <td className="matrix-mono">D{n.depth}</td>
                  <td>
                    <span className="inspector-chip">{n.usage_status}</span>
                  </td>
                  <td>
                    {n.vuln_count > 0 ? (
                      <span className="usage-badge badge-phantom">
                        {n.vuln_count} CVE{n.vuln_count > 1 ? "s" : ""}
                        {n.in_kev ? " • KEV" : ""}
                      </span>
                    ) : (
                      <span className="matrix-clean">Clean</span>
                    )}
                  </td>
                  <td>
                    <div className="inspector-chips">
                      {n.threat_count > 0 && (
                        <span className="usage-badge badge-phantom">
                          {n.threat_count} Threat
                        </span>
                      )}
                      {n.has_install_script && (
                        <span className="usage-badge badge-unused">
                          Install Script
                        </span>
                      )}
                      {n.is_git_or_tarball && (
                        <span className="usage-badge badge-unused">
                          Git/Tar URL
                        </span>
                      )}
                      {n.capability_count > 0 && (
                        <span className="inspector-chip">
                          {n.capability_count} Cap
                        </span>
                      )}
                      {n.threat_count === 0 &&
                        !n.has_install_script &&
                        !n.is_git_or_tarball &&
                        n.capability_count === 0 && (
                          <span className="matrix-clean">—</span>
                        )}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`usage-badge ${
                        n.license_status === "Conflict"
                          ? "badge-phantom"
                          : n.license_status === "Conditional"
                            ? "badge-unused"
                            : n.license_status === "Clear"
                              ? "badge-active"
                              : "badge-unknown"
                      }`}
                    >
                      {n.declared_license ?? n.license_status}
                    </span>
                  </td>
                  <td>
                    <span
                      className={`usage-badge ${
                        n.health_status === "AtRisk"
                          ? "badge-phantom"
                          : n.health_status === "Aging"
                            ? "badge-unused"
                            : n.health_status === "Healthy"
                              ? "badge-active"
                              : "badge-unknown"
                      }`}
                    >
                      {n.health_status}
                      {n.scorecard_score != null
                        ? ` (${n.scorecard_score.toFixed(1)})`
                        : ""}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="inspector-chip inspector-chip-btn"
                      onClick={(e) => {
                        e.stopPropagation();
                        onLocateIn3D(n.index);
                      }}
                    >
                      Fly To
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
