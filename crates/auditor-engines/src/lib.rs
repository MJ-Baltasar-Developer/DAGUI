pub mod export;
pub mod health;
pub mod leakage;
pub mod license;
pub mod osv;
pub mod recommend;

use auditor_core::{
    DepNode, DependencyGraph, DistributionProfile, EnvironmentInfo, LeakageSignal,
    MaintenanceHealth, VulnerabilityFinding,
};
use auditor_db::DbPool;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

/// Computes a deterministic SHA-256 pin for a `DepNode` binding risk-acceptances and
/// license clarifications to the exact package version + integrity checksum + declared license.
pub fn compute_node_pin_sha256(node: &DepNode) -> String {
    let mut hasher = Sha256::new();
    hasher.update(node.purl.as_bytes());
    hasher.update(b"|");
    if let Some(ref h) = node.integrity_hash {
        hasher.update(h.as_bytes());
    }
    hasher.update(b"|");
    if let Some(ref l) = node.declared_license {
        hasher.update(l.as_bytes());
    }
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct AuditExecutionOutput {
    pub vulns_by_node: HashMap<u32, Vec<VulnerabilityFinding>>,
    pub leakage_by_node: HashMap<u32, Vec<LeakageSignal>>,
    pub health_by_node: HashMap<u32, MaintenanceHealth>,
}

/// Runs Engine 1A (OSV + KEV/EPSS + Reachability), metadata hydration (`deps.dev`),
/// Engine 1B (YARA-X + supply-chain hygiene), Engine 2 (SPDX + OSADL compatibility),
/// and Engine 3 (Maintenance Health — OpenSSF Scorecard & CHAOSS metrics).
pub async fn run_audit_pipeline(
    dg: &mut DependencyGraph,
    db: &DbPool,
    profile: DistributionProfile,
    project_dir: Option<&Path>,
    offline_only: bool,
) -> Result<AuditExecutionOutput, String> {
    // Hydrate missing licenses / deprecation flags from deps.dev (cached in SQLite)
    leakage::hydrate_deps_dev_metadata(dg, db, offline_only).await;

    // Engine 1A: Known vulnerabilities & malware (OSV.dev + KEV + EPSS + AST Reachability)
    let vulns_by_node = osv::audit_vulnerabilities(dg, db, offline_only).await?;

    let approvals = db.load_all_approvals()?;

    // Engine 1B: Proactive behavioral leakage & supply-chain signals
    let leakage_by_node = leakage::scan_behavioral_leakage(dg, project_dir, &approvals);

    // Engine 2: SPDX v0.13 + OSADL license compatibility & upward copyleft propagation
    license::evaluate_graph_licenses(dg, profile, project_dir, &approvals);

    // Engine 3: Maintenance health (OpenSSF Scorecard via deps.dev + CHAOSS via ecosyste.ms)
    let health_by_node = health::audit_maintenance_health(dg, db, offline_only).await;

    Ok(AuditExecutionOutput {
        vulns_by_node,
        leakage_by_node,
        health_by_node,
    })
}

static ENV_CACHE: OnceLock<EnvironmentInfo> = OnceLock::new();

fn run_version_cmd(bin: &str, arg: &str) -> Option<String> {
    let out = Command::new(bin).arg(arg).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let first = s.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

/// Probes installed developer toolchains once per session for the Mission Audit Brief panel.
pub fn probe_environment_versions() -> EnvironmentInfo {
    ENV_CACHE
        .get_or_init(|| EnvironmentInfo {
            rustc: run_version_cmd("rustc", "--version"),
            cargo: run_version_cmd("cargo", "--version"),
            node: run_version_cmd("node", "--version"),
            npm: if cfg!(windows) {
                run_version_cmd("npm.cmd", "--version")
            } else {
                run_version_cmd("npm", "--version")
            },
            go: run_version_cmd("go", "version"),
            git: run_version_cmd("git", "--version"),
        })
        .clone()
}
