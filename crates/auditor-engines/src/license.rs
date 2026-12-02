use auditor_core::{DependencyGraph, DistributionProfile, LicenseStatus};
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use spdx::{Expression, ParseMode};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

use crate::compute_node_pin_sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LicenseFamily {
    Permissive,
    Apache2,
    WeakCopyleftLgpl,
    WeakCopyleftMpl,
    StrongCopyleftGpl2,
    StrongCopyleftGpl3,
    NetworkCopyleftAgpl,
    Unclassified,
}

fn classify_spdx_id(id: &str) -> LicenseFamily {
    let upper = id.to_ascii_uppercase();
    if upper.starts_with("AGPL-") {
        LicenseFamily::NetworkCopyleftAgpl
    } else if upper.starts_with("LGPL-") {
        LicenseFamily::WeakCopyleftLgpl
    } else if upper.starts_with("MPL-") {
        LicenseFamily::WeakCopyleftMpl
    } else if upper == "GPL-2.0" || upper == "GPL-2.0-ONLY" {
        LicenseFamily::StrongCopyleftGpl2
    } else if upper.starts_with("GPL-2.0+")
        || upper.starts_with("GPL-2.0-OR-LATER")
        || upper.starts_with("GPL-3.0")
    {
        LicenseFamily::StrongCopyleftGpl3
    } else if upper.starts_with("APACHE-2") {
        LicenseFamily::Apache2
    } else if matches!(
        upper.as_str(),
        "MIT"
            | "ISC"
            | "0BSD"
            | "UNLICENSE"
            | "ZLIB"
            | "BSL-1.0"
            | "CC0-1.0"
            | "BLUEOAK-1.0.0"
            | "UNICODE-3.0"
            | "UNICODE-DFS-2016"
            | "PYTHON-2.0"
            | "ARTISTIC-2.0"
    ) || upper.starts_with("BSD-")
    {
        LicenseFamily::Permissive
    } else {
        LicenseFamily::Unclassified
    }
}

/// Evaluates a single SPDX license identifier against the OSADL compatibility matrix
/// for the user's selected `DistributionProfile`.
fn evaluate_single_license(
    id: &str,
    profile: DistributionProfile,
) -> (LicenseStatus, &'static str) {
    let fam = classify_spdx_id(id);
    match (profile, fam) {
        (_, LicenseFamily::Permissive) => (
            LicenseStatus::Clear,
            "Permissive license (preserve copyright & attribution notice)",
        ),
        (DistributionProfile::OpenSourceGpl2, LicenseFamily::Apache2) => (
            LicenseStatus::Conflict,
            "Apache-2.0 patent termination clause conflicts with GPL-2.0-only",
        ),
        (_, LicenseFamily::Apache2) => (
            LicenseStatus::Clear,
            "Permissive Apache-2.0 (preserve NOTICE & copyright)",
        ),
        (DistributionProfile::ProprietaryStatic, LicenseFamily::WeakCopyleftLgpl) => (
            LicenseStatus::Conditional,
            "Static linking of LGPL triggers relinking / object-file obligations",
        ),
        (_, LicenseFamily::WeakCopyleftLgpl) => (
            LicenseStatus::Clear,
            "LGPL compatible with dynamic linking / SaaS / GPL",
        ),
        (_, LicenseFamily::WeakCopyleftMpl) => (
            LicenseStatus::Conditional,
            "MPL-2.0 file-level copyleft (clear if unmodified files, disclose file edits)",
        ),
        (
            DistributionProfile::ProprietaryStatic | DistributionProfile::ProprietaryDynamic,
            LicenseFamily::StrongCopyleftGpl2 | LicenseFamily::StrongCopyleftGpl3,
        ) => (
            LicenseStatus::Conflict,
            "Strong copyleft (GPL) conflicts with proprietary binary distribution",
        ),
        (
            DistributionProfile::HostedSaaS,
            LicenseFamily::StrongCopyleftGpl2 | LicenseFamily::StrongCopyleftGpl3,
        ) => (
            LicenseStatus::Conditional,
            "GPL permitted for internal/SaaS without binary distribution (verify legal boundary)",
        ),
        (DistributionProfile::OpenSourceGpl2, LicenseFamily::StrongCopyleftGpl3) => (
            LicenseStatus::Conflict,
            "GPL-3.0 is incompatible with strict GPL-2.0-only projects",
        ),
        (
            DistributionProfile::OpenSourceGpl2 | DistributionProfile::OpenSourceGpl3,
            LicenseFamily::StrongCopyleftGpl2,
        ) => (LicenseStatus::Clear, "Compatible GPL copyleft license"),
        (DistributionProfile::OpenSourceGpl3, LicenseFamily::StrongCopyleftGpl3) => {
            (LicenseStatus::Clear, "Compatible with GPL-3.0 project")
        }
        (DistributionProfile::OpenSourceGpl3, LicenseFamily::NetworkCopyleftAgpl) => (
            LicenseStatus::Conditional,
            "AGPL-3.0 adds Section 13 network source-disclosure obligation",
        ),
        (_, LicenseFamily::NetworkCopyleftAgpl) => (
            LicenseStatus::Conflict,
            "AGPL-3.0 triggers network/SaaS & proprietary combined-work source disclosure",
        ),
        (_, LicenseFamily::Unclassified) => (
            LicenseStatus::Unknown,
            "Non-standard or custom license identifier — manual review advised",
        ),
    }
}

fn status_rank(s: LicenseStatus) -> u8 {
    match s {
        LicenseStatus::Clear => 0,
        LicenseStatus::Conditional => 1,
        LicenseStatus::Unknown => 2,
        LicenseStatus::Conflict => 3,
    }
}

/// Evaluates an SPDX boolean expression (`MIT OR Apache-2.0`, `(MIT AND Zlib)`, etc.)
/// choosing the most permissive satisfied branch on `OR` operators and strictest obligation on `AND`.
pub fn evaluate_spdx_expression(
    expr_str: &str,
    profile: DistributionProfile,
) -> (LicenseStatus, String) {
    let trimmed = expr_str.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("UNLICENSED") || trimmed == "NONE" {
        return (
            LicenseStatus::Conflict,
            "Explicitly UNLICENSED / proprietary — no open-source grant".to_string(),
        );
    }

    let Ok(expr) = Expression::parse_mode(trimmed, ParseMode::LAX) else {
        let (st, reason) = evaluate_single_license(trimmed, profile);
        return (st, reason.to_string());
    };

    // Evaluate RPN / postfix stack from `spdx::Expression::iter()`
    let mut stack: Vec<(LicenseStatus, String)> = Vec::new();
    for token in expr.iter() {
        match token {
            spdx::expression::ExprNode::Req(req) => {
                let id_str = req
                    .req
                    .license
                    .id()
                    .map(|id| id.name.to_string())
                    .unwrap_or_else(|| req.req.to_string());
                let (st, reason) = evaluate_single_license(&id_str, profile);
                stack.push((st, format!("{id_str}: {reason}")));
            }
            spdx::expression::ExprNode::Op(spdx::expression::Operator::Or) => {
                if let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) {
                    // Dual-license OR: pick the cleaner / lower-risk option!
                    if status_rank(lhs.0) <= status_rank(rhs.0) {
                        stack.push(lhs);
                    } else {
                        stack.push(rhs);
                    }
                }
            }
            spdx::expression::ExprNode::Op(spdx::expression::Operator::And) => {
                if let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) {
                    // Conjunctive AND: both obligations apply (take higher risk)
                    if status_rank(lhs.0) >= status_rank(rhs.0) {
                        stack.push(lhs);
                    } else {
                        stack.push(rhs);
                    }
                }
            }
        }
    }

    stack.pop().unwrap_or((
        LicenseStatus::Unknown,
        "Unable to evaluate SPDX expression".to_string(),
    ))
}

fn detect_license_from_disk(project_dir: &Path, ecosystem: &str, name: &str) -> Option<String> {
    if ecosystem != "npm" {
        return None;
    }
    let pkg_dir = project_dir.join("node_modules").join(name);
    if !pkg_dir.is_dir() {
        return None;
    }
    for cand in ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE"] {
        let p = pkg_dir.join(cand);
        if let Ok(text) = std::fs::read_to_string(&p) {
            let head = &text[..text.len().min(2000)];
            if head.contains("Permission is hereby granted, free of charge") {
                return Some("MIT".to_string());
            } else if head.contains("Apache License") && head.contains("Version 2.0") {
                return Some("Apache-2.0".to_string());
            } else if head.contains("ISC License") {
                return Some("ISC".to_string());
            } else if head.contains("GNU AFFERO GENERAL PUBLIC LICENSE") {
                return Some("AGPL-3.0-only".to_string());
            } else if head.contains("GNU GENERAL PUBLIC LICENSE") && head.contains("Version 3") {
                return Some("GPL-3.0-only".to_string());
            } else if head.contains("Mozilla Public License Version 2.0") {
                return Some("MPL-2.0".to_string());
            }
        }
    }
    None
}

/// Evaluates SPDX + OSADL compatibility across all graph nodes, applies SHA-256 hash-pinned
/// `clarify` overrides, and propagates transitive copyleft conflicts upward toward root.
pub fn evaluate_graph_licenses(
    dg: &mut DependencyGraph,
    profile: DistributionProfile,
    project_dir: Option<&Path>,
    approvals: &HashMap<(String, String), (String, String)>,
) {
    for idx in dg.graph.node_indices() {
        let Some(node) = dg.graph.node_weight_mut(idx) else {
            continue;
        };
        node.copyleft_infected_parent = false;

        if node.depth == 0 {
            node.license_status = LicenseStatus::Clear;
            node.license_reason = Some("Root workspace project".to_string());
            continue;
        }
        if node.is_super_node {
            continue;
        }

        if node.declared_license.is_none()
            && let Some(root) = project_dir
        {
            node.declared_license = detect_license_from_disk(root, &node.ecosystem, &node.name);
        }

        let pin = compute_node_pin_sha256(node);
        if let Some((saved_sha, clarified_expr)) =
            approvals.get(&(node.purl.clone(), "license".to_string()))
            && saved_sha == &pin
        {
            node.license_clarified = true;
            node.declared_license = Some(clarified_expr.clone());
            node.license_status = LicenseStatus::Clear;
            node.license_reason = Some(format!(
                "Clarified & approved (SHA-256 pinned): {clarified_expr}"
            ));
            continue;
        }

        node.license_clarified = false;
        if let Some(ref expr) = node.declared_license {
            let (st, reason) = evaluate_spdx_expression(expr, profile);
            node.license_status = st;
            node.license_reason = Some(reason);
            if st == LicenseStatus::Conflict {
                node.risk_tier = node.risk_tier.max(2);
            } else if st == LicenseStatus::Conditional {
                node.risk_tier = node.risk_tier.max(1);
            }
        } else {
            node.license_status = LicenseStatus::Unknown;
            node.license_reason = Some(
                "No SPDX license declared in lockfile (run online audit to hydrate from deps.dev)"
                    .to_string(),
            );
        }
    }

    // Upward BFS propagation of copyleft conflicts so parent chains light up in the License Lens
    let mut queue: VecDeque<NodeIndex> = VecDeque::new();
    for idx in dg.graph.node_indices() {
        if dg
            .graph
            .node_weight(idx)
            .map(|n| n.license_status == LicenseStatus::Conflict)
            .unwrap_or(false)
        {
            queue.push_back(idx);
        }
    }

    while let Some(curr) = queue.pop_front() {
        let parents: Vec<NodeIndex> = dg
            .graph
            .neighbors_directed(curr, Direction::Incoming)
            .collect();
        for p in parents {
            if let Some(pw) = dg.graph.node_weight_mut(p)
                && pw.depth > 0
                && !pw.copyleft_infected_parent
            {
                pw.copyleft_infected_parent = true;
                if pw.license_status == LicenseStatus::Clear {
                    pw.license_status = LicenseStatus::Conditional;
                    pw.license_reason = Some(
                        "Transitive dependency introduces a copyleft Conflict downstream"
                            .to_string(),
                    );
                }
                queue.push_back(p);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_core::{DepEdge, DepNode};

    #[test]
    fn evaluates_osadl_profiles_and_dual_license_minimization() {
        // Dual license `MIT OR GPL-3.0-only` should select MIT -> Clear for ProprietaryStatic!
        let (st_dual, _) = evaluate_spdx_expression(
            "MIT OR GPL-3.0-only",
            DistributionProfile::ProprietaryStatic,
        );
        assert_eq!(st_dual, LicenseStatus::Clear);

        // Legacy slash syntax `MIT/Apache-2.0` via ParseMode::LAX -> Clear
        let (st_lax, _) =
            evaluate_spdx_expression("MIT/Apache-2.0", DistributionProfile::ProprietaryStatic);
        assert_eq!(st_lax, LicenseStatus::Clear);

        // AGPL-3.0-only -> Conflict for HostedSaaS
        let (st_agpl, _) =
            evaluate_spdx_expression("AGPL-3.0-only", DistributionProfile::HostedSaaS);
        assert_eq!(st_agpl, LicenseStatus::Conflict);

        // Apache-2.0 -> Conflict for strict GPL-2.0-only, Clear for GPL-3.0
        let (st_gpl2, _) =
            evaluate_spdx_expression("Apache-2.0", DistributionProfile::OpenSourceGpl2);
        assert_eq!(st_gpl2, LicenseStatus::Conflict);
        let (st_gpl3, _) =
            evaluate_spdx_expression("Apache-2.0", DistributionProfile::OpenSourceGpl3);
        assert_eq!(st_gpl3, LicenseStatus::Clear);
    }

    #[test]
    fn propagates_transitive_copyleft_upward_and_honors_sha256_pin() {
        let mut dg = DependencyGraph::new();
        let root = dg.upsert_node(DepNode::simple(
            "pkg:cargo/app@0.1.0".into(),
            "app".into(),
            "0.1.0".into(),
            "cargo".into(),
            0,
            false,
            0,
        ));
        dg.root_indices.push(root);

        let mut mid = DepNode::simple(
            "pkg:cargo/mid@1.0.0".into(),
            "mid".into(),
            "1.0.0".into(),
            "cargo".into(),
            1,
            true,
            0,
        );
        mid.declared_license = Some("MIT".into());
        let mid_idx = dg.upsert_node(mid);

        let mut leaf = DepNode::simple(
            "pkg:cargo/gpl-leaf@1.0.0".into(),
            "gpl-leaf".into(),
            "1.0.0".into(),
            "cargo".into(),
            2,
            false,
            0,
        );
        leaf.declared_license = Some("GPL-3.0-only".into());
        leaf.integrity_hash = Some("checksum-v1".into());
        let leaf_pin = compute_node_pin_sha256(&leaf);
        let leaf_idx = dg.upsert_node(leaf);

        dg.add_edge(
            root,
            mid_idx,
            DepEdge {
                scope: "runtime".into(),
                version_constraint: None,
            },
        );
        dg.add_edge(
            mid_idx,
            leaf_idx,
            DepEdge {
                scope: "runtime".into(),
                version_constraint: None,
            },
        );

        evaluate_graph_licenses(
            &mut dg,
            DistributionProfile::ProprietaryStatic,
            None,
            &HashMap::new(),
        );
        assert_eq!(
            dg.graph.node_weight(leaf_idx).unwrap().license_status,
            LicenseStatus::Conflict
        );
        assert!(
            dg.graph
                .node_weight(mid_idx)
                .unwrap()
                .copyleft_infected_parent
        );
        assert_eq!(
            dg.graph.node_weight(mid_idx).unwrap().license_status,
            LicenseStatus::Conditional
        );

        // Now add a SHA-256 pinned clarification and confirm conflict clears; then change hash and confirm re-trigger!
        let mut approvals = HashMap::new();
        approvals.insert(
            (
                "pkg:cargo/gpl-leaf@1.0.0".to_string(),
                "license".to_string(),
            ),
            (leaf_pin, "MIT".to_string()),
        );
        dg.graph.node_weight_mut(mid_idx).unwrap().declared_license = Some("MIT".into());
        evaluate_graph_licenses(
            &mut dg,
            DistributionProfile::ProprietaryStatic,
            None,
            &approvals,
        );
        assert_eq!(
            dg.graph.node_weight(leaf_idx).unwrap().license_status,
            LicenseStatus::Clear
        );

        // Simulate upstream checksum change -> invalidates approval!
        dg.graph.node_weight_mut(leaf_idx).unwrap().integrity_hash = Some("checksum-v2".into());
        dg.graph.node_weight_mut(leaf_idx).unwrap().declared_license = Some("GPL-3.0-only".into());
        evaluate_graph_licenses(
            &mut dg,
            DistributionProfile::ProprietaryStatic,
            None,
            &approvals,
        );
        assert_eq!(
            dg.graph.node_weight(leaf_idx).unwrap().license_status,
            LicenseStatus::Conflict
        );
    }
}
