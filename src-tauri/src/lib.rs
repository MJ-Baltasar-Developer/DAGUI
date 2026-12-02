use auditor_core::{
    AlternativeRecommendation, AuditLens, ChainNodeRef, DependencyGraph, DiscoveredLockfile,
    DistributionProfile, GraphSummary, HealthStatus, LeakageSignal, LicenseStatus,
    MaintenanceHealth, NodeInspectorDetails, ProjectAuditSummary, RateLimitInfo, ReachabilityTier,
    VulnerabilityFinding, encode_binary_frame_for_lens,
};
use auditor_db::{DbPool, SnapshotPackageEntry};
use auditor_engines::{compute_node_pin_sha256, probe_environment_versions};
use auditor_layout::{
    LeidenClustering, apply_clusters_to_graph, build_clustered_view, compute_barnes_hut_layout,
    compute_leiden_clusters,
};
use auditor_usage::{UsageReport, normalize_pkg_lookup};
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use specta_typescript::Typescript;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tauri_specta::{Builder, ErrorHandlingMode, collect_commands};

pub struct LoadedGraph {
    pub source_label: String,
    pub ecosystem: String,
    pub project_dir: Option<PathBuf>,
    pub polyglot_lockfiles: Vec<DiscoveredLockfile>,
    pub full_graph: DependencyGraph,
    pub full_positions: Vec<[f32; 3]>,
    pub clustering: LeidenClustering,
    pub expanded_clusters: HashSet<u32>,
    pub clustered_mode: bool,
    pub active_lens: AuditLens,
    pub active_profile: DistributionProfile,
    pub only_risky: bool,
    pub audited: bool,
    pub view_graph: DependencyGraph,
    pub super_members: HashMap<u32, Vec<String>>,
    pub vulns_by_purl: HashMap<String, Vec<VulnerabilityFinding>>,
    pub leakage_by_purl: HashMap<String, Vec<LeakageSignal>>,
    pub health_by_purl: HashMap<String, MaintenanceHealth>,
    pub recommendations_by_purl: HashMap<String, Vec<AlternativeRecommendation>>,
    pub usage_report: UsageReport,
    pub usage_scanned: bool,
    pub github_url: Option<String>,
    pub rate_limit: Option<RateLimitInfo>,
    pub parse_ms: f64,
    pub layout_ms: f64,
}

#[derive(Clone, Default)]
pub struct ActiveGraphState(pub Arc<RwLock<Option<LoadedGraph>>>);

impl LoadedGraph {
    pub fn build_frame_and_summary(&mut self) -> (GraphSummary, Vec<u8>) {
        let should_cluster = self.clustered_mode && self.full_graph.graph.node_count() > 300;
        let (view_graph, view_positions, super_members) = if should_cluster {
            build_clustered_view(
                &self.full_graph,
                &self.full_positions,
                &self.clustering,
                &self.expanded_clusters,
            )
        } else {
            (
                self.full_graph.clone(),
                self.full_positions.clone(),
                HashMap::new(),
            )
        };

        let bytes = encode_binary_frame_for_lens(
            &view_graph,
            &view_positions,
            self.active_lens,
            self.only_risky,
        );
        let (direct_count, transitive_count) = self.full_graph.direct_and_transitive_counts();

        let mut vuln_count = 0u32;
        let mut threat_count = 0u32;
        let mut license_conflict_count = 0u32;
        for w in self.full_graph.graph.node_weights() {
            if w.depth == 0 {
                continue;
            }
            vuln_count += w.vuln_count as u32;
            if !w.leakage_approved {
                threat_count += w.threat_count as u32;
            }
            if w.license_status == LicenseStatus::Conflict {
                license_conflict_count += 1;
            }
        }

        let summary = GraphSummary {
            source_label: self.source_label.clone(),
            ecosystem: self.ecosystem.clone(),
            node_count: view_graph.graph.node_count() as u32,
            edge_count: view_graph.graph.edge_count() as u32,
            total_full_nodes: self.full_graph.graph.node_count() as u32,
            direct_count,
            transitive_count,
            cluster_count: self.clustering.members_by_community.len() as u32,
            is_clustered: should_cluster,
            active_lens: self.active_lens,
            only_risky: self.only_risky,
            byte_length: bytes.len() as u32,
            parse_ms: (self.parse_ms * 100.0).round() / 100.0,
            layout_ms: (self.layout_ms * 100.0).round() / 100.0,
            usage_scanned: self.usage_scanned,
            audited: self.audited,
            active_direct_count: self.usage_report.active_direct_count,
            unused_bloat_count: self.usage_report.unused_bloat_count,
            phantom_count: self.usage_report.phantom_packages.len() as u32,
            vuln_count,
            threat_count,
            license_conflict_count,
            can_deep_scan_github: self.github_url.is_some() && !self.usage_scanned,
            rate_limit: self.rate_limit.clone(),
        };

        self.view_graph = view_graph;
        self.super_members = super_members;

        (summary, bytes)
    }

    pub fn compute_audit_summary(&self, db: &DbPool) -> ProjectAuditSummary {
        let mut git_or_tarball_count = 0u32;
        let mut install_script_count = 0u32;
        let mut total_vuln_count = 0u32;
        let mut reachable_tier_c_vulns = 0u32;
        let mut kev_vuln_count = 0u32;
        let mut threat_alert_count = 0u32;
        let mut capability_pkg_count = 0u32;
        let mut license_clear_count = 0u32;
        let mut license_conditional_count = 0u32;
        let mut license_conflict_count = 0u32;
        let mut license_unknown_count = 0u32;
        let mut health_healthy_count = 0u32;
        let mut health_aging_count = 0u32;
        let mut health_at_risk_count = 0u32;
        let mut health_unknown_count = 0u32;

        for w in self.full_graph.graph.node_weights() {
            if w.depth == 0 {
                continue;
            }
            if w.is_git_or_tarball {
                git_or_tarball_count += 1;
            }
            if w.has_install_script {
                install_script_count += 1;
            }
            total_vuln_count += w.vuln_count as u32;
            if let Some(vlist) = self.vulns_by_purl.get(&w.purl) {
                for vf in vlist {
                    if vf.reachability == ReachabilityTier::TierCActiveCallSite {
                        reachable_tier_c_vulns += 1;
                    }
                    if vf.in_kev {
                        kev_vuln_count += 1;
                    }
                }
            }
            if !w.leakage_approved && w.threat_count > 0 {
                threat_alert_count += w.threat_count as u32;
            }
            if w.capability_count > 0 {
                capability_pkg_count += 1;
            }
            match w.license_status {
                LicenseStatus::Clear => license_clear_count += 1,
                LicenseStatus::Conditional => license_conditional_count += 1,
                LicenseStatus::Conflict => license_conflict_count += 1,
                LicenseStatus::Unknown => license_unknown_count += 1,
            }
            match w.health_status {
                HealthStatus::Healthy => health_healthy_count += 1,
                HealthStatus::Aging => health_aging_count += 1,
                HealthStatus::AtRisk => health_at_risk_count += 1,
                HealthStatus::Unknown => health_unknown_count += 1,
            }
        }

        let lockfile_pinned = !self.source_label.ends_with("pyproject.toml")
            && !self.source_label.ends_with("requirements.txt");

        ProjectAuditSummary {
            audited: self.audited,
            active_profile: self.active_profile,
            active_lens: self.active_lens,
            only_risky: self.only_risky,
            lockfile_pinned,
            git_or_tarball_count,
            install_script_count,
            total_vuln_count,
            reachable_tier_c_vulns,
            kev_vuln_count,
            threat_alert_count,
            capability_pkg_count,
            license_clear_count,
            license_conditional_count,
            license_conflict_count,
            license_unknown_count,
            health_healthy_count,
            health_aging_count,
            health_at_risk_count,
            health_unknown_count,
            osv_cached_advisories: db.osv_mirror_count(None).unwrap_or(0),
            polyglot_lockfiles: self.polyglot_lockfiles.clone(),
            environment: probe_environment_versions(),
        }
    }

    pub fn node_details(&self, node_index: u32) -> Result<NodeInspectorDetails, String> {
        let idx = NodeIndex::new(node_index as usize);
        let node = self
            .view_graph
            .graph
            .node_weight(idx)
            .ok_or_else(|| format!("Node index {node_index} out of range"))?;

        let ancestor_indices = self.view_graph.shortest_ancestor_chain(idx);
        let ancestor_chain: Vec<ChainNodeRef> = ancestor_indices
            .iter()
            .filter_map(|&n_idx| {
                self.view_graph
                    .graph
                    .node_weight(n_idx)
                    .map(|w| ChainNodeRef {
                        index: n_idx.index() as u32,
                        name: w.name.clone(),
                        version: w.version.clone(),
                    })
            })
            .collect();
        let ancestor_node_indices: Vec<u32> =
            ancestor_indices.iter().map(|i| i.index() as u32).collect();

        let downstream_node_indices: Vec<u32> = self
            .view_graph
            .downstream_nodes(idx, 1500)
            .into_iter()
            .map(|i| i.index() as u32)
            .collect();

        let direct_dependencies: Vec<ChainNodeRef> = self
            .view_graph
            .graph
            .neighbors_directed(idx, Direction::Outgoing)
            .take(40)
            .filter_map(|n_idx| {
                self.view_graph
                    .graph
                    .node_weight(n_idx)
                    .map(|w| ChainNodeRef {
                        index: n_idx.index() as u32,
                        name: w.name.clone(),
                        version: w.version.clone(),
                    })
            })
            .collect();

        let direct_dependents: Vec<ChainNodeRef> = self
            .view_graph
            .graph
            .neighbors_directed(idx, Direction::Incoming)
            .take(40)
            .filter_map(|n_idx| {
                self.view_graph
                    .graph
                    .node_weight(n_idx)
                    .map(|w| ChainNodeRef {
                        index: n_idx.index() as u32,
                        name: w.name.clone(),
                        version: w.version.clone(),
                    })
            })
            .collect();

        let lookup = normalize_pkg_lookup(&node.ecosystem, &node.name);
        let usage = self.usage_report.by_package.get(&lookup);
        let cluster_sample_members = self
            .super_members
            .get(&node_index)
            .cloned()
            .unwrap_or_default();

        let vulnerabilities = self
            .vulns_by_purl
            .get(&node.purl)
            .cloned()
            .unwrap_or_default();
        let leakage_signals = self
            .leakage_by_purl
            .get(&node.purl)
            .cloned()
            .unwrap_or_default();
        let maintenance_health = self.health_by_purl.get(&node.purl).cloned();
        let recommendations = self
            .recommendations_by_purl
            .get(&node.purl)
            .cloned()
            .unwrap_or_else(|| {
                auditor_engines::recommend::curated_alternatives_for_node(
                    &node.ecosystem,
                    &node.name,
                )
            });

        Ok(NodeInspectorDetails {
            index: node_index,
            purl: node.purl.clone(),
            name: node.name.clone(),
            version: node.version.clone(),
            ecosystem: node.ecosystem.clone(),
            depth: node.depth,
            is_direct: node.is_direct,
            risk_tier: node.risk_tier,
            cluster_id: node.cluster_id,
            is_super_node: node.is_super_node,
            member_count: node.member_count,
            cluster_sample_members,
            usage_status: node.usage_status,
            summary: node.summary.clone(),
            imported_symbols: usage
                .map(|u| u.imported_symbols.clone())
                .unwrap_or_default(),
            call_sites: usage.map(|u| u.call_sites.clone()).unwrap_or_default(),
            ancestor_chain,
            ancestor_node_indices,
            downstream_node_indices,
            direct_dependencies,
            direct_dependents,
            pin_sha256: compute_node_pin_sha256(node),
            has_install_script: node.has_install_script,
            is_git_or_tarball: node.is_git_or_tarball,
            is_deprecated: node.is_deprecated,
            vulnerabilities,
            leakage_signals,
            leakage_approved: node.leakage_approved,
            declared_license: node.declared_license.clone(),
            license_status: node.license_status,
            license_reason: node.license_reason.clone(),
            license_clarified: node.license_clarified,
            maintenance_health,
            recommendations,
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_loaded_graph(
    source_label: String,
    ecosystem: String,
    project_dir: Option<PathBuf>,
    polyglot_lockfiles: Vec<DiscoveredLockfile>,
    mut full_graph: DependencyGraph,
    usage_report: UsageReport,
    usage_scanned: bool,
    github_url: Option<String>,
    rate_limit: Option<RateLimitInfo>,
    clustered_mode: bool,
    parse_ms: f64,
    db: &DbPool,
) -> (LoadedGraph, GraphSummary, Vec<u8>) {
    // Run instant offline local YARA-X + SPDX pass on initial load so local capabilities/licenses populate immediately
    let approvals = db.load_all_approvals().unwrap_or_default();
    let leakage_idx_map = auditor_engines::leakage::scan_behavioral_leakage(
        &mut full_graph,
        project_dir.as_deref(),
        &approvals,
    );
    auditor_engines::license::evaluate_graph_licenses(
        &mut full_graph,
        DistributionProfile::ProprietaryStatic,
        project_dir.as_deref(),
        &approvals,
    );

    let mut leakage_by_purl = HashMap::new();
    for (idx_u32, sigs) in leakage_idx_map {
        if let Some(w) = full_graph
            .graph
            .node_weight(NodeIndex::new(idx_u32 as usize))
        {
            leakage_by_purl.insert(w.purl.clone(), sigs);
        }
    }

    let mut recommendations_by_purl = HashMap::new();
    for w in full_graph.graph.node_weights() {
        if w.depth == 0 {
            continue;
        }
        let recs = auditor_engines::recommend::curated_alternatives_for_node(&w.ecosystem, &w.name);
        if !recs.is_empty() {
            recommendations_by_purl.insert(w.purl.clone(), recs);
        }
    }

    let layout_start = Instant::now();
    let clustering = compute_leiden_clusters(&full_graph);
    apply_clusters_to_graph(&mut full_graph, &clustering);
    let full_positions = compute_barnes_hut_layout(&full_graph);
    let layout_ms = layout_start.elapsed().as_secs_f64() * 1000.0;

    let mut loaded = LoadedGraph {
        source_label,
        ecosystem,
        project_dir,
        polyglot_lockfiles,
        view_graph: DependencyGraph::new(),
        full_graph,
        full_positions,
        clustering,
        expanded_clusters: HashSet::new(),
        clustered_mode,
        active_lens: AuditLens::Usage,
        active_profile: DistributionProfile::ProprietaryStatic,
        only_risky: false,
        audited: false,
        super_members: HashMap::new(),
        vulns_by_purl: HashMap::new(),
        leakage_by_purl,
        health_by_purl: HashMap::new(),
        recommendations_by_purl,
        usage_report,
        usage_scanned,
        github_url,
        rate_limit,
        parse_ms,
        layout_ms,
    };

    let (summary, bytes) = loaded.build_frame_and_summary();
    save_snapshot_for_loaded(&loaded, db);
    (loaded, summary, bytes)
}

pub fn save_snapshot_for_loaded(loaded: &LoadedGraph, db: &DbPool) {
    if loaded.ecosystem == "synthetic" {
        return;
    }
    let packages: Vec<SnapshotPackageEntry> = loaded
        .full_graph
        .graph
        .node_weights()
        .filter(|w| w.depth > 0)
        .map(|w| SnapshotPackageEntry {
            purl: w.purl.clone(),
            name: w.name.clone(),
            version: w.version.clone(),
            ecosystem: w.ecosystem.clone(),
        })
        .collect();
    let vuln_count: u32 = loaded
        .full_graph
        .graph
        .node_weights()
        .filter(|w| w.depth > 0)
        .map(|w| w.vuln_count as u32)
        .sum();
    let _ = db.save_scan_snapshot(
        &loaded.source_label,
        &loaded.ecosystem,
        loaded.full_graph.graph.node_count() as u32,
        loaded.full_graph.graph.edge_count() as u32,
        vuln_count,
        &packages,
    );
}

/// Lane 1: Typed JSON-RPC control commands exported via `tauri-specta`.
pub mod rpc_commands {
    use crate::ActiveGraphState;
    use auditor_core::{
        AlternativeRecommendation, AuditLens, DistributionProfile, GraphDiffReport,
        NodeInspectorDetails, NodePickItem, ProjectAuditSummary, RateLimitInfo, ScanSnapshotMeta,
        VersionChangeItem,
    };
    use auditor_db::{DbPool, KeyringStore, PingResponse};
    use auditor_engines::{compute_node_pin_sha256, probe_environment_versions};
    use petgraph::graph::NodeIndex;
    use std::collections::HashMap;

    #[tauri::command]
    #[specta::specta]
    pub async fn ping(state: tauri::State<'_, DbPool>) -> Result<PingResponse, String> {
        let pool = state.inner().clone();
        tokio::task::spawn_blocking(move || pool.health_check())
            .await
            .map_err(|e| format!("Background SQLite task failed: {e}"))?
    }

    #[tauri::command]
    #[specta::specta]
    pub async fn store_github_token(token: String) -> Result<(), String> {
        tokio::task::spawn_blocking(move || KeyringStore::store_github_token(&token))
            .await
            .map_err(|e| format!("Keyring task failed: {e}"))?
    }

    #[tauri::command]
    #[specta::specta]
    pub async fn has_github_token() -> Result<bool, String> {
        tokio::task::spawn_blocking(KeyringStore::has_github_token)
            .await
            .map_err(|e| format!("Keyring task failed: {e}"))?
    }

    #[tauri::command]
    #[specta::specta]
    pub async fn clear_github_token() -> Result<(), String> {
        tokio::task::spawn_blocking(KeyringStore::clear_github_token)
            .await
            .map_err(|e| format!("Keyring task failed: {e}"))?
    }

    #[tauri::command]
    #[specta::specta]
    pub async fn get_node_index_list(
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<Vec<NodePickItem>, String> {
        let state = graph_state.inner().clone();
        tokio::task::spawn_blocking(move || {
            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            Ok(guard
                .as_ref()
                .map(|g| g.view_graph.pick_items(g.active_lens))
                .unwrap_or_default())
        })
        .await
        .map_err(|e| format!("Node index list task failed: {e}"))?
    }

    #[tauri::command]
    #[specta::specta]
    pub async fn get_node_details(
        node_index: u32,
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<NodeInspectorDetails, String> {
        let state = graph_state.inner().clone();
        tokio::task::spawn_blocking(move || {
            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            let loaded = guard
                .as_ref()
                .ok_or_else(|| "No dependency graph is currently loaded".to_string())?;
            loaded.node_details(node_index)
        })
        .await
        .map_err(|e| format!("Node details task failed: {e}"))?
    }

    #[tauri::command]
    #[specta::specta]
    pub async fn get_graph_rate_limit(
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<Option<RateLimitInfo>, String> {
        let guard = graph_state
            .0
            .read()
            .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
        Ok(guard.as_ref().and_then(|g| g.rate_limit.clone()))
    }

    /// Returns the Project Audit Summary for the Mission Audit Brief panel (including when idle).
    #[tauri::command]
    #[specta::specta]
    pub async fn get_project_audit_summary(
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<ProjectAuditSummary, String> {
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();
        tokio::task::spawn_blocking(move || {
            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            if let Some(loaded) = guard.as_ref() {
                Ok(loaded.compute_audit_summary(&pool))
            } else {
                Ok(ProjectAuditSummary {
                    audited: false,
                    active_profile: DistributionProfile::ProprietaryStatic,
                    active_lens: AuditLens::Usage,
                    only_risky: false,
                    lockfile_pinned: true,
                    git_or_tarball_count: 0,
                    install_script_count: 0,
                    total_vuln_count: 0,
                    reachable_tier_c_vulns: 0,
                    kev_vuln_count: 0,
                    threat_alert_count: 0,
                    capability_pkg_count: 0,
                    license_clear_count: 0,
                    license_conditional_count: 0,
                    license_conflict_count: 0,
                    license_unknown_count: 0,
                    health_healthy_count: 0,
                    health_aging_count: 0,
                    health_at_risk_count: 0,
                    health_unknown_count: 0,
                    osv_cached_advisories: pool.osv_mirror_count(None).unwrap_or(0),
                    polyglot_lockfiles: Vec::new(),
                    environment: probe_environment_versions(),
                })
            }
        })
        .await
        .map_err(|e| format!("Audit summary task failed: {e}"))?
    }

    /// Saves a SHA-256 hash-pinned approval (`approval_kind`: `"leakage"` or `"license"`).
    #[tauri::command]
    #[specta::specta]
    pub async fn approve_package_finding(
        purl: String,
        approval_kind: String,
        note: String,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<(), String> {
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            let loaded = guard
                .as_mut()
                .ok_or_else(|| "No dependency graph is currently loaded".to_string())?;

            let Some(&idx) = loaded.full_graph.index_by_purl.get(&purl) else {
                return Err(format!("Package '{purl}' not found in active graph"));
            };
            let pin = {
                let w = loaded
                    .full_graph
                    .graph
                    .node_weight(idx)
                    .ok_or_else(|| "Missing node weight".to_string())?;
                compute_node_pin_sha256(w)
            };

            pool.upsert_hash_approval(&purl, &approval_kind, &pin, &note)?;

            // Re-evaluate local leakage & license statuses immediately against updated approvals
            let approvals = pool.load_all_approvals()?;
            let proj_dir = loaded.project_dir.clone();
            let profile = loaded.active_profile;
            auditor_engines::leakage::scan_behavioral_leakage(
                &mut loaded.full_graph,
                proj_dir.as_deref(),
                &approvals,
            );
            auditor_engines::license::evaluate_graph_licenses(
                &mut loaded.full_graph,
                profile,
                proj_dir.as_deref(),
                &approvals,
            );
            let _ = loaded.build_frame_and_summary();
            Ok(())
        })
        .await
        .map_err(|e| format!("Approval task failed: {e}"))?
    }

    /// Downloads & indexes an ecosystem's `all.zip` OSV database into SQLite WAL for air-gapped offline audits.
    #[tauri::command]
    #[specta::specta]
    pub async fn sync_offline_osv_db(
        ecosystem: String,
        db: tauri::State<'_, DbPool>,
    ) -> Result<u32, String> {
        let pool = db.inner().clone();
        auditor_engines::osv::sync_osv_offline_ecosystem(&ecosystem, &pool).await
    }

    /// Session 4 (Engine 4): Combines instant Tier 1 curated manifests + live Tier 2 `ecosyste.ms`
    /// anti-slopsquatting peer discovery for a selected node.
    #[tauri::command]
    #[specta::specta]
    pub async fn discover_node_alternatives(
        node_index: u32,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<Vec<AlternativeRecommendation>, String> {
        let (purl, ecosystem, name, summary_hint) = {
            let guard = graph_state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            let loaded = guard
                .as_ref()
                .ok_or_else(|| "No dependency graph is currently loaded".to_string())?;
            let node = loaded
                .view_graph
                .graph
                .node_weight(NodeIndex::new(node_index as usize))
                .ok_or_else(|| format!("Node index {node_index} out of range"))?;
            (
                node.purl.clone(),
                node.ecosystem.clone(),
                node.name.clone(),
                node.summary.clone(),
            )
        };

        let pool = db.inner().clone();
        let recs = auditor_engines::recommend::discover_verified_peers(
            &ecosystem,
            &name,
            summary_hint.as_deref(),
            &pool,
        )
        .await?;

        if let Ok(mut guard) = graph_state.0.write()
            && let Some(loaded) = guard.as_mut()
        {
            loaded.recommendations_by_purl.insert(purl, recs.clone());
        }

        Ok(recs)
    }

    /// Session 4: Lists recent historical SQLite scan snapshots for Graph Diffing.
    #[tauri::command]
    #[specta::specta]
    pub async fn list_scan_snapshots(
        db: tauri::State<'_, DbPool>,
    ) -> Result<Vec<ScanSnapshotMeta>, String> {
        let pool = db.inner().clone();
        tokio::task::spawn_blocking(move || {
            let rows = pool.list_scan_snapshots(25)?;
            Ok(rows
                .into_iter()
                .map(|r| ScanSnapshotMeta {
                    id: r.id,
                    source_label: r.source_label,
                    ecosystem: r.ecosystem,
                    node_count: r.node_count,
                    edge_count: r.edge_count,
                    vuln_count: r.vuln_count,
                    created_at: r.created_at,
                })
                .collect())
        })
        .await
        .map_err(|e| format!("List snapshots task failed: {e}"))?
    }

    /// Session 4: Compares the currently loaded graph against a historical SQLite scan snapshot.
    #[tauri::command]
    #[specta::specta]
    pub async fn diff_against_snapshot(
        snapshot_id: String,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<GraphDiffReport, String> {
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();
        tokio::task::spawn_blocking(move || {
            let Some((meta, baseline_pkgs)) = pool.load_scan_snapshot(&snapshot_id)? else {
                return Err(format!("Snapshot '{snapshot_id}' not found"));
            };

            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            let loaded = guard
                .as_ref()
                .ok_or_else(|| "Load a project before comparing snapshots".to_string())?;

            let mut old_by_key: HashMap<(String, String), String> = HashMap::new();
            for p in baseline_pkgs {
                old_by_key.insert((p.ecosystem.to_lowercase(), p.name.clone()), p.version);
            }

            let mut new_by_key: HashMap<(String, String), String> = HashMap::new();
            let mut curr_vulns = 0i32;
            for w in loaded.full_graph.graph.node_weights() {
                if w.depth == 0 {
                    continue;
                }
                curr_vulns += w.vuln_count as i32;
                new_by_key.insert(
                    (w.ecosystem.to_lowercase(), w.name.clone()),
                    w.version.clone(),
                );
            }

            let mut added_packages = Vec::new();
            let mut removed_packages = Vec::new();
            let mut version_changes = Vec::new();

            for ((eco, name), new_ver) in &new_by_key {
                match old_by_key.get(&(eco.clone(), name.clone())) {
                    None => added_packages.push(format!("{name}@{new_ver}")),
                    Some(old_ver) if old_ver != new_ver => {
                        version_changes.push(VersionChangeItem {
                            name: name.clone(),
                            ecosystem: eco.clone(),
                            old_version: old_ver.clone(),
                            new_version: new_ver.clone(),
                        });
                    }
                    _ => {}
                }
            }

            for ((eco, name), old_ver) in &old_by_key {
                if !new_by_key.contains_key(&(eco.clone(), name.clone())) {
                    removed_packages.push(format!("{name}@{old_ver}"));
                }
            }

            added_packages.sort();
            removed_packages.sort();
            version_changes.sort_by(|a, b| a.name.cmp(&b.name));

            Ok(GraphDiffReport {
                baseline_id: meta.id,
                baseline_label: meta.source_label,
                baseline_created_at: meta.created_at,
                added_packages,
                removed_packages,
                version_changes,
                node_delta: loaded.full_graph.graph.node_count() as i32 - meta.node_count as i32,
                edge_delta: loaded.full_graph.graph.edge_count() as i32 - meta.edge_count as i32,
                vuln_delta: curr_vulns - meta.vuln_count as i32,
            })
        })
        .await
        .map_err(|e| format!("Graph diff task failed: {e}"))?
    }

    /// Session 4: Writes a spec-compliant CycloneDX 1.6 JSON SBOM (`*.cdx.json`) to `output_path`.
    #[tauri::command]
    #[specta::specta]
    pub async fn export_cyclonedx_sbom(
        output_path: String,
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<u32, String> {
        let state = graph_state.inner().clone();
        tokio::task::spawn_blocking(move || {
            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            let loaded = guard
                .as_ref()
                .ok_or_else(|| "Load a project before exporting an SBOM".to_string())?;

            let (json, count) = auditor_engines::export::generate_cyclonedx_json(
                &loaded.full_graph,
                &loaded.source_label,
            )?;
            std::fs::write(&output_path, json)
                .map_err(|e| format!("Failed to write CycloneDX SBOM to '{output_path}': {e}"))?;
            Ok(count)
        })
        .await
        .map_err(|e| format!("CycloneDX export task failed: {e}"))?
    }

    /// Session 4: Writes a grouped `THIRD_PARTY_LICENSES.txt` attribution bundle to `output_path`.
    #[tauri::command]
    #[specta::specta]
    pub async fn export_third_party_licenses(
        output_path: String,
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<u32, String> {
        let state = graph_state.inner().clone();
        tokio::task::spawn_blocking(move || {
            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            let loaded = guard
                .as_ref()
                .ok_or_else(|| "Load a project before exporting licenses".to_string())?;

            let (txt, count) = auditor_engines::export::generate_third_party_licenses_txt(
                &loaded.full_graph,
                &loaded.source_label,
            );
            std::fs::write(&output_path, txt)
                .map_err(|e| format!("Failed to write licenses bundle to '{output_path}': {e}"))?;
            Ok(count)
        })
        .await
        .map_err(|e| format!("License export task failed: {e}"))?
    }
}

/// Lane 2: High-throughput binary streaming commands using `tauri::ipc::Channel<InvokeResponseBody>`.
pub mod stream_commands {
    use crate::{ActiveGraphState, prepare_loaded_graph};
    use auditor_core::{
        AuditLens, DistributionProfile, GraphSummary, ProjectAuditSummary, generate_synthetic_graph,
    };
    use auditor_db::DbPool;
    use auditor_ingest::github::{github_fast_audit, shallow_clone_repo};
    use auditor_ingest::{discover_project_lockfiles, parse_lockfile_auto};
    use auditor_usage::{UsageReport, scan_and_attach_usage};
    use petgraph::graph::NodeIndex;
    use std::path::PathBuf;
    use std::time::Instant;
    use tauri::ipc::{Channel, InvokeResponseBody};

    #[tauri::command]
    pub async fn stream_synthetic_graph(
        node_count: u32,
        clustered: Option<bool>,
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<GraphSummary, String> {
        let clamped = node_count.clamp(10, 50_000);
        let use_clustered = clustered.unwrap_or(true);
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();

        let (summary, frame_bytes) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let start = Instant::now();
            let dg = generate_synthetic_graph(clamped);
            let parse_ms = start.elapsed().as_secs_f64() * 1000.0;

            let (loaded, summary, bytes) = prepare_loaded_graph(
                format!("Synthetic Stress Graph ({clamped} nodes)"),
                "synthetic".to_string(),
                None,
                Vec::new(),
                dg,
                UsageReport::default(),
                false,
                None,
                None,
                use_clustered,
                parse_ms,
                &pool,
            );

            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            *guard = Some(loaded);
            Ok((summary, bytes))
        })
        .await
        .map_err(|e| format!("Synthetic graph task failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream binary graph frame: {e}"))?;

        Ok(summary)
    }

    #[tauri::command]
    pub async fn parse_and_stream_lockfile(
        path: String,
        clustered: Option<bool>,
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<GraphSummary, String> {
        let target = PathBuf::from(path);
        let use_clustered = clustered.unwrap_or(true);
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();

        let (summary, frame_bytes) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let start = Instant::now();
            let (ecosystem, source_label, project_dir, mut dg) = parse_lockfile_auto(&target)?;
            let polyglot = discover_project_lockfiles(&project_dir);
            let usage_report = scan_and_attach_usage(&project_dir, &mut dg);
            let parse_ms = start.elapsed().as_secs_f64() * 1000.0;

            let (loaded, summary, bytes) = prepare_loaded_graph(
                source_label,
                ecosystem,
                Some(project_dir),
                polyglot,
                dg,
                usage_report,
                true,
                None,
                None,
                use_clustered,
                parse_ms,
                &pool,
            );

            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            *guard = Some(loaded);
            Ok((summary, bytes))
        })
        .await
        .map_err(|e| format!("Lockfile parse task failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream binary lockfile frame: {e}"))?;

        Ok(summary)
    }

    #[tauri::command]
    pub async fn stream_github_repo(
        repo_url: String,
        clustered: Option<bool>,
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<GraphSummary, String> {
        let use_clustered = clustered.unwrap_or(true);
        let start = Instant::now();
        let audit = github_fast_audit(&repo_url).await?;
        let parse_ms = start.elapsed().as_secs_f64() * 1000.0;

        let state = graph_state.inner().clone();
        let pool = db.inner().clone();
        let (summary, frame_bytes) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let label = format!(
                "{}/{} ({})",
                audit.repo.owner, audit.repo.repo, audit.lockfile_path
            );
            let canonical = audit.repo.canonical_url();

            let (loaded, summary, bytes) = prepare_loaded_graph(
                label,
                audit.ecosystem,
                None,
                Vec::new(),
                audit.graph,
                UsageReport::default(),
                false,
                Some(canonical),
                audit.rate_limit,
                use_clustered,
                parse_ms,
                &pool,
            );

            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            *guard = Some(loaded);
            Ok((summary, bytes))
        })
        .await
        .map_err(|e| format!("GitHub layout task failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream GitHub binary frame: {e}"))?;

        Ok(summary)
    }

    #[tauri::command]
    pub async fn run_github_deep_usage(
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<GraphSummary, String> {
        let state = graph_state.inner().clone();
        let (summary, frame_bytes) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let repo_url = {
                let guard = state
                    .0
                    .read()
                    .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
                guard
                    .as_ref()
                    .and_then(|g| g.github_url.clone())
                    .ok_or_else(|| "No GitHub repository is currently loaded".to_string())?
            };

            let clone_dir = shallow_clone_repo(&repo_url)?;

            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            let loaded = guard
                .as_mut()
                .ok_or_else(|| "Active graph cleared during deep scan".to_string())?;

            let usage = scan_and_attach_usage(&clone_dir, &mut loaded.full_graph);
            let _ = std::fs::remove_dir_all(&clone_dir);

            loaded.usage_report = usage;
            loaded.usage_scanned = true;
            let (summary, bytes) = loaded.build_frame_and_summary();
            Ok((summary, bytes))
        })
        .await
        .map_err(|e| format!("GitHub deep usage task failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream deep usage frame: {e}"))?;

        Ok(summary)
    }

    #[tauri::command]
    pub async fn toggle_cluster_view(
        clustered: bool,
        expand_cluster_id: Option<u32>,
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
    ) -> Result<GraphSummary, String> {
        let state = graph_state.inner().clone();
        let (summary, frame_bytes) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            let loaded = guard
                .as_mut()
                .ok_or_else(|| "No dependency graph is currently loaded".to_string())?;

            loaded.clustered_mode = clustered;
            if let Some(cid) = expand_cluster_id {
                if !loaded.expanded_clusters.remove(&cid) {
                    loaded.expanded_clusters.insert(cid);
                }
            } else if !clustered {
                loaded.expanded_clusters.clear();
            }

            Ok(loaded.build_frame_and_summary())
        })
        .await
        .map_err(|e| format!("Cluster view task failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream cluster view frame: {e}"))?;

        Ok(summary)
    }

    /// Runs Engine 1A (OSV + KEV/EPSS + Reachability), Engine 1B (YARA-X + deps.dev),
    /// and Engine 2 (SPDX + OSADL compatibility) and streams updated sphere colors!
    #[tauri::command]
    pub async fn run_full_audit(
        profile: DistributionProfile,
        offline_only: bool,
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<ProjectAuditSummary, String> {
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();

        let (mut dg_clone, proj_dir) = {
            let guard = state
                .0
                .read()
                .map_err(|_| "ActiveGraphState read lock poisoned".to_string())?;
            let loaded = guard
                .as_ref()
                .ok_or_else(|| "Load a project or lockfile before running an audit".to_string())?;
            (loaded.full_graph.clone(), loaded.project_dir.clone())
        };

        let output = auditor_engines::run_audit_pipeline(
            &mut dg_clone,
            &pool,
            profile,
            proj_dir.as_deref(),
            offline_only,
        )
        .await?;

        let (audit_summary, frame_bytes) =
            tokio::task::spawn_blocking(move || -> Result<_, String> {
                let mut guard = state
                    .0
                    .write()
                    .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
                let loaded = guard
                    .as_mut()
                    .ok_or_else(|| "Active graph cleared during audit".to_string())?;

                let mut vulns_by_purl = std::collections::HashMap::new();
                for (idx_u32, list) in output.vulns_by_node {
                    if let Some(w) = dg_clone.graph.node_weight(NodeIndex::new(idx_u32 as usize)) {
                        vulns_by_purl.insert(w.purl.clone(), list);
                    }
                }
                let mut leakage_by_purl = std::collections::HashMap::new();
                for (idx_u32, list) in output.leakage_by_node {
                    if let Some(w) = dg_clone.graph.node_weight(NodeIndex::new(idx_u32 as usize)) {
                        leakage_by_purl.insert(w.purl.clone(), list);
                    }
                }
                let mut health_by_purl = std::collections::HashMap::new();
                for (idx_u32, health) in output.health_by_node {
                    if let Some(w) = dg_clone.graph.node_weight(NodeIndex::new(idx_u32 as usize)) {
                        health_by_purl.insert(w.purl.clone(), health);
                    }
                }

                loaded.full_graph = dg_clone;
                loaded.vulns_by_purl = vulns_by_purl;
                loaded.leakage_by_purl = leakage_by_purl;
                loaded.health_by_purl = health_by_purl;
                loaded.active_profile = profile;
                loaded.audited = true;
                if loaded.active_lens == AuditLens::Usage {
                    loaded.active_lens = AuditLens::Security;
                }

                let (_, bytes) = loaded.build_frame_and_summary();
                crate::save_snapshot_for_loaded(loaded, &pool);
                let audit_sum = loaded.compute_audit_summary(&pool);
                Ok((audit_sum, bytes))
            })
            .await
            .map_err(|e| format!("Audit state update failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream post-audit binary frame: {e}"))?;

        Ok(audit_summary)
    }

    /// Switches the active `AuditLens`, `only_risky` filter, or `DistributionProfile` in milliseconds.
    #[tauri::command]
    pub async fn set_audit_lens(
        lens: AuditLens,
        only_risky: bool,
        profile: DistributionProfile,
        on_frame: Channel<InvokeResponseBody>,
        graph_state: tauri::State<'_, ActiveGraphState>,
        db: tauri::State<'_, DbPool>,
    ) -> Result<GraphSummary, String> {
        let state = graph_state.inner().clone();
        let pool = db.inner().clone();

        let (summary, frame_bytes) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let mut guard = state
                .0
                .write()
                .map_err(|_| "ActiveGraphState write lock poisoned".to_string())?;
            let loaded = guard
                .as_mut()
                .ok_or_else(|| "No dependency graph is currently loaded".to_string())?;

            if loaded.active_profile != profile {
                let approvals = pool.load_all_approvals().unwrap_or_default();
                let proj_dir = loaded.project_dir.clone();
                auditor_engines::license::evaluate_graph_licenses(
                    &mut loaded.full_graph,
                    profile,
                    proj_dir.as_deref(),
                    &approvals,
                );
                loaded.active_profile = profile;
            }

            loaded.active_lens = lens;
            loaded.only_risky = only_risky;

            Ok(loaded.build_frame_and_summary())
        })
        .await
        .map_err(|e| format!("Set audit lens task failed: {e}"))??;

        on_frame
            .send(InvokeResponseBody::Raw(frame_bytes))
            .map_err(|e| format!("Failed to stream lens update frame: {e}"))?;

        Ok(summary)
    }
}

/// Builds the typed `tauri-specta` Lane 1 command registry and exports shared types.
pub fn specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new()
        .error_handling(ErrorHandlingMode::Result)
        .typ::<GraphSummary>()
        .typ::<AuditLens>()
        .typ::<DistributionProfile>()
        .commands(collect_commands![
            rpc_commands::ping,
            rpc_commands::store_github_token,
            rpc_commands::has_github_token,
            rpc_commands::clear_github_token,
            rpc_commands::get_node_index_list,
            rpc_commands::get_node_details,
            rpc_commands::get_graph_rate_limit,
            rpc_commands::get_project_audit_summary,
            rpc_commands::approve_package_finding,
            rpc_commands::sync_offline_osv_db,
            rpc_commands::discover_node_alternatives,
            rpc_commands::list_scan_snapshots,
            rpc_commands::diff_against_snapshot,
            rpc_commands::export_cyclonedx_sbom,
            rpc_commands::export_third_party_licenses,
        ])
}

pub fn export_typescript_bindings(builder: &Builder<tauri::Wry>) {
    let bindings_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../src/bindings.ts");
    builder
        .export(Typescript::default(), bindings_path)
        .expect("Failed to export TypeScript bindings");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_typescript_bindings() {
        let builder = specta_builder();
        export_typescript_bindings(&builder);
    }
}
