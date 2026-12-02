use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use specta::Type;
use std::collections::{HashMap, HashSet, VecDeque};
use std::f32::consts::PI;

/// Magic bytes `"DAGU"` in little-endian (`0x44414755`).
pub const GRAPH_FRAME_MAGIC: u32 = 0x4441_4755;
pub const GRAPH_FRAME_VERSION: u32 = 2;
/// `[x, y, z, radius, depth, color_rgb, cluster_id, flags]`
pub const NODE_STRIDE_FLOATS: usize = 8;

/// Bit flags packed into node `flags` float.
pub const NODE_FLAG_SUPER_NODE: u32 = 1 << 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
pub enum UsageStatus {
    ActiveDirect,
    UnusedBloat,
    Phantom,
    TransitiveOnly,
    #[default]
    Unknown,
}

impl UsageStatus {
    pub fn as_flag_bits(self) -> u32 {
        match self {
            UsageStatus::Unknown => 0,
            UsageStatus::ActiveDirect => 1 << 1,
            UsageStatus::UnusedBloat => 2 << 1,
            UsageStatus::Phantom => 3 << 1,
            UsageStatus::TransitiveOnly => 4 << 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
pub enum AuditLens {
    #[default]
    Usage,
    Security,
    Leakage,
    Licenses,
    Health,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
pub enum HealthStatus {
    Healthy,
    Aging,
    AtRisk,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ScorecardCheck {
    pub name: String,
    pub score: f32,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct MaintenanceHealth {
    pub scorecard_overall: Option<f32>,
    pub checks: Vec<ScorecardCheck>,
    pub bus_factor: Option<u32>,
    pub elephant_factor: Option<u32>,
    pub libyear: Option<f32>,
    pub latest_version: Option<String>,
    pub is_archived: bool,
    pub responsiveness_days: Option<f32>,
    pub repo_url: Option<String>,
    pub status: HealthStatus,
    pub status_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct AlternativeRecommendation {
    /// `1` = Curated Manifest (zero-latency), `2` = Live Registry-Verified Peer (`ecosyste.ms`)
    pub tier: u8,
    pub target_name: String,
    pub ecosystem: String,
    pub category: String,
    pub reason: String,
    pub caveat: Option<String>,
    pub age_days: Option<u32>,
    pub dependents_count: Option<u32>,
    pub repo_url: Option<String>,
    pub verified_anti_slopsquat: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ScanSnapshotMeta {
    pub id: String,
    pub source_label: String,
    pub ecosystem: String,
    pub node_count: u32,
    pub edge_count: u32,
    pub vuln_count: u32,
    pub created_at: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct VersionChangeItem {
    pub name: String,
    pub ecosystem: String,
    pub old_version: String,
    pub new_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct GraphDiffReport {
    pub baseline_id: String,
    pub baseline_label: String,
    pub baseline_created_at: u32,
    pub added_packages: Vec<String>,
    pub removed_packages: Vec<String>,
    pub version_changes: Vec<VersionChangeItem>,
    pub node_delta: i32,
    pub edge_delta: i32,
    pub vuln_delta: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
pub enum DistributionProfile {
    #[default]
    ProprietaryStatic,
    ProprietaryDynamic,
    HostedSaaS,
    OpenSourceGpl2,
    OpenSourceGpl3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
pub enum LicenseStatus {
    Clear,
    Conditional,
    Conflict,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
pub enum ReachabilityTier {
    /// Tier C: Production dependency actively imported in AST call-sites
    TierCActiveCallSite,
    /// Tier B: Production transitive / unimported dependency
    TierBTransitiveProd,
    /// Tier A: Dev / test / build-only scope
    TierADevOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct VulnerabilityFinding {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: String,
    pub cvss_score: Option<f32>,
    pub epss_score: Option<f32>,
    pub in_kev: bool,
    pub fixed_version: Option<String>,
    pub reachability: ReachabilityTier,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct LeakageSignal {
    pub rule_id: String,
    pub category: String,
    pub description: String,
    /// `true` = High-Risk Threat Indicator; `false` = Neutral Capability
    pub is_threat: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct CallSite {
    pub file_path: String,
    pub line: u32,
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct DiscoveredLockfile {
    pub ecosystem: String,
    pub file_name: String,
    pub path: String,
    pub node_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct EnvironmentInfo {
    pub rustc: Option<String>,
    pub cargo: Option<String>,
    pub node: Option<String>,
    pub npm: Option<String>,
    pub go: Option<String>,
    pub git: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ProjectAuditSummary {
    pub audited: bool,
    pub active_profile: DistributionProfile,
    pub active_lens: AuditLens,
    pub only_risky: bool,
    pub lockfile_pinned: bool,
    pub git_or_tarball_count: u32,
    pub install_script_count: u32,
    pub total_vuln_count: u32,
    pub reachable_tier_c_vulns: u32,
    pub kev_vuln_count: u32,
    pub threat_alert_count: u32,
    pub capability_pkg_count: u32,
    pub license_clear_count: u32,
    pub license_conditional_count: u32,
    pub license_conflict_count: u32,
    pub license_unknown_count: u32,
    pub health_healthy_count: u32,
    pub health_aging_count: u32,
    pub health_at_risk_count: u32,
    pub health_unknown_count: u32,
    pub osv_cached_advisories: u32,
    pub polyglot_lockfiles: Vec<DiscoveredLockfile>,
    pub environment: EnvironmentInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct DepNode {
    pub purl: String,
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub depth: u32,
    pub is_direct: bool,
    /// 0 = normal, 1 = elevated/warning, 2 = critical
    pub risk_tier: u8,
    pub cluster_id: u32,
    pub usage_status: UsageStatus,
    pub is_super_node: bool,
    pub member_count: u32,

    // Session 3 supply-chain, security, leakage & license fields
    pub integrity_hash: Option<String>,
    pub has_install_script: bool,
    pub is_git_or_tarball: bool,
    pub declared_license: Option<String>,
    pub summary: Option<String>,
    pub is_deprecated: bool,
    pub vuln_count: u16,
    pub max_cvss: f32,
    pub in_kev: bool,
    pub epss_max: f32,
    pub threat_count: u16,
    pub capability_count: u16,
    pub leakage_approved: bool,
    pub license_status: LicenseStatus,
    pub license_reason: Option<String>,
    pub copyleft_infected_parent: bool,
    pub license_clarified: bool,

    // Session 4 maintenance health fields
    pub health_status: HealthStatus,
    pub scorecard_score: Option<f32>,
    pub libyear: Option<f32>,
    pub bus_factor: Option<u32>,
}

impl DepNode {
    pub fn simple(
        purl: String,
        name: String,
        version: String,
        ecosystem: String,
        depth: u32,
        is_direct: bool,
        risk_tier: u8,
    ) -> Self {
        Self {
            purl,
            name,
            version,
            ecosystem,
            depth,
            is_direct,
            risk_tier,
            cluster_id: 0,
            usage_status: UsageStatus::Unknown,
            is_super_node: false,
            member_count: 1,
            integrity_hash: None,
            has_install_script: false,
            is_git_or_tarball: false,
            declared_license: None,
            summary: None,
            is_deprecated: false,
            vuln_count: 0,
            max_cvss: 0.0,
            in_kev: false,
            epss_max: 0.0,
            threat_count: 0,
            capability_count: 0,
            leakage_approved: false,
            license_status: LicenseStatus::Unknown,
            license_reason: None,
            copyleft_infected_parent: false,
            license_clarified: false,
            health_status: HealthStatus::Unknown,
            scorecard_score: None,
            libyear: None,
            bus_factor: None,
        }
    }

    pub fn is_flagged_in_lens(&self, lens: AuditLens) -> bool {
        match lens {
            AuditLens::Usage => matches!(
                self.usage_status,
                UsageStatus::UnusedBloat | UsageStatus::Phantom
            ),
            AuditLens::Security => self.vuln_count > 0 || self.in_kev || self.risk_tier >= 2,
            AuditLens::Leakage => {
                (!self.leakage_approved && self.threat_count > 0)
                    || self.has_install_script
                    || self.is_git_or_tarball
            }
            AuditLens::Licenses => matches!(
                self.license_status,
                LicenseStatus::Conflict | LicenseStatus::Conditional
            ),
            AuditLens::Health => matches!(
                self.health_status,
                HealthStatus::AtRisk | HealthStatus::Aging
            ),
        }
    }

    pub fn is_any_risk(&self) -> bool {
        self.vuln_count > 0
            || (!self.leakage_approved && self.threat_count > 0)
            || self.has_install_script
            || self.is_git_or_tarball
            || self.license_status == LicenseStatus::Conflict
            || self.health_status == HealthStatus::AtRisk
            || self.risk_tier >= 1
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct DepEdge {
    pub scope: String,
    pub version_constraint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct RateLimitInfo {
    pub remaining: u32,
    pub limit: u32,
    pub reset_epoch: u32,
    pub authenticated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct GraphSummary {
    pub source_label: String,
    pub ecosystem: String,
    pub node_count: u32,
    pub edge_count: u32,
    pub total_full_nodes: u32,
    pub direct_count: u32,
    pub transitive_count: u32,
    pub cluster_count: u32,
    pub is_clustered: bool,
    pub active_lens: AuditLens,
    pub only_risky: bool,
    pub byte_length: u32,
    pub parse_ms: f64,
    pub layout_ms: f64,
    pub usage_scanned: bool,
    pub audited: bool,
    pub active_direct_count: u32,
    pub unused_bloat_count: u32,
    pub phantom_count: u32,
    pub vuln_count: u32,
    pub threat_count: u32,
    pub license_conflict_count: u32,
    pub can_deep_scan_github: bool,
    pub rate_limit: Option<RateLimitInfo>,
}

/// Compact node metadata list for hover tooltips, client-side search, and the Audit Matrix view.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct NodePickItem {
    pub index: u32,
    pub purl: String,
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub depth: u32,
    pub cluster_id: u32,
    pub is_super_node: bool,
    pub member_count: u32,
    pub usage_status: UsageStatus,
    pub vuln_count: u16,
    pub in_kev: bool,
    pub epss_max: f32,
    pub has_install_script: bool,
    pub is_git_or_tarball: bool,
    pub threat_count: u16,
    pub capability_count: u16,
    pub declared_license: Option<String>,
    pub license_status: LicenseStatus,
    pub health_status: HealthStatus,
    pub scorecard_score: Option<f32>,
    pub libyear: Option<f32>,
    pub is_flagged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ChainNodeRef {
    pub index: u32,
    pub name: String,
    pub version: String,
}

/// Rich node details returned over Lane 1 (`tauri-specta`) when a user clicks a node.
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct NodeInspectorDetails {
    pub index: u32,
    pub purl: String,
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub depth: u32,
    pub is_direct: bool,
    pub risk_tier: u8,
    pub cluster_id: u32,
    pub is_super_node: bool,
    pub member_count: u32,
    pub cluster_sample_members: Vec<String>,
    pub usage_status: UsageStatus,
    pub summary: Option<String>,
    pub imported_symbols: Vec<String>,
    pub call_sites: Vec<CallSite>,
    pub ancestor_chain: Vec<ChainNodeRef>,
    pub ancestor_node_indices: Vec<u32>,
    pub downstream_node_indices: Vec<u32>,
    pub direct_dependencies: Vec<ChainNodeRef>,
    pub direct_dependents: Vec<ChainNodeRef>,

    // Session 3 audit details
    pub pin_sha256: String,
    pub has_install_script: bool,
    pub is_git_or_tarball: bool,
    pub is_deprecated: bool,
    pub vulnerabilities: Vec<VulnerabilityFinding>,
    pub leakage_signals: Vec<LeakageSignal>,
    pub leakage_approved: bool,
    pub declared_license: Option<String>,
    pub license_status: LicenseStatus,
    pub license_reason: Option<String>,
    pub license_clarified: bool,

    // Session 4 maintenance health & recommendations
    pub maintenance_health: Option<MaintenanceHealth>,
    pub recommendations: Vec<AlternativeRecommendation>,
}

/// Unified PURL-indexed dependency graph backed by `petgraph::DiGraph`.
#[derive(Debug, Default, Clone)]
pub struct DependencyGraph {
    pub graph: DiGraph<DepNode, DepEdge>,
    pub index_by_purl: HashMap<String, NodeIndex>,
    pub root_indices: Vec<NodeIndex>,
}

impl DependencyGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_node(&mut self, node: DepNode) -> NodeIndex {
        if let Some(&idx) = self.index_by_purl.get(&node.purl) {
            idx
        } else {
            let purl = node.purl.clone();
            let idx = self.graph.add_node(node);
            self.index_by_purl.insert(purl, idx);
            idx
        }
    }

    pub fn add_edge(&mut self, src: NodeIndex, dst: NodeIndex, edge: DepEdge) {
        if src != dst && !self.graph.contains_edge(src, dst) {
            self.graph.add_edge(src, dst, edge);
        }
    }

    pub fn compute_depths(&mut self) {
        let mut roots = self.root_indices.clone();
        if roots.is_empty() {
            roots = self
                .graph
                .node_indices()
                .filter(|&idx| {
                    self.graph
                        .neighbors_directed(idx, Direction::Incoming)
                        .next()
                        .is_none()
                })
                .collect();
        }
        if roots.is_empty()
            && let Some(first) = self.graph.node_indices().next()
        {
            roots.push(first);
        }
        self.root_indices = roots.clone();

        let mut visited: HashMap<NodeIndex, u32> = HashMap::with_capacity(self.graph.node_count());
        let mut queue = VecDeque::new();

        for &r in &roots {
            visited.insert(r, 0);
            queue.push_back(r);
        }

        while let Some(curr) = queue.pop_front() {
            let curr_depth = visited[&curr];
            for neighbor in self.graph.neighbors(curr) {
                if let std::collections::hash_map::Entry::Vacant(e) = visited.entry(neighbor) {
                    e.insert(curr_depth + 1);
                    queue.push_back(neighbor);
                }
            }
        }

        let max_visited = visited.values().copied().max().unwrap_or(1);
        for idx in self.graph.node_indices() {
            let depth = visited.get(&idx).copied().unwrap_or(max_visited + 1);
            if let Some(node) = self.graph.node_weight_mut(idx) {
                node.depth = depth;
                node.is_direct = depth == 1;
            }
        }
    }

    pub fn direct_and_transitive_counts(&self) -> (u32, u32) {
        let mut direct = 0u32;
        let mut transitive = 0u32;
        for node in self.graph.node_weights() {
            if node.depth == 1 {
                direct += 1;
            } else if node.depth > 1 {
                transitive += 1;
            }
        }
        (direct, transitive)
    }

    pub fn shortest_ancestor_chain(&self, target: NodeIndex) -> Vec<NodeIndex> {
        if self.graph.node_weight(target).is_none() {
            return Vec::new();
        }

        let root_set: HashSet<NodeIndex> = self.root_indices.iter().copied().collect();
        if root_set.contains(&target) {
            return vec![target];
        }

        let mut parent: HashMap<NodeIndex, NodeIndex> = HashMap::new();
        let mut queue = VecDeque::new();
        for &r in &self.root_indices {
            parent.insert(r, r);
            queue.push_back(r);
        }

        let mut found = false;
        while let Some(curr) = queue.pop_front() {
            if curr == target {
                found = true;
                break;
            }
            for next in self.graph.neighbors(curr) {
                if let std::collections::hash_map::Entry::Vacant(e) = parent.entry(next) {
                    e.insert(curr);
                    queue.push_back(next);
                }
            }
        }

        if !found {
            return vec![target];
        }

        let mut chain = Vec::new();
        let mut curr = target;
        while let Some(&p) = parent.get(&curr) {
            chain.push(curr);
            if p == curr {
                break;
            }
            curr = p;
        }
        chain.reverse();
        chain
    }

    pub fn downstream_nodes(&self, start: NodeIndex, max_nodes: usize) -> Vec<NodeIndex> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(start);
        queue.push_back(start);

        let mut out = Vec::new();
        while let Some(curr) = queue.pop_front() {
            for next in self.graph.neighbors(curr) {
                if visited.insert(next) {
                    out.push(next);
                    if out.len() >= max_nodes {
                        return out;
                    }
                    queue.push_back(next);
                }
            }
        }
        out
    }

    pub fn pick_items(&self, lens: AuditLens) -> Vec<NodePickItem> {
        self.graph
            .node_weights()
            .enumerate()
            .map(|(i, n)| NodePickItem {
                index: i as u32,
                purl: n.purl.clone(),
                name: n.name.clone(),
                version: n.version.clone(),
                ecosystem: n.ecosystem.clone(),
                depth: n.depth,
                cluster_id: n.cluster_id,
                is_super_node: n.is_super_node,
                member_count: n.member_count,
                usage_status: n.usage_status,
                vuln_count: n.vuln_count,
                in_kev: n.in_kev,
                epss_max: n.epss_max,
                has_install_script: n.has_install_script,
                is_git_or_tarball: n.is_git_or_tarball,
                threat_count: n.threat_count,
                capability_count: n.capability_count,
                declared_license: n.declared_license.clone(),
                license_status: n.license_status,
                health_status: n.health_status,
                scorecard_score: n.scorecard_score,
                libyear: n.libyear,
                is_flagged: n.is_flagged_in_lens(lens) || n.is_any_risk(),
            })
            .collect()
    }
}

pub fn generate_synthetic_graph(node_count: u32) -> DependencyGraph {
    let count = node_count.max(1);
    let mut dg = DependencyGraph::new();

    let root = dg.upsert_node(DepNode::simple(
        "pkg:generic/dagui-synthetic-root@1.0.0".to_string(),
        "dagui-synthetic-root".to_string(),
        "1.0.0".to_string(),
        "synthetic".to_string(),
        0,
        false,
        0,
    ));
    dg.root_indices.push(root);

    if count == 1 {
        return dg;
    }

    let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u32 = || -> u32 {
        rng_state = rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (rng_state >> 32) as u32
    };

    let direct_target = ((count as f32).sqrt().round() as u32)
        .clamp(8, 48)
        .min(count - 1);
    let mut shell_buckets: [Vec<NodeIndex>; 6] = Default::default();
    shell_buckets[0].push(root);

    for i in 1..count {
        let depth = if i <= direct_target {
            1u32
        } else {
            let r = next_u32() % 100;
            if r < 22 {
                2
            } else if r < 54 {
                3
            } else if r < 82 {
                4
            } else {
                5
            }
        };

        let risk_roll = next_u32() % 100;
        let risk_tier = if risk_roll < 2 {
            2
        } else if risk_roll < 8 {
            1
        } else {
            0
        };

        let mut node = DepNode::simple(
            format!("pkg:synthetic/pkg-{i:05}@1.{}.{depth}", i % 20),
            format!("pkg-{i:05}"),
            format!("1.{}.{depth}", i % 20),
            "synthetic".to_string(),
            depth,
            depth == 1,
            risk_tier,
        );
        node.declared_license = Some(if risk_roll == 0 {
            "GPL-3.0-only".to_string()
        } else if risk_roll < 5 {
            "LGPL-2.1-only".to_string()
        } else {
            "MIT OR Apache-2.0".to_string()
        });

        let idx = dg.upsert_node(node);

        let parent_shell = (depth - 1) as usize;
        let parents = if !shell_buckets[parent_shell].is_empty() {
            &shell_buckets[parent_shell]
        } else {
            &shell_buckets[0]
        };
        let primary_parent = parents[(next_u32() as usize) % parents.len()];
        dg.add_edge(
            primary_parent,
            idx,
            DepEdge {
                scope: "runtime".to_string(),
                version_constraint: None,
            },
        );

        if depth >= 2 && parents.len() > 1 && (next_u32() % 100) < 70 {
            let secondary_parent = parents[(next_u32() as usize) % parents.len()];
            dg.add_edge(
                secondary_parent,
                idx,
                DepEdge {
                    scope: "runtime".to_string(),
                    version_constraint: None,
                },
            );
        }

        shell_buckets[depth as usize].push(idx);
    }

    dg
}

pub fn compute_spherical_positions(dg: &DependencyGraph) -> Vec<[f32; 3]> {
    let node_count = dg.graph.node_count();
    let mut by_depth: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, node) in dg.graph.node_weights().enumerate() {
        by_depth.entry(node.depth).or_default().push(i);
    }

    let mut positions = vec![[0.0f32; 3]; node_count];
    let golden_angle = PI * (3.0 - 5.0f32.sqrt());

    for (depth, indices) in &by_depth {
        let n = indices.len();
        if *depth == 0 {
            for (k, &node_i) in indices.iter().enumerate() {
                if n == 1 {
                    positions[node_i] = [0.0, 0.0, 0.0];
                } else {
                    let angle = (k as f32 / n as f32) * 2.0 * PI;
                    positions[node_i] = [angle.cos() * 1.6, angle.sin() * 1.6, 0.0];
                }
            }
            continue;
        }

        let base_radius = 4.8 + (*depth as f32) * 5.5 + (n as f32).sqrt() * 0.24;
        for (k, &node_i) in indices.iter().enumerate() {
            let y = if n == 1 {
                0.0
            } else {
                1.0 - (k as f32 / (n as f32 - 1.0)) * 2.0
            };
            let r_xy = (1.0 - y * y).max(0.0).sqrt();
            let theta = golden_angle * (k as f32) + (*depth as f32) * 0.7;
            let jitter =
                1.0 + (((node_i.wrapping_mul(2654435761) >> 24) as f32) / 255.0 - 0.5) * 0.14;
            let rad = base_radius * jitter;

            positions[node_i] = [theta.cos() * r_xy * rad, y * rad, theta.sin() * r_xy * rad];
        }
    }

    positions
}

fn lens_color_for_node(node: &DepNode, lens: AuditLens, only_risky: bool) -> (u32, f32) {
    if node.depth == 0 {
        return (0x38BDF8, 1.0);
    }

    let raw_color = if node.is_super_node {
        match node.risk_tier {
            2 => 0xF43F5E,
            1 => 0xF59E0B,
            _ => 0xA855F7,
        }
    } else {
        match lens {
            AuditLens::Usage => match (node.depth, node.usage_status, node.risk_tier) {
                (_, UsageStatus::Phantom, _) => 0xFB7185,
                (_, UsageStatus::UnusedBloat, _) => 0xFBBF24,
                (_, UsageStatus::ActiveDirect, _) => 0x34D399,
                (_, _, 2) => 0xF43F5E,
                (_, _, 1) => 0xF59E0B,
                (1, _, _) => 0x22D3EE,
                (2, _, _) => 0x60A5FA,
                _ => 0x6366F1,
            },
            AuditLens::Security => {
                if node.in_kev || node.max_cvss >= 7.0 || node.vuln_count > 0 {
                    if node.in_kev || node.max_cvss >= 7.0 {
                        0xF43F5E // Critical / KEV crimson
                    } else {
                        0xF59E0B // Medium CVE amber
                    }
                } else if node.risk_tier >= 2 {
                    0xF43F5E
                } else if node.risk_tier == 1 {
                    0xF59E0B
                } else {
                    0x10B981 // Clean emerald
                }
            }
            AuditLens::Leakage => {
                if !node.leakage_approved && node.threat_count > 0 {
                    0xF43F5E // Behavioral threat crimson
                } else if node.has_install_script || node.is_git_or_tarball {
                    0xF59E0B // Install script / git URL amber
                } else if node.capability_count > 0 {
                    0x38BDF8 // Neutral capabilities sky-cyan
                } else {
                    0x10B981 // Zero capabilities emerald
                }
            }
            AuditLens::Licenses => match node.license_status {
                LicenseStatus::Conflict => 0xF43F5E, // Copyleft conflict crimson
                LicenseStatus::Conditional => 0xF59E0B, // Weak copyleft / review amber
                LicenseStatus::Clear => 0x10B981,    // Permissive clear emerald
                LicenseStatus::Unknown => {
                    if node.copyleft_infected_parent {
                        0xFB923C // Parent of copyleft chain orange
                    } else {
                        0x64748B // Unclassified slate
                    }
                }
            },
            AuditLens::Health => match node.health_status {
                HealthStatus::AtRisk => 0xF43F5E, // Archived / bus-factor=1+stale / low Scorecard
                HealthStatus::Aging => 0xF59E0B,  // High Libyear / aging release
                HealthStatus::Healthy => 0x10B981, // Active maintenance emerald
                HealthStatus::Unknown => 0x64748B, // Unchecked slate
            },
        }
    };

    if only_risky
        && !node.is_flagged_in_lens(lens)
        && !node.is_any_risk()
        && !node.copyleft_infected_parent
    {
        // Dim non-risky nodes down when `Flagged Only` filter is active
        let r = ((raw_color >> 16) & 0xFF) / 7;
        let g = ((raw_color >> 8) & 0xFF) / 7;
        let b = (raw_color & 0xFF) / 7;
        (((r << 16) | (g << 8) | b).max(0x0B1324), 0.55)
    } else {
        (raw_color, 1.0)
    }
}

/// Packs a graph + precomputed 3D coordinates into Binary Frame v2 (`NODE_STRIDE_FLOATS = 8`),
/// applying the active `AuditLens` and `only_risky` filter.
pub fn encode_binary_frame_for_lens(
    dg: &DependencyGraph,
    positions: &[[f32; 3]],
    lens: AuditLens,
    only_risky: bool,
) -> Vec<u8> {
    let node_count = dg.graph.node_count();
    let edge_count = dg.graph.edge_count();

    let total_bytes = 20 + node_count * NODE_STRIDE_FLOATS * 4 + edge_count * 2 * 4;
    let mut buf = Vec::with_capacity(total_bytes);

    buf.extend_from_slice(&GRAPH_FRAME_MAGIC.to_le_bytes());
    buf.extend_from_slice(&GRAPH_FRAME_VERSION.to_le_bytes());
    buf.extend_from_slice(&(node_count as u32).to_le_bytes());
    buf.extend_from_slice(&(edge_count as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    for (i, node) in dg.graph.node_weights().enumerate() {
        let [x, y, z] = positions.get(i).copied().unwrap_or([0.0, 0.0, 0.0]);
        let (color_rgb, scale_mult) = lens_color_for_node(node, lens, only_risky);

        let base_radius = if node.is_super_node {
            (0.42 + (node.member_count as f32 + 1.0).log2() * 0.18).min(1.6)
        } else {
            match node.depth {
                0 => 0.85f32,
                1 => 0.42f32,
                2 => 0.28f32,
                _ => 0.19f32,
            }
        };
        let radius = base_radius * scale_mult;

        let mut flags = node.usage_status.as_flag_bits();
        if node.is_super_node {
            flags |= NODE_FLAG_SUPER_NODE;
        }

        buf.extend_from_slice(&x.to_le_bytes());
        buf.extend_from_slice(&y.to_le_bytes());
        buf.extend_from_slice(&z.to_le_bytes());
        buf.extend_from_slice(&radius.to_le_bytes());
        buf.extend_from_slice(&(node.depth as f32).to_le_bytes());
        buf.extend_from_slice(&(color_rgb as f32).to_le_bytes());
        buf.extend_from_slice(&(node.cluster_id as f32).to_le_bytes());
        buf.extend_from_slice(&(flags as f32).to_le_bytes());
    }

    for edge_idx in dg.graph.edge_indices() {
        if let Some((src, dst)) = dg.graph.edge_endpoints(edge_idx) {
            buf.extend_from_slice(&(src.index() as u32).to_le_bytes());
            buf.extend_from_slice(&(dst.index() as u32).to_le_bytes());
        }
    }

    buf
}

pub fn encode_binary_frame_with_positions(dg: &DependencyGraph, positions: &[[f32; 3]]) -> Vec<u8> {
    encode_binary_frame_for_lens(dg, positions, AuditLens::Usage, false)
}

pub fn encode_binary_frame(dg: &DependencyGraph) -> Vec<u8> {
    let positions = compute_spherical_positions(dg);
    encode_binary_frame_with_positions(dg, &positions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_encodes_10k_synthetic_graph_v2() {
        let dg = generate_synthetic_graph(10_000);
        assert_eq!(dg.graph.node_count(), 10_000);
        assert!(dg.graph.edge_count() >= 9_999);

        let bytes = encode_binary_frame(&dg);
        let expected_len = 20 + 10_000 * NODE_STRIDE_FLOATS * 4 + dg.graph.edge_count() * 8;
        assert_eq!(bytes.len(), expected_len);

        let sample = NodeIndex::new(500);
        let chain = dg.shortest_ancestor_chain(sample);
        assert!(chain.len() >= 2);
        assert_eq!(chain[0], NodeIndex::new(0));
    }
}
