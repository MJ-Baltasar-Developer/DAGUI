use auditor_core::{DepEdge, DepNode, DependencyGraph, UsageStatus, compute_spherical_positions};
use petgraph::graph::NodeIndex;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};

/// Flat-arena 3D Barnes-Hut Octree node for O(n log n) parallel repulsion.
#[derive(Clone)]
struct OctreeNode {
    center: [f32; 3],
    half_size: f32,
    com: [f32; 3],
    mass: f32,
    children: [i32; 8],
    body_index: i32, // -1 = empty, >=0 = leaf body index, -2 = internal node
}

impl OctreeNode {
    fn new(center: [f32; 3], half_size: f32) -> Self {
        Self {
            center,
            half_size,
            com: [0.0; 3],
            mass: 0.0,
            children: [-1; 8],
            body_index: -1,
        }
    }

    fn octant_of(&self, p: [f32; 3]) -> usize {
        let mut idx = 0usize;
        if p[0] >= self.center[0] {
            idx |= 1;
        }
        if p[1] >= self.center[1] {
            idx |= 2;
        }
        if p[2] >= self.center[2] {
            idx |= 4;
        }
        idx
    }

    fn child_center(&self, octant: usize) -> [f32; 3] {
        let q = self.half_size * 0.5;
        [
            self.center[0] + if (octant & 1) != 0 { q } else { -q },
            self.center[1] + if (octant & 2) != 0 { q } else { -q },
            self.center[2] + if (octant & 4) != 0 { q } else { -q },
        ]
    }
}

struct Octree {
    nodes: Vec<OctreeNode>,
}

impl Octree {
    fn build(positions: &[[f32; 3]]) -> Self {
        let mut min_p = [f32::MAX; 3];
        let mut max_p = [f32::MIN; 3];
        for p in positions {
            for a in 0..3 {
                if p[a] < min_p[a] {
                    min_p[a] = p[a];
                }
                if p[a] > max_p[a] {
                    max_p[a] = p[a];
                }
            }
        }

        let center = [
            (min_p[0] + max_p[0]) * 0.5,
            (min_p[1] + max_p[1]) * 0.5,
            (min_p[2] + max_p[2]) * 0.5,
        ];
        let span = (max_p[0] - min_p[0])
            .max(max_p[1] - min_p[1])
            .max(max_p[2] - min_p[2]);
        let half_size = (span * 0.5 + 1.0).max(1.0);

        let mut tree = Self {
            nodes: Vec::with_capacity(positions.len() * 2 + 16),
        };
        tree.nodes.push(OctreeNode::new(center, half_size));

        for (i, &p) in positions.iter().enumerate() {
            tree.insert(0, i as i32, p, positions, 0);
        }

        tree.finalize_com();
        tree
    }

    fn insert(
        &mut self,
        node_idx: usize,
        body_idx: i32,
        pos: [f32; 3],
        positions: &[[f32; 3]],
        depth: u32,
    ) {
        if depth > 18 {
            // Coincident points fallback: accumulate mass directly
            let n = &mut self.nodes[node_idx];
            n.com[0] += pos[0];
            n.com[1] += pos[1];
            n.com[2] += pos[2];
            n.mass += 1.0;
            return;
        }

        let existing = self.nodes[node_idx].body_index;
        if existing == -1 {
            let n = &mut self.nodes[node_idx];
            n.body_index = body_idx;
            n.com = pos;
            n.mass = 1.0;
            return;
        }

        if existing >= 0 {
            // Split leaf into internal node
            let old_pos = positions[existing as usize];
            self.nodes[node_idx].body_index = -2;
            self.nodes[node_idx].com = [0.0; 3];
            self.nodes[node_idx].mass = 0.0;

            let old_oct = self.nodes[node_idx].octant_of(old_pos);
            let old_child = self.ensure_child(node_idx, old_oct);
            self.insert(old_child, existing, old_pos, positions, depth + 1);
        }

        let oct = self.nodes[node_idx].octant_of(pos);
        let child = self.ensure_child(node_idx, oct);
        self.insert(child, body_idx, pos, positions, depth + 1);
    }

    fn ensure_child(&mut self, parent_idx: usize, octant: usize) -> usize {
        let existing = self.nodes[parent_idx].children[octant];
        if existing >= 0 {
            return existing as usize;
        }
        let child_center = self.nodes[parent_idx].child_center(octant);
        let child_half = self.nodes[parent_idx].half_size * 0.5;
        let new_idx = self.nodes.len();
        self.nodes.push(OctreeNode::new(child_center, child_half));
        self.nodes[parent_idx].children[octant] = new_idx as i32;
        new_idx
    }

    fn finalize_com(&mut self) {
        // Bottom-up pass (children always have higher indices than parents)
        for i in (0..self.nodes.len()).rev() {
            if self.nodes[i].body_index == -2 {
                let mut mass = 0.0f32;
                let mut cx = 0.0f32;
                let mut cy = 0.0f32;
                let mut cz = 0.0f32;
                let children = self.nodes[i].children;
                for &c in &children {
                    if c >= 0 {
                        let cn = &self.nodes[c as usize];
                        if cn.mass > 0.0 {
                            mass += cn.mass;
                            cx += cn.com[0] * cn.mass;
                            cy += cn.com[1] * cn.mass;
                            cz += cn.com[2] * cn.mass;
                        }
                    }
                }
                if mass > 0.0 {
                    let n = &mut self.nodes[i];
                    n.mass = mass;
                    n.com = [cx / mass, cy / mass, cz / mass];
                }
            } else if self.nodes[i].mass > 1.0 {
                let m = self.nodes[i].mass;
                let n = &mut self.nodes[i];
                n.com = [n.com[0] / m, n.com[1] / m, n.com[2] / m];
            }
        }
    }

    /// Stackless iterative Barnes-Hut repulsion force evaluation.
    fn compute_repulsion(
        &self,
        body_idx: i32,
        pos: [f32; 3],
        theta: f32,
        strength: f32,
    ) -> [f32; 3] {
        let mut force = [0.0f32; 3];
        let mut stack = [0usize; 64];
        let mut sp = 1usize;
        stack[0] = 0;

        while sp > 0 {
            sp -= 1;
            let idx = stack[sp];
            let node = &self.nodes[idx];
            if node.mass <= 0.0 || node.body_index == body_idx {
                continue;
            }

            let dx = pos[0] - node.com[0];
            let dy = pos[1] - node.com[1];
            let dz = pos[2] - node.com[2];
            let dist_sq = dx * dx + dy * dy + dz * dz + 0.35;
            let dist = dist_sq.sqrt();

            let size = node.half_size * 2.0;
            if node.body_index >= 0 || (size / dist) < theta {
                let mag = (strength * node.mass) / (dist_sq * dist);
                force[0] += dx * mag;
                force[1] += dy * mag;
                force[2] += dz * mag;
            } else {
                for &c in &node.children {
                    if c >= 0 && sp < stack.len() {
                        stack[sp] = c as usize;
                        sp += 1;
                    }
                }
            }
        }

        force
    }
}

/// Computes an importance-weighted JARVIS concentric holographic sphere layout.
///
/// - Root project(s) sit at the core (`r = 0`).
/// - Every dependency receives a structural importance score (directness + in-degree
///   dependents + active AST usage). Higher-importance dependencies orbit on tighter
///   inner spherical shells; peripheral leaves sit on outer spherical shells.
/// - Parallel Rayon Barnes-Hut repulsion + same-cluster spring attraction are projected
///   *tangentially* onto each node's sphere shell so related Leiden communities group into
///   clean angular sectors while preserving a crisp, unmistakable holographic sphere.
pub fn compute_barnes_hut_layout(dg: &DependencyGraph) -> Vec<[f32; 3]> {
    let n = dg.graph.node_count();
    if n <= 1 {
        return compute_spherical_positions(dg);
    }

    // 1. Compute structural importance & target shell radius for each node
    let mut in_degrees = vec![0u32; n];
    let mut out_degrees = vec![0u32; n];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in dg.graph.edge_indices() {
        if let Some((a, b)) = dg.graph.edge_endpoints(e) {
            let ai = a.index();
            let bi = b.index();
            out_degrees[ai] += 1;
            in_degrees[bi] += 1;
            adj[ai].push(bi);
            adj[bi].push(ai);
        }
    }

    let max_in = in_degrees.iter().copied().max().unwrap_or(1).max(1) as f32;
    let max_out = out_degrees.iter().copied().max().unwrap_or(1).max(1) as f32;

    let depths: Vec<u32> = dg.graph.node_weights().map(|w| w.depth).collect();
    let cluster_ids: Vec<u32> = dg.graph.node_weights().map(|w| w.cluster_id).collect();

    // Importance score in [0.0, 1.0]: 1.0 = most critical (closest to core), 0.0 = peripheral leaf
    let mut importance = vec![0.0f32; n];
    for (i, w) in dg.graph.node_weights().enumerate() {
        if w.depth == 0 {
            importance[i] = 1.0;
            continue;
        }
        let depth_score = 1.0 / (w.depth as f32).powf(0.85);
        let fan_in_score = ((in_degrees[i] as f32 + 1.0).ln() / (max_in + 1.0).ln()).min(1.0);
        let fan_out_score = ((out_degrees[i] as f32 + 1.0).ln() / (max_out + 1.0).ln()).min(1.0);
        let usage_bonus = match w.usage_status {
            UsageStatus::ActiveDirect => 0.18,
            UsageStatus::Phantom => 0.12,
            _ => 0.0,
        };
        let risk_bonus = (w.risk_tier as f32) * 0.08;

        importance[i] = (depth_score * 0.50
            + fan_in_score * 0.30
            + fan_out_score * 0.12
            + usage_bonus
            + risk_bonus)
            .clamp(0.0, 1.0);
    }

    // Assign nodes to 4 crisp concentric spherical shells based on importance
    let outer_radius = if n > 2_000 { 28.0f32 } else { 22.0f32 };
    let shell_radii = [
        0.0f32,              // Shell 0: Core (Root)
        outer_radius * 0.34, // Shell 1: Critical / Direct Core Ring
        outer_radius * 0.62, // Shell 2: Shared Mid-Tier Dependencies
        outer_radius * 0.86, // Shell 3: Outer Transitive Shell
        outer_radius,        // Shell 4: Peripheral Leaves
    ];

    let mut target_radii = vec![0.0f32; n];
    let mut shell_buckets: [Vec<usize>; 5] = Default::default();
    for i in 0..n {
        let shell = if depths[i] == 0 {
            0
        } else if depths[i] == 1 || importance[i] >= 0.62 {
            1
        } else if importance[i] >= 0.40 {
            2
        } else if importance[i] >= 0.24 {
            3
        } else {
            4
        };
        target_radii[i] = shell_radii[shell];
        shell_buckets[shell].push(i);
    }

    // 2. Place each shell cleanly on an even Fibonacci sphere, sorted by Leiden cluster_id
    //    so members of the same community start adjacent on their spherical shell!
    let mut positions = vec![[0.0f32; 3]; n];
    let golden_angle = std::f32::consts::PI * (3.0 - 5.0f32.sqrt());

    for (shell, bucket) in shell_buckets.iter_mut().enumerate() {
        bucket.sort_unstable_by_key(|&i| (cluster_ids[i], std::cmp::Reverse(in_degrees[i])));
        let count = bucket.len();
        if shell == 0 {
            for (k, &idx) in bucket.iter().enumerate() {
                if count == 1 {
                    positions[idx] = [0.0, 0.0, 0.0];
                } else {
                    let angle = (k as f32 / count as f32) * std::f32::consts::TAU;
                    positions[idx] = [angle.cos() * 1.4, angle.sin() * 1.4, 0.0];
                }
            }
            continue;
        }

        let r = shell_radii[shell];
        for (k, &idx) in bucket.iter().enumerate() {
            let y = if count == 1 {
                0.0
            } else {
                1.0 - (k as f32 / (count as f32 - 1.0)) * 2.0
            };
            let r_xy = (1.0 - y * y).max(0.0).sqrt();
            let theta = golden_angle * (k as f32) + (shell as f32) * 0.6;
            positions[idx] = [theta.cos() * r_xy * r, y * r, theta.sin() * r_xy * r];
        }
    }

    // 3. Tangential Barnes-Hut relaxation: clusters communities smoothly ON each sphere shell
    //    without ever breaking the crisp concentric sphere geometry.
    let ticks: usize = if n > 4_000 {
        10
    } else if n > 800 {
        18
    } else {
        28
    };
    let repulsion_strength = if n > 2_000 { 2.4 } else { 4.2 };
    let spring_k = 0.055f32;
    let theta = 0.85f32;

    for tick in 0..ticks {
        let cooling = 1.0 - (tick as f32 / ticks as f32) * 0.75;
        let tree = Octree::build(&positions);
        let pos_ref = &positions;
        let adj_ref = &adj;
        let radii_ref = &target_radii;
        let clusters_ref = &cluster_ids;

        let next_positions: Vec<[f32; 3]> = (0..n)
            .into_par_iter()
            .map(|i| {
                let target_r = radii_ref[i];
                let p = pos_ref[i];
                if target_r < 0.01 {
                    return p;
                }

                let mut f = tree.compute_repulsion(i as i32, p, theta, repulsion_strength);

                for &nbr in &adj_ref[i] {
                    let q = pos_ref[nbr];
                    let dx = q[0] - p[0];
                    let dy = q[1] - p[1];
                    let dz = q[2] - p[2];
                    let boost = if clusters_ref[i] == clusters_ref[nbr] {
                        1.5
                    } else {
                        0.45
                    };
                    f[0] += dx * spring_k * boost;
                    f[1] += dy * spring_k * boost;
                    f[2] += dz * spring_k * boost;
                }

                // Project force purely onto the sphere tangent plane (remove radial component)
                let cur_r = (p[0] * p[0] + p[1] * p[1] + p[2] * p[2]).sqrt().max(0.001);
                let nx = p[0] / cur_r;
                let ny = p[1] / cur_r;
                let nz = p[2] / cur_r;
                let dot = f[0] * nx + f[1] * ny + f[2] * nz;
                let tx = f[0] - dot * nx;
                let ty = f[1] - dot * ny;
                let tz = f[2] - dot * nz;

                let step_mag = (tx * tx + ty * ty + tz * tz).sqrt();
                let max_step = 1.1 * cooling;
                let scale = if step_mag > max_step {
                    max_step / step_mag
                } else {
                    0.18 * cooling
                };

                let px = p[0] + tx * scale;
                let py = p[1] + ty * scale;
                let pz = p[2] + tz * scale;

                // Snap cleanly back onto the node's exact importance sphere radius
                let new_r = (px * px + py * py + pz * pz).sqrt().max(0.001);
                [
                    px / new_r * target_r,
                    py / new_r * target_r,
                    pz / new_r * target_r,
                ]
            })
            .collect();

        positions = next_positions;
    }

    positions
}

/// Leiden community detection output mapping each node index to a connected community ID.
#[derive(Debug, Clone)]
pub struct LeidenClustering {
    pub community_of: Vec<u32>,
    pub members_by_community: HashMap<u32, Vec<usize>>,
}

/// Runs modularity-guided local moves followed by Leiden's connected-component refinement
/// pass so every returned community is guaranteed internally connected.
pub fn compute_leiden_clusters(dg: &DependencyGraph) -> LeidenClustering {
    let n = dg.graph.node_count();
    if n == 0 {
        return LeidenClustering {
            community_of: Vec::new(),
            members_by_community: HashMap::new(),
        };
    }

    // Build undirected adjacency for transitive community detection
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut degrees = vec![0.0f64; n];
    let mut total_weight = 0.0f64;

    for e in dg.graph.edge_indices() {
        if let Some((a, b)) = dg.graph.edge_endpoints(e) {
            let ai = a.index();
            let bi = b.index();
            adj[ai].push(bi);
            adj[bi].push(ai);
            degrees[ai] += 1.0;
            degrees[bi] += 1.0;
            total_weight += 2.0;
        }
    }
    let two_m = total_weight.max(1.0);

    let mut comm: Vec<usize> = (0..n).collect();
    let mut comm_degree_sum: Vec<f64> = degrees.clone();

    // Phase 1: Fast local modularity optimization
    let max_iters = if n > 4_000 { 6 } else { 12 };
    let mut nbr_weights: HashMap<usize, f64> = HashMap::new();

    for _ in 0..max_iters {
        let mut moved = false;
        for u in 0..n {
            // Keep root in its own singleton community
            if dg.graph.node_weight(NodeIndex::new(u)).map(|w| w.depth) == Some(0) {
                continue;
            }
            if adj[u].is_empty() {
                continue;
            }

            let old_c = comm[u];
            let k_u = degrees[u];
            comm_degree_sum[old_c] -= k_u;

            nbr_weights.clear();
            for &v in &adj[u] {
                if dg.graph.node_weight(NodeIndex::new(v)).map(|w| w.depth) == Some(0) {
                    continue;
                }
                *nbr_weights.entry(comm[v]).or_insert(0.0) += 1.0;
            }

            let mut best_c = old_c;
            let mut best_gain = 0.0f64;
            for (&cand_c, &k_u_in) in &nbr_weights {
                let sigma_tot = comm_degree_sum[cand_c];
                let gain = k_u_in - (k_u * sigma_tot) / two_m;
                if gain > best_gain + 1e-9 {
                    best_gain = gain;
                    best_c = cand_c;
                }
            }

            comm[u] = best_c;
            comm_degree_sum[best_c] += k_u;
            if best_c != old_c {
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }

    // Phase 2: Leiden refinement — split any disconnected community into connected components
    let mut raw_groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for (u, &c) in comm.iter().enumerate() {
        raw_groups.entry(c).or_default().push(u);
    }

    let mut final_comm = vec![0u32; n];
    let mut members_by_community: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut next_id = 0u32;

    let mut sorted_keys: Vec<usize> = raw_groups.keys().copied().collect();
    sorted_keys.sort_unstable();

    for key in sorted_keys {
        let members = &raw_groups[&key];
        let member_set: HashSet<usize> = members.iter().copied().collect();
        let mut visited: HashSet<usize> = HashSet::with_capacity(members.len());

        for &start in members {
            if visited.contains(&start) {
                continue;
            }
            let mut comp = Vec::new();
            let mut queue = VecDeque::new();
            visited.insert(start);
            queue.push_back(start);

            while let Some(curr) = queue.pop_front() {
                comp.push(curr);
                for &nbr in &adj[curr] {
                    if member_set.contains(&nbr) && visited.insert(nbr) {
                        queue.push_back(nbr);
                    }
                }
            }

            let cid = next_id;
            next_id += 1;
            for &u in &comp {
                final_comm[u] = cid;
            }
            members_by_community.insert(cid, comp);
        }
    }

    LeidenClustering {
        community_of: final_comm,
        members_by_community,
    }
}

/// Annotates `cluster_id` onto each node of `dg` from a `LeidenClustering`.
pub fn apply_clusters_to_graph(dg: &mut DependencyGraph, clustering: &LeidenClustering) {
    for (i, node) in dg.graph.node_weights_mut().enumerate() {
        if let Some(&cid) = clustering.community_of.get(i) {
            node.cluster_id = cid;
        }
    }
}

/// Builds a collapsed super-node view graph when `clustered == true` and `full_graph` has >300 nodes.
/// Keeps depth 0 (root), depth 1 (direct deps), and any cluster in `expanded_clusters` uncollapsed.
/// Returns `(view_graph, view_positions, super_node_members_map)`.
pub fn build_clustered_view(
    full_graph: &DependencyGraph,
    full_positions: &[[f32; 3]],
    clustering: &LeidenClustering,
    expanded_clusters: &HashSet<u32>,
) -> (DependencyGraph, Vec<[f32; 3]>, HashMap<u32, Vec<String>>) {
    let n = full_graph.graph.node_count();
    let mut view = DependencyGraph::new();
    let mut view_positions: Vec<[f32; 3]> = Vec::new();
    let mut super_members: HashMap<u32, Vec<String>> = HashMap::new();

    // Map each full-graph node index to its corresponding view NodeIndex
    let mut full_to_view: Vec<NodeIndex> = vec![NodeIndex::new(0); n];

    // Identify collapsible transitive communities (size >= 4, not expanded)
    let mut collapsible_comms: HashMap<u32, Vec<usize>> = HashMap::new();
    for (&cid, members) in &clustering.members_by_community {
        if expanded_clusters.contains(&cid) {
            continue;
        }
        let transitive_only: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&i| {
                full_graph
                    .graph
                    .node_weight(NodeIndex::new(i))
                    .map(|w| w.depth >= 2)
                    .unwrap_or(false)
            })
            .collect();
        if transitive_only.len() >= 4 {
            collapsible_comms.insert(cid, transitive_only);
        }
    }

    let mut collapsed_node_set: HashSet<usize> = HashSet::new();
    for members in collapsible_comms.values() {
        for &m in members {
            collapsed_node_set.insert(m);
        }
    }

    // 1. Add all uncollapsed nodes verbatim
    for (i, node) in full_graph.graph.node_weights().enumerate() {
        if collapsed_node_set.contains(&i) {
            continue;
        }
        let v_idx = view.upsert_node(node.clone());
        if node.depth == 0 {
            view.root_indices.push(v_idx);
        }
        view_positions.push(full_positions.get(i).copied().unwrap_or([0.0; 3]));
        full_to_view[i] = v_idx;
    }

    // 2. Add one glowing Leiden Super-Node per collapsed community
    let mut sorted_cids: Vec<u32> = collapsible_comms.keys().copied().collect();
    sorted_cids.sort_unstable();

    for cid in sorted_cids {
        let members = &collapsible_comms[&cid];
        let mut cx = 0.0f32;
        let mut cy = 0.0f32;
        let mut cz = 0.0f32;
        let mut min_depth = u32::MAX;
        let mut worst_risk = 0u8;
        let mut ecosystem = "mixed".to_string();
        let mut lead_name = format!("cluster-{cid}");
        let mut sample_names = Vec::new();

        for (k, &m) in members.iter().enumerate() {
            let p = full_positions.get(m).copied().unwrap_or([0.0; 3]);
            cx += p[0];
            cy += p[1];
            cz += p[2];

            if let Some(w) = full_graph.graph.node_weight(NodeIndex::new(m)) {
                if w.depth < min_depth {
                    min_depth = w.depth;
                    lead_name = w.name.clone();
                }
                if w.risk_tier > worst_risk {
                    worst_risk = w.risk_tier;
                }
                if k == 0 {
                    ecosystem = w.ecosystem.clone();
                }
                if sample_names.len() < 16 {
                    sample_names.push(format!("{}@{}", w.name, w.version));
                }
            }
        }

        let count = members.len() as f32;
        let super_node = DepNode {
            purl: format!(
                "pkg:cluster/{lead_name}-cluster-{cid}@{}pkgs",
                members.len()
            ),
            name: format!("{lead_name} (+{} deps)", members.len().saturating_sub(1)),
            version: format!("{} packages", members.len()),
            ecosystem,
            depth: min_depth.min(5),
            is_direct: false,
            risk_tier: worst_risk,
            cluster_id: cid,
            usage_status: UsageStatus::TransitiveOnly,
            is_super_node: true,
            member_count: members.len() as u32,
            ..DepNode::simple(
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                0,
                false,
                0,
            )
        };

        let v_idx = view.upsert_node(super_node);
        view_positions.push([cx / count, cy / count, cz / count]);
        super_members.insert(v_idx.index() as u32, sample_names);

        for &m in members {
            full_to_view[m] = v_idx;
        }
    }

    // 3. Rewire edges cleanly (deduplicated & self-loop free)
    for e in full_graph.graph.edge_indices() {
        if let Some((a, b)) = full_graph.graph.edge_endpoints(e) {
            let va = full_to_view[a.index()];
            let vb = full_to_view[b.index()];
            if va != vb {
                view.add_edge(
                    va,
                    vb,
                    DepEdge {
                        scope: "runtime".to_string(),
                        version_constraint: None,
                    },
                );
            }
        }
    }

    (view, view_positions, super_members)
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_core::generate_synthetic_graph;

    #[test]
    fn computes_barnes_hut_and_leiden_super_nodes() {
        let mut dg = generate_synthetic_graph(600);
        let clustering = compute_leiden_clusters(&dg);
        apply_clusters_to_graph(&mut dg, &clustering);

        assert!(!clustering.members_by_community.is_empty());

        let positions = compute_barnes_hut_layout(&dg);
        assert_eq!(positions.len(), 600);
        for p in &positions {
            assert!(p[0].is_finite() && p[1].is_finite() && p[2].is_finite());
        }

        let (view, view_pos, super_members) =
            build_clustered_view(&dg, &positions, &clustering, &HashSet::new());
        assert!(
            view.graph.node_count() < 600,
            "expected Leiden super-node reduction"
        );
        assert_eq!(view.graph.node_count(), view_pos.len());
        assert!(!super_members.is_empty());
    }
}
