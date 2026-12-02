use auditor_core::{DependencyGraph, HealthStatus, MaintenanceHealth, ScorecardCheck};
use auditor_db::DbPool;
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HEALTH_CACHE_TTL_SECS: i64 = 86_400; // 24 hours
const POLITE_USER_AGENT: &str = "DAGUI-Dependencies-Auditor/0.4 (mailto:auditor@dagui.local)";

fn url_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn deps_dev_system(eco: &str) -> Option<&'static str> {
    match eco.to_lowercase().as_str() {
        "npm" | "js" | "ts" => Some("npm"),
        "cargo" | "rust" => Some("cargo"),
        "pypi" | "python" => Some("pypi"),
        "golang" | "go" => Some("go"),
        _ => None,
    }
}

pub fn ecosystems_registry(eco: &str) -> Option<&'static str> {
    match eco.to_lowercase().as_str() {
        "npm" | "js" | "ts" => Some("npmjs.org"),
        "cargo" | "rust" => Some("crates.io"),
        "pypi" | "python" => Some("pypi.org"),
        "golang" | "go" => Some("proxy.golang.org"),
        _ => None,
    }
}

/// Parses the leading `YYYY-MM-DD` portion of an ISO-8601 timestamp into approximate days since Unix epoch.
/// Pure-Rust implementation requiring zero external date/time crates.
pub fn parse_iso_date_to_days(iso: &str) -> Option<i64> {
    let date_part = iso.get(0..10)?;
    let mut parts = date_part.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse algorithm (exact Gregorian days since 1970-01-01)
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

pub fn current_epoch_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    secs / 86_400
}

/// Computes Libyear (years of release lag between the installed version's release date
/// and the latest published release date).
pub fn compute_libyear(installed_iso: &str, latest_iso: &str) -> Option<f32> {
    let d_inst = parse_iso_date_to_days(installed_iso)?;
    let d_lat = parse_iso_date_to_days(latest_iso)?;
    let diff_days = (d_lat - d_inst).max(0) as f32;
    Some(((diff_days / 365.25) * 100.0).round() / 100.0)
}

/// Transparent multi-signal health classification combining OpenSSF Scorecard and CHAOSS metrics.
pub fn classify_health_status(
    scorecard_overall: Option<f32>,
    libyear: Option<f32>,
    bus_factor: Option<u32>,
    is_archived: bool,
    is_deprecated: bool,
) -> (HealthStatus, String) {
    if is_archived {
        return (
            HealthStatus::AtRisk,
            "Source repository is archived (unmaintained)".to_string(),
        );
    }
    if is_deprecated {
        return (
            HealthStatus::AtRisk,
            "Package version is officially marked deprecated".to_string(),
        );
    }
    if let Some(sc) = scorecard_overall
        && sc < 4.0
    {
        return (
            HealthStatus::AtRisk,
            format!("Low OpenSSF Scorecard ({sc:.1}/10.0) — elevated supply-chain risk"),
        );
    }
    if bus_factor == Some(1) && libyear.unwrap_or(0.0) > 2.0 {
        return (
            HealthStatus::AtRisk,
            format!(
                "Single-maintainer Bus Factor (1) with {:.1} libyears of release lag",
                libyear.unwrap_or(0.0)
            ),
        );
    }
    if let Some(ly) = libyear
        && ly > 1.5
    {
        return (
            HealthStatus::Aging,
            format!("Installed release trails latest by {ly:.2} libyears"),
        );
    }
    if let Some(sc) = scorecard_overall
        && sc < 6.0
    {
        return (
            HealthStatus::Aging,
            format!("Moderate OpenSSF Scorecard ({sc:.1}/10.0) — review security posture"),
        );
    }
    if scorecard_overall.is_some() || libyear.is_some() || bus_factor.is_some() {
        return (
            HealthStatus::Healthy,
            "Actively maintained with healthy Scorecard and release cadence".to_string(),
        );
    }
    (
        HealthStatus::Unknown,
        "Maintenance telemetry unavailable (offline or unindexed package)".to_string(),
    )
}

async fn fetch_package_health(
    client: &reqwest::Client,
    ecosystem: &str,
    name: &str,
    version: &str,
    is_deprecated: bool,
) -> Option<MaintenanceHealth> {
    let mut scorecard_overall: Option<f32> = None;
    let mut checks: Vec<ScorecardCheck> = Vec::new();
    let mut repo_url: Option<String> = None;
    let mut installed_published_at: Option<String> = None;

    // 1. Query deps.dev v3alpha GetVersion -> discover source repo & publishedAt
    if let Some(sys) = deps_dev_system(ecosystem) {
        let ver_url = format!(
            "https://api.deps.dev/v3alpha/systems/{sys}/packages/{}/versions/{}",
            url_encode_segment(name),
            url_encode_segment(version)
        );
        if let Ok(resp) = client.get(&ver_url).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            installed_published_at = val
                .get("publishedAt")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            // Find SOURCE_REPO project key for OpenSSF Scorecard lookup
            let project_id = val
                .get("relatedProjects")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|p| {
                            p.get("relationType").and_then(|r| r.as_str()) == Some("SOURCE_REPO")
                        })
                        .or_else(|| arr.first())
                })
                .and_then(|p| p.get("projectKey"))
                .and_then(|k| k.get("id"))
                .and_then(|id| id.as_str())
                .map(|s| s.to_string());

            if let Some(proj_id) = project_id {
                repo_url = Some(format!("https://{proj_id}"));
                let proj_url = format!(
                    "https://api.deps.dev/v3alpha/projects/{}",
                    url_encode_segment(&proj_id)
                );
                if let Ok(presp) = client.get(&proj_url).send().await
                    && presp.status().is_success()
                    && let Ok(pval) = presp.json::<Value>().await
                    && let Some(sc) = pval.get("scorecard")
                {
                    scorecard_overall = sc
                        .get("overallScore")
                        .and_then(|v| v.as_f64())
                        .map(|n| ((n as f32) * 10.0).round() / 10.0);

                    if let Some(chk_arr) = sc.get("checks").and_then(|v| v.as_array()) {
                        for chk in chk_arr {
                            let cname =
                                chk.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                            if matches!(
                                cname,
                                "Maintained"
                                    | "Branch-Protection"
                                    | "Code-Review"
                                    | "Dangerous-Workflow"
                                    | "Token-Permissions"
                                    | "Pinned-Dependencies"
                                    | "Signed-Releases"
                                    | "Vulnerabilities"
                            ) {
                                let score =
                                    chk.get("score").and_then(|v| v.as_f64()).unwrap_or(-1.0)
                                        as f32;
                                let reason = chk
                                    .get("reason")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string());
                                checks.push(ScorecardCheck {
                                    name: cname.to_string(),
                                    score,
                                    reason,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Query ecosyste.ms Polite Pool for CHAOSS signals (latest release, Libyear, archived, maintainers/Bus Factor)
    let mut latest_version: Option<String> = None;
    let mut latest_published_at: Option<String> = None;
    let mut is_archived = false;
    let mut bus_factor: Option<u32> = None;
    let mut elephant_factor: Option<u32> = None;
    let mut responsiveness_days: Option<f32> = None;

    if let Some(reg) = ecosystems_registry(ecosystem) {
        let eco_url = format!(
            "https://packages.ecosyste.ms/api/v1/registries/{reg}/packages/{}",
            url_encode_segment(name)
        );
        if let Ok(resp) = client.get(&eco_url).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            latest_version = val
                .get("latest_release_number")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            latest_published_at = val
                .get("latest_release_published_at")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            if repo_url.is_none() {
                repo_url = val
                    .get("repository_url")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }

            if let Some(repo_meta) = val.get("repo_metadata") {
                if repo_meta.get("archived").and_then(|v| v.as_bool()) == Some(true) {
                    is_archived = true;
                }
                if let Some(pushed) = repo_meta.get("pushed_at").and_then(|v| v.as_str())
                    && let Some(pushed_days) = parse_iso_date_to_days(pushed)
                {
                    let delta = (current_epoch_days() - pushed_days).max(0) as f32;
                    responsiveness_days = Some(delta);
                }
            }

            // Estimate Bus Factor from maintainers array when available
            if let Some(maintainers) = val.get("maintainers").and_then(|v| v.as_array())
                && !maintainers.is_empty()
            {
                let count = maintainers.len() as u32;
                bus_factor = Some(count.min(20));
                // Elephant factor heuristic: unique maintainer email domains or owner orgs
                let mut domains = std::collections::HashSet::new();
                for m in maintainers {
                    if let Some(email) = m.get("email").and_then(|v| v.as_str())
                        && let Some((_, dom)) = email.split_once('@')
                    {
                        domains.insert(dom.to_lowercase());
                    }
                }
                if !domains.is_empty() {
                    elephant_factor = Some(domains.len() as u32);
                }
            }
        }
    }

    let libyear = match (
        installed_published_at.as_deref(),
        latest_published_at.as_deref(),
    ) {
        (Some(inst), Some(lat)) => compute_libyear(inst, lat),
        _ => None,
    };

    let (status, status_reason) = classify_health_status(
        scorecard_overall,
        libyear,
        bus_factor,
        is_archived,
        is_deprecated,
    );

    if status == HealthStatus::Unknown && repo_url.is_none() && latest_version.is_none() {
        return None;
    }

    Some(MaintenanceHealth {
        scorecard_overall,
        checks,
        bus_factor,
        elephant_factor,
        libyear,
        latest_version,
        is_archived,
        responsiveness_days,
        repo_url,
        status,
        status_reason,
    })
}

/// Engine 3: Audits maintenance health (OpenSSF Scorecard via `deps.dev` + CHAOSS Bus Factor / Libyear
/// via `ecosyste.ms` Polite Pool) with 24h SQLite WAL caching.
pub async fn audit_maintenance_health(
    dg: &mut DependencyGraph,
    db: &DbPool,
    offline_only: bool,
) -> HashMap<u32, MaintenanceHealth> {
    let mut results: HashMap<u32, MaintenanceHealth> = HashMap::new();
    let mut to_fetch: Vec<(usize, String, String, String, String, bool)> = Vec::new();

    for idx in dg.graph.node_indices() {
        let Some(node) = dg.graph.node_weight_mut(idx) else {
            continue;
        };
        if node.depth == 0 || node.ecosystem == "synthetic" {
            continue;
        }

        // Check 24h SQLite health cache first
        if let Ok(Some(cached_json)) = db.get_cached_health(&node.purl, HEALTH_CACHE_TTL_SECS)
            && let Ok(health) = serde_json::from_str::<MaintenanceHealth>(&cached_json)
        {
            node.health_status = health.status;
            node.scorecard_score = health.scorecard_overall;
            node.libyear = health.libyear;
            node.bus_factor = health.bus_factor;
            results.insert(idx.index() as u32, health);
            continue;
        }

        if offline_only {
            if node.is_deprecated {
                let (status, reason) = classify_health_status(None, None, None, false, true);
                node.health_status = status;
                results.insert(
                    idx.index() as u32,
                    MaintenanceHealth {
                        scorecard_overall: None,
                        checks: Vec::new(),
                        bus_factor: None,
                        elephant_factor: None,
                        libyear: None,
                        latest_version: None,
                        is_archived: false,
                        responsiveness_days: None,
                        repo_url: None,
                        status,
                        status_reason: reason,
                    },
                );
            }
            continue;
        }

        // Prioritize direct dependencies first, then transitive (capped at 60 live lookups per audit for speed)
        to_fetch.push((
            idx.index(),
            node.purl.clone(),
            node.ecosystem.clone(),
            node.name.clone(),
            node.version.clone(),
            node.is_deprecated,
        ));
    }

    if offline_only || to_fetch.is_empty() {
        return results;
    }

    // Sort direct dependencies first so the most impactful packages always get live Scorecard/CHAOSS data
    to_fetch.sort_by_key(|(idx, _, _, _, _, _)| {
        dg.graph
            .node_weight(petgraph::graph::NodeIndex::new(*idx))
            .map(|n| n.depth)
            .unwrap_or(99)
    });
    to_fetch.truncate(60);

    let client = match reqwest::Client::builder()
        .user_agent(POLITE_USER_AGENT)
        .timeout(Duration::from_secs(6))
        .build()
    {
        Ok(c) => c,
        Err(_) => return results,
    };

    // Process in polite concurrent batches of 6
    for chunk in to_fetch.chunks(6) {
        let mut handles = Vec::with_capacity(chunk.len());
        for (idx, purl, eco, name, ver, is_dep) in chunk {
            let c = client.clone();
            let idx = *idx;
            let purl = purl.clone();
            let eco = eco.clone();
            let name = name.clone();
            let ver = ver.clone();
            let is_dep = *is_dep;
            handles.push(tokio::spawn(async move {
                let h = fetch_package_health(&c, &eco, &name, &ver, is_dep).await;
                (idx, purl, h)
            }));
        }

        for h in handles {
            if let Ok((idx, purl, Some(health))) = h.await {
                if let Ok(json) = serde_json::to_string(&health) {
                    let _ = db.put_cached_health(&purl, &json);
                }
                if let Some(node) = dg
                    .graph
                    .node_weight_mut(petgraph::graph::NodeIndex::new(idx))
                {
                    node.health_status = health.status;
                    node.scorecard_score = health.scorecard_overall;
                    node.libyear = health.libyear;
                    node.bus_factor = health.bus_factor;
                }
                results.insert(idx as u32, health);
            }
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_libyear_accurately() {
        let ly = compute_libyear("2023-01-01T00:00:00Z", "2025-01-01T00:00:00Z").unwrap();
        assert!((ly - 2.0).abs() < 0.05, "Expected ~2.0 libyears, got {ly}");

        let zero = compute_libyear("2025-06-01T00:00:00Z", "2025-06-01T00:00:00Z").unwrap();
        assert_eq!(zero, 0.0);
    }

    #[test]
    fn classifies_health_statuses_correctly() {
        let (s1, _) = classify_health_status(Some(7.5), Some(0.2), Some(5), false, false);
        assert_eq!(s1, HealthStatus::Healthy);

        let (s2, _) = classify_health_status(Some(7.0), Some(2.4), Some(4), false, false);
        assert_eq!(s2, HealthStatus::Aging);

        let (s3, _) = classify_health_status(Some(3.2), Some(0.1), Some(4), false, false);
        assert_eq!(s3, HealthStatus::AtRisk);

        let (s4, _) = classify_health_status(Some(6.5), Some(3.0), Some(1), false, false);
        assert_eq!(s4, HealthStatus::AtRisk);

        let (s5, _) = classify_health_status(Some(8.0), Some(0.0), Some(10), true, false);
        assert_eq!(s5, HealthStatus::AtRisk);
    }
}
