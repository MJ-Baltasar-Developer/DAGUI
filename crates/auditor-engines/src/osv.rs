use auditor_core::{DependencyGraph, ReachabilityTier, UsageStatus, VulnerabilityFinding};
use auditor_db::DbPool;
use flate2::read::DeflateDecoder;
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::Read;

#[derive(Serialize)]
struct OsvQueryBatchReq {
    queries: Vec<OsvSingleQuery>,
}

#[derive(Serialize)]
struct OsvSingleQuery {
    package: OsvPkgRef,
    version: String,
}

#[derive(Serialize)]
struct OsvPkgRef {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct OsvQueryBatchResp {
    results: Vec<OsvBatchItem>,
}

#[derive(Deserialize)]
struct OsvBatchItem {
    #[serde(default)]
    vulns: Vec<OsvStubVuln>,
}

#[derive(Deserialize)]
struct OsvStubVuln {
    id: String,
}

pub fn to_osv_ecosystem(eco: &str) -> Option<&'static str> {
    match eco {
        "cargo" => Some("crates.io"),
        "npm" => Some("npm"),
        "pypi" => Some("PyPI"),
        "golang" => Some("Go"),
        _ => None,
    }
}

pub fn to_osv_bucket_ecosystem(eco: &str) -> Option<&'static str> {
    match eco {
        "cargo" | "crates.io" => Some("crates.io"),
        "npm" => Some("npm"),
        "pypi" => Some("PyPI"),
        "golang" | "go" => Some("Go"),
        _ => None,
    }
}

fn determine_reachability(dg: &DependencyGraph, idx: NodeIndex) -> ReachabilityTier {
    let Some(node) = dg.graph.node_weight(idx) else {
        return ReachabilityTier::TierBTransitiveProd;
    };
    if node.usage_status == UsageStatus::ActiveDirect {
        return ReachabilityTier::TierCActiveCallSite;
    }

    let mut has_incoming = false;
    let mut all_dev = true;
    for edge in dg.graph.edges_directed(idx, Direction::Incoming) {
        has_incoming = true;
        if edge.weight().scope != "dev" {
            all_dev = false;
            break;
        }
    }

    if has_incoming && all_dev {
        ReachabilityTier::TierADevOnly
    } else {
        ReachabilityTier::TierBTransitiveProd
    }
}

/// Evaluates whether an OSV JSON payload applies to `pkg_version` (checks explicit `versions` list
/// or `affected[].ranges[].events` `introduced` / `fixed` bounds).
pub fn osv_json_affects_version(v: &Value, pkg_name: &str, pkg_version: &str) -> bool {
    let Some(affected) = v.get("affected").and_then(|a| a.as_array()) else {
        return true;
    };

    for aff in affected {
        let name_matches = aff
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(|n| n.eq_ignore_ascii_case(pkg_name))
            .unwrap_or(true);
        if !name_matches {
            continue;
        }

        if let Some(vers) = aff.get("versions").and_then(|vv| vv.as_array())
            && vers.iter().any(|ver| ver.as_str() == Some(pkg_version))
        {
            return true;
        }

        if let Some(ranges) = aff.get("ranges").and_then(|r| r.as_array()) {
            for rng in ranges {
                let Some(events) = rng.get("events").and_then(|e| e.as_array()) else {
                    continue;
                };
                let mut introduced = false;
                let mut fixed = false;
                for ev in events {
                    if let Some(intro) = ev.get("introduced").and_then(|s| s.as_str())
                        && (intro == "0" || version_gte(pkg_version, intro))
                    {
                        introduced = true;
                    }
                    if let Some(fix) = ev.get("fixed").and_then(|s| s.as_str())
                        && version_gte(pkg_version, fix)
                    {
                        fixed = true;
                    }
                }
                if introduced && !fixed {
                    return true;
                }
            }
        }
    }

    false
}

fn version_gte(a: &str, b: &str) -> bool {
    let parse_nums = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split(|c: char| !c.is_ascii_digit())
            .filter(|t| !t.is_empty())
            .filter_map(|t| t.parse::<u64>().ok())
            .collect()
    };
    let va = parse_nums(a);
    let vb = parse_nums(b);
    if va.is_empty() || vb.is_empty() {
        return a >= b;
    }
    va >= vb
}

fn parse_osv_finding(
    v: &Value,
    reachability: ReachabilityTier,
    kev_set: &HashSet<String>,
    epss_map: &HashMap<String, f32>,
) -> VulnerabilityFinding {
    let id = v
        .get("id")
        .and_then(|s| s.as_str())
        .unwrap_or("OSV-UNKNOWN")
        .to_string();

    let aliases: Vec<String> = v
        .get("aliases")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let summary = v
        .get("summary")
        .and_then(|s| s.as_str())
        .or_else(|| v.get("details").and_then(|d| d.as_str()))
        .unwrap_or("Security advisory reported in OSV database")
        .chars()
        .take(220)
        .collect::<String>();

    let mut fixed_version = None;
    if let Some(affected) = v.get("affected").and_then(|a| a.as_array()) {
        'outer: for aff in affected {
            if let Some(ranges) = aff.get("ranges").and_then(|r| r.as_array()) {
                for rng in ranges {
                    if let Some(events) = rng.get("events").and_then(|e| e.as_array()) {
                        for ev in events {
                            if let Some(fix) = ev.get("fixed").and_then(|f| f.as_str()) {
                                fixed_version = Some(fix.to_string());
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
    }

    let db_sev = v
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(|s| s.as_str());

    let cvss_score = if id.starts_with("MAL-") {
        Some(9.8)
    } else {
        match db_sev {
            Some("CRITICAL") => Some(9.2),
            Some("HIGH") => Some(7.8),
            Some("MODERATE") | Some("MEDIUM") => Some(5.5),
            Some("LOW") => Some(3.1),
            _ => Some(6.5),
        }
    };

    let severity = if id.starts_with("MAL-") {
        "CRITICAL (MALWARE)".to_string()
    } else {
        db_sev.unwrap_or("HIGH").to_string()
    };

    let mut in_kev = kev_set.contains(&id);
    let mut epss_score = epss_map.get(&id).copied();
    for alias in &aliases {
        if kev_set.contains(alias) {
            in_kev = true;
        }
        if let Some(&sc) = epss_map.get(alias) {
            epss_score = Some(epss_score.map_or(sc, |prev| prev.max(sc)));
        }
    }

    VulnerabilityFinding {
        id,
        aliases,
        summary,
        severity,
        cvss_score,
        epss_score,
        in_kev,
        fixed_version,
        reachability,
    }
}

async fn fetch_kev_and_epss(
    client: &reqwest::Client,
    cve_ids: &[String],
) -> (HashSet<String>, HashMap<String, f32>) {
    let mut kev_set = HashSet::new();
    let mut epss_map = HashMap::new();
    if cve_ids.is_empty() {
        return (kev_set, epss_map);
    }

    // Query FIRST EPSS for discovered CVEs (up to 60 CVEs in one comma-separated call)
    let cve_list: Vec<&str> = cve_ids
        .iter()
        .filter(|id| id.starts_with("CVE-"))
        .map(String::as_str)
        .take(60)
        .collect();

    if !cve_list.is_empty() {
        let epss_url = format!(
            "https://api.first.org/data/v1/epss?cve={}",
            cve_list.join(",")
        );
        if let Ok(resp) = client.get(&epss_url).send().await
            && let Ok(val) = resp.json::<Value>().await
            && let Some(data) = val.get("data").and_then(|d| d.as_array())
        {
            for row in data {
                if let (Some(cve), Some(epss_str)) = (
                    row.get("cve").and_then(|c| c.as_str()),
                    row.get("epss").and_then(|e| e.as_str()),
                ) && let Ok(score) = epss_str.parse::<f32>()
                {
                    epss_map.insert(cve.to_string(), score);
                }
            }
        }
    }

    // Lightweight CISA KEV lookup only when CVEs are actually present
    if !cve_list.is_empty() {
        let kev_url =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        if let Ok(resp) = client.get(kev_url).send().await
            && let Ok(val) = resp.json::<Value>().await
            && let Some(vulns) = val.get("vulnerabilities").and_then(|v| v.as_array())
        {
            for item in vulns {
                if let Some(cve) = item.get("cveID").and_then(|c| c.as_str()) {
                    kev_set.insert(cve.to_string());
                }
            }
        }
    }

    (kev_set, epss_map)
}

/// Audits `dg` against local SQLite OSV mirror + (when `!offline_only`) live `OSV.dev /v1/querybatch`,
/// enriching matches with CISA KEV, FIRST EPSS, and AST Reachability Tiers.
pub async fn audit_vulnerabilities(
    dg: &mut DependencyGraph,
    db: &DbPool,
    offline_only: bool,
) -> Result<HashMap<u32, Vec<VulnerabilityFinding>>, String> {
    let client = reqwest::Client::builder()
        .user_agent("DAGUI-Dependencies-Auditor/0.3")
        .build()
        .map_err(|e| format!("Failed to initialize OSV HTTP client: {e}"))?;

    let mut raw_vulns_by_node: HashMap<u32, Vec<Value>> = HashMap::new();
    let mut online_candidates: Vec<(NodeIndex, String, String, String)> = Vec::new();

    for idx in dg.graph.node_indices() {
        let Some(node) = dg.graph.node_weight(idx) else {
            continue;
        };
        if node.depth == 0 || node.is_super_node || node.version == "*" || node.version == "0.0.0" {
            continue;
        }
        let Some(osv_eco) = to_osv_ecosystem(&node.ecosystem) else {
            continue;
        };

        // 1. Check local SQLite OSV mirror / cache first
        let cached_rows = db.get_osv_advisories_for_package(osv_eco, &node.name)?;
        if !cached_rows.is_empty() {
            for payload in cached_rows {
                if let Ok(val) = serde_json::from_str::<Value>(&payload)
                    && osv_json_affects_version(&val, &node.name, &node.version)
                {
                    raw_vulns_by_node
                        .entry(idx.index() as u32)
                        .or_default()
                        .push(val);
                }
            }
            if offline_only {
                continue;
            }
        }

        if !offline_only {
            online_candidates.push((
                idx,
                osv_eco.to_string(),
                node.name.clone(),
                node.version.clone(),
            ));
        }
    }

    // 2. Online batched OSV `/v1/querybatch` (chunks of 500) + `/v1/vulns/{id}` hydration
    if !offline_only && !online_candidates.is_empty() {
        let mut vuln_ids_by_node: Vec<(NodeIndex, String, String, Vec<String>)> = Vec::new();
        let mut unique_ids: HashSet<String> = HashSet::new();

        for chunk in online_candidates.chunks(500) {
            let queries: Vec<OsvSingleQuery> = chunk
                .iter()
                .map(|(_, eco, name, ver)| OsvSingleQuery {
                    package: OsvPkgRef {
                        name: name.clone(),
                        ecosystem: eco.clone(),
                    },
                    version: ver.clone(),
                })
                .collect();

            let Ok(resp) = client
                .post("https://api.osv.dev/v1/querybatch")
                .json(&OsvQueryBatchReq { queries })
                .send()
                .await
            else {
                continue;
            };

            let Ok(batch) = resp.json::<OsvQueryBatchResp>().await else {
                continue;
            };

            for (item, (idx, eco, name, _)) in batch.results.into_iter().zip(chunk.iter()) {
                if !item.vulns.is_empty() {
                    let ids: Vec<String> = item.vulns.into_iter().map(|v| v.id).collect();
                    for id in &ids {
                        unique_ids.insert(id.clone());
                    }
                    vuln_ids_by_node.push((*idx, eco.clone(), name.clone(), ids));
                }
            }
        }

        let mut hydrated: HashMap<String, Value> = HashMap::new();
        for vuln_id in unique_ids {
            let url = format!("https://api.osv.dev/v1/vulns/{vuln_id}");
            if let Ok(resp) = client.get(&url).send().await
                && let Ok(val) = resp.json::<Value>().await
            {
                hydrated.insert(vuln_id, val);
            }
        }

        let mut db_rows: Vec<(String, String, String, String)> = Vec::new();
        for (idx, eco, name, ids) in vuln_ids_by_node {
            let entry = raw_vulns_by_node.entry(idx.index() as u32).or_default();
            entry.clear(); // Prefer fresh hydrated online results over older cached rows
            for id in ids {
                if let Some(val) = hydrated.get(&id) {
                    entry.push(val.clone());
                    if let Ok(raw_str) = serde_json::to_string(val) {
                        db_rows.push((eco.clone(), name.clone(), id, raw_str));
                    }
                }
            }
        }
        let _ = db.upsert_osv_advisories(&db_rows);
    }

    // 3. Collect CVE aliases for KEV + EPSS enrichment
    let mut all_cve_ids: Vec<String> = Vec::new();
    for vulns in raw_vulns_by_node.values() {
        for v in vulns {
            if let Some(id) = v.get("id").and_then(|s| s.as_str())
                && id.starts_with("CVE-")
            {
                all_cve_ids.push(id.to_string());
            }
            if let Some(aliases) = v.get("aliases").and_then(|a| a.as_array()) {
                for al in aliases {
                    if let Some(s) = al.as_str()
                        && s.starts_with("CVE-")
                    {
                        all_cve_ids.push(s.to_string());
                    }
                }
            }
        }
    }
    all_cve_ids.sort_unstable();
    all_cve_ids.dedup();

    let (kev_set, epss_map) = if offline_only {
        (HashSet::new(), HashMap::new())
    } else {
        fetch_kev_and_epss(&client, &all_cve_ids).await
    };

    // 4. Materialize `VulnerabilityFinding`s and annotate graph nodes
    let mut findings_by_node: HashMap<u32, Vec<VulnerabilityFinding>> = HashMap::new();
    for idx in dg.graph.node_indices() {
        let key = idx.index() as u32;
        let reach = determine_reachability(dg, idx);
        let findings: Vec<VulnerabilityFinding> = raw_vulns_by_node
            .get(&key)
            .map(|list| {
                list.iter()
                    .map(|v| parse_osv_finding(v, reach, &kev_set, &epss_map))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(node) = dg.graph.node_weight_mut(idx) {
            node.vuln_count = findings.len() as u16;
            node.max_cvss = findings
                .iter()
                .filter_map(|f| f.cvss_score)
                .fold(0.0f32, f32::max);
            node.in_kev = findings.iter().any(|f| f.in_kev);
            node.epss_max = findings
                .iter()
                .filter_map(|f| f.epss_score)
                .fold(0.0f32, f32::max);
            if node.in_kev || node.max_cvss >= 7.0 {
                node.risk_tier = node.risk_tier.max(2);
            } else if node.vuln_count > 0 {
                node.risk_tier = node.risk_tier.max(1);
            }
        }

        if !findings.is_empty() {
            findings_by_node.insert(key, findings);
        }
    }

    Ok(findings_by_node)
}

/// Pure-Rust ZIP Central Directory + Local Header extractor using `flate2::read::DeflateDecoder`.
/// Extracts `.json` files from an in-memory OSV `all.zip` buffer into SQLite WAL.
pub fn import_osv_zip_bytes(
    ecosystem_label: &str,
    zip_bytes: &[u8],
    db: &DbPool,
) -> Result<u32, String> {
    // Locate End of Central Directory (EOCD) signature `0x06054b50` scanning from end
    let min_eocd = 22usize;
    if zip_bytes.len() < min_eocd {
        return Err("Invalid OSV zip archive (too small)".to_string());
    }

    let search_start = zip_bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (search_start..=zip_bytes.len() - min_eocd).rev() {
        if zip_bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_pos = Some(pos);
            break;
        }
    }
    let eocd =
        eocd_pos.ok_or_else(|| "ZIP End-of-Central-Directory signature not found".to_string())?;

    let total_entries =
        u16::from_le_bytes(zip_bytes[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let cd_offset =
        u32::from_le_bytes(zip_bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;

    let mut cursor = cd_offset;
    let mut batch: Vec<(String, String, String, String)> = Vec::with_capacity(1024);
    let mut total_indexed = 0u32;

    for _ in 0..total_entries {
        if cursor + 46 > zip_bytes.len()
            || zip_bytes[cursor..cursor + 4] != [0x50, 0x4b, 0x01, 0x02]
        {
            break;
        }
        let compression =
            u16::from_le_bytes(zip_bytes[cursor + 10..cursor + 12].try_into().unwrap());
        let comp_size =
            u32::from_le_bytes(zip_bytes[cursor + 20..cursor + 24].try_into().unwrap()) as usize;
        let name_len =
            u16::from_le_bytes(zip_bytes[cursor + 28..cursor + 30].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(zip_bytes[cursor + 30..cursor + 32].try_into().unwrap()) as usize;
        let comment_len =
            u16::from_le_bytes(zip_bytes[cursor + 32..cursor + 34].try_into().unwrap()) as usize;
        let local_hdr_off =
            u32::from_le_bytes(zip_bytes[cursor + 42..cursor + 46].try_into().unwrap()) as usize;

        let name_end = cursor + 46 + name_len;
        if name_end > zip_bytes.len() {
            break;
        }
        let file_name = std::str::from_utf8(&zip_bytes[cursor + 46..name_end]).unwrap_or("");
        cursor = name_end + extra_len + comment_len;

        if !file_name.ends_with(".json") || local_hdr_off + 30 > zip_bytes.len() {
            continue;
        }

        let l_name_len = u16::from_le_bytes(
            zip_bytes[local_hdr_off + 26..local_hdr_off + 28]
                .try_into()
                .unwrap(),
        ) as usize;
        let l_extra_len = u16::from_le_bytes(
            zip_bytes[local_hdr_off + 28..local_hdr_off + 30]
                .try_into()
                .unwrap(),
        ) as usize;
        let data_start = local_hdr_off + 30 + l_name_len + l_extra_len;
        let data_end = data_start.saturating_add(comp_size);
        if data_end > zip_bytes.len() {
            continue;
        }

        let slice = &zip_bytes[data_start..data_end];
        let mut json_str = String::new();
        let ok = match compression {
            0 => {
                if let Ok(s) = std::str::from_utf8(slice) {
                    json_str.push_str(s);
                    true
                } else {
                    false
                }
            }
            8 => DeflateDecoder::new(slice)
                .read_to_string(&mut json_str)
                .is_ok(),
            _ => false,
        };
        if !ok {
            continue;
        }

        if let Ok(val) = serde_json::from_str::<Value>(&json_str) {
            let Some(adv_id) = val.get("id").and_then(|s| s.as_str()) else {
                continue;
            };
            if let Some(affected) = val.get("affected").and_then(|a| a.as_array()) {
                for aff in affected {
                    if let Some(pkg_name) = aff
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(|n| n.as_str())
                    {
                        batch.push((
                            ecosystem_label.to_string(),
                            pkg_name.to_string(),
                            adv_id.to_string(),
                            json_str.clone(),
                        ));
                        total_indexed += 1;
                    }
                }
            }
        }

        if batch.len() >= 1000 {
            db.upsert_osv_advisories(&batch)?;
            batch.clear();
        }
    }

    if !batch.is_empty() {
        db.upsert_osv_advisories(&batch)?;
    }

    Ok(total_indexed)
}

/// Downloads `https://osv-vulnerabilities.storage.googleapis.com/{Ecosystem}/all.zip`
/// and indexes all advisories into the embedded SQLite WAL mirror for air-gapped offline scanning.
pub async fn sync_osv_offline_ecosystem(ecosystem: &str, db: &DbPool) -> Result<u32, String> {
    let bucket_eco = to_osv_bucket_ecosystem(ecosystem)
        .ok_or_else(|| format!("Unsupported OSV ecosystem '{ecosystem}'"))?;
    let url = format!("https://osv-vulnerabilities.storage.googleapis.com/{bucket_eco}/all.zip");

    let client = reqwest::Client::builder()
        .user_agent("DAGUI-Dependencies-Auditor/0.3")
        .build()
        .map_err(|e| format!("Failed to create HTTP client: {e}"))?;

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Failed to download OSV archive {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("OSV mirror download returned {}", resp.status()));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading OSV archive body: {e}"))?;

    let db_clone = db.clone();
    let eco_owned = bucket_eco.to_string();
    tokio::task::spawn_blocking(move || import_osv_zip_bytes(&eco_owned, &bytes, &db_clone))
        .await
        .map_err(|e| format!("OSV zip indexing task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    #[test]
    fn matches_osv_version_ranges_and_imports_zip_into_sqlite() {
        let sample_adv = serde_json::json!({
            "id": "GHSA-test-1234",
            "aliases": ["CVE-2026-9999"],
            "summary": "Buffer overflow in demo-pkg",
            "database_specific": { "severity": "CRITICAL" },
            "affected": [{
                "package": { "ecosystem": "npm", "name": "demo-pkg" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{ "introduced": "1.0.0" }, { "fixed": "1.2.5" }]
                }]
            }]
        });

        assert!(osv_json_affects_version(&sample_adv, "demo-pkg", "1.2.0"));
        assert!(!osv_json_affects_version(&sample_adv, "demo-pkg", "1.2.5"));

        // Construct a minimal valid Deflate ZIP archive containing `GHSA-test-1234.json`
        let json_bytes = serde_json::to_vec(&sample_adv).unwrap();
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&json_bytes).unwrap();
        let compressed = encoder.finish().unwrap();

        let fname = b"GHSA-test-1234.json";
        let mut zip_buf: Vec<u8> = Vec::new();
        // Local file header
        zip_buf.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        zip_buf.extend_from_slice(&20u16.to_le_bytes()); // version
        zip_buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip_buf.extend_from_slice(&8u16.to_le_bytes()); // deflate
        zip_buf.extend_from_slice(&0u32.to_le_bytes()); // mtime/mdate
        zip_buf.extend_from_slice(&0u32.to_le_bytes()); // crc32
        zip_buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        zip_buf.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        zip_buf.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(fname);
        zip_buf.extend_from_slice(&compressed);

        let cd_offset = zip_buf.len() as u32;
        // Central directory header
        zip_buf.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        zip_buf.extend_from_slice(&20u16.to_le_bytes());
        zip_buf.extend_from_slice(&20u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&8u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u32.to_le_bytes());
        zip_buf.extend_from_slice(&0u32.to_le_bytes());
        zip_buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        zip_buf.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        zip_buf.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u32.to_le_bytes());
        zip_buf.extend_from_slice(&0u32.to_le_bytes()); // local header offset = 0
        zip_buf.extend_from_slice(fname);
        let cd_size = (zip_buf.len() as u32) - cd_offset;

        // EOCD
        zip_buf.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());
        zip_buf.extend_from_slice(&1u16.to_le_bytes());
        zip_buf.extend_from_slice(&1u16.to_le_bytes());
        zip_buf.extend_from_slice(&cd_size.to_le_bytes());
        zip_buf.extend_from_slice(&cd_offset.to_le_bytes());
        zip_buf.extend_from_slice(&0u16.to_le_bytes());

        let db = DbPool::open_in_memory().unwrap();
        let indexed = import_osv_zip_bytes("npm", &zip_buf, &db).unwrap();
        assert_eq!(indexed, 1);
        assert_eq!(db.osv_mirror_count(Some("npm")).unwrap(), 1);
    }
}
