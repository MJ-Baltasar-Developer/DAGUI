use auditor_core::{DependencyGraph, LeakageSignal};
use auditor_db::{CachedMetadataRow, DbPool};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use yara_x::{Compiler, Rules, Scanner};

use crate::compute_node_pin_sha256;

const GUARDDOG_YARA_RULES: &str = r#"
import "math"

rule CAP_NETWORK_EGRESS {
    strings:
        $a1 = "fetch(" ascii
        $a2 = "XMLHttpRequest" ascii
        $a3 = "http.request" ascii
        $a4 = "https.request" ascii
        $a5 = "reqwest::" ascii
        $a6 = "urllib.request" ascii
    condition:
        any of them
}

rule CAP_PROCESS_SHELL_EXEC {
    strings:
        $p1 = "child_process" ascii
        $p2 = "execSync(" ascii
        $p3 = "spawnSync(" ascii
        $p4 = "std::process::Command" ascii
        $p5 = "subprocess.Popen" ascii
        $p6 = "os.system(" ascii
    condition:
        any of them
}

rule CAP_ENV_VARS_READ {
    strings:
        $e1 = "process.env" ascii
        $e2 = "std::env::var" ascii
        $e3 = "os.environ" ascii
    condition:
        any of them
}

rule CAP_DYNAMIC_CODE_EVAL {
    strings:
        $d1 = "eval(" ascii
        $d2 = "new Function(" ascii
    condition:
        any of them
}

rule CAP_NATIVE_FFI {
    strings:
        $f1 = "dlopen" ascii
        $f2 = "libloading::" ascii
        $f3 = "ctypes.CDLL" ascii
        $f4 = "node-gyp" ascii
    condition:
        any of them
}

rule THREAT_WEBHOOK_EXFILTRATION {
    strings:
        $w1 = "discord.com/api/webhooks/" ascii nocase
        $w2 = "discordapp.com/api/webhooks/" ascii nocase
        $w3 = "api.telegram.org/bot" ascii nocase
        $w4 = "oastify.com" ascii nocase
        $w5 = "pipedream.net" ascii nocase
        $w6 = "webhook.site" ascii nocase
    condition:
        any of them
}

rule THREAT_CREDENTIAL_FILE_HARVEST {
    strings:
        $c1 = ".npmrc" ascii
        $c2 = ".ssh/id_rsa" ascii
        $c3 = ".aws/credentials" ascii
        $c4 = "AWS_SECRET_ACCESS_KEY" ascii
    condition:
        any of them
}

rule THREAT_OBFUSCATED_BASE64_EVAL {
    strings:
        $b1 = "Buffer.from(" ascii
        $b2 = "base64" ascii
        $b3 = "eval(" ascii
    condition:
        all of them and math.entropy(0, filesize) > 5.4
}
"#;

static COMPILED_RULES: OnceLock<Rules> = OnceLock::new();

fn yara_rules() -> &'static Rules {
    COMPILED_RULES.get_or_init(|| {
        let mut compiler = Compiler::new();
        compiler
            .add_source(GUARDDOG_YARA_RULES)
            .expect("built-in GuardDog YARA-X rules must compile");
        compiler.build()
    })
}

fn rule_metadata(rule_ident: &str) -> LeakageSignal {
    match rule_ident {
        "CAP_NETWORK_EGRESS" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Capability".to_string(),
            description: "Contains outbound HTTP / network client calls".to_string(),
            is_threat: false,
        },
        "CAP_PROCESS_SHELL_EXEC" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Capability".to_string(),
            description: "Spawns child processes or shell commands".to_string(),
            is_threat: false,
        },
        "CAP_ENV_VARS_READ" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Capability".to_string(),
            description: "Reads host environment variables".to_string(),
            is_threat: false,
        },
        "CAP_DYNAMIC_CODE_EVAL" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Capability".to_string(),
            description: "Uses dynamic JS code evaluation (eval / new Function)".to_string(),
            is_threat: false,
        },
        "CAP_NATIVE_FFI" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Capability".to_string(),
            description: "Loads native dynamic libraries or FFI bindings".to_string(),
            is_threat: false,
        },
        "THREAT_WEBHOOK_EXFILTRATION" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Threat Alert".to_string(),
            description: "Hardcoded Discord / Telegram / webhook exfiltration endpoint detected"
                .to_string(),
            is_threat: true,
        },
        "THREAT_CREDENTIAL_FILE_HARVEST" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Threat Alert".to_string(),
            description: "References sensitive credential files (.npmrc, .ssh/id_rsa, AWS keys)"
                .to_string(),
            is_threat: true,
        },
        "THREAT_OBFUSCATED_BASE64_EVAL" => LeakageSignal {
            rule_id: rule_ident.to_string(),
            category: "Threat Alert".to_string(),
            description: "High-entropy obfuscated payload combined with base64 decode + eval()"
                .to_string(),
            is_threat: true,
        },
        other => LeakageSignal {
            rule_id: other.to_string(),
            category: "Capability".to_string(),
            description: format!("Matched static behavioral rule {other}"),
            is_threat: other.starts_with("THREAT_"),
        },
    }
}

/// Scans a single byte slice with the compiled GuardDog YARA-X ruleset.
pub fn scan_bytes_with_yara(data: &[u8]) -> Vec<LeakageSignal> {
    let rules = yara_rules();
    let mut scanner = Scanner::new(rules);
    let Ok(results) = scanner.scan(data) else {
        return Vec::new();
    };
    results
        .matching_rules()
        .map(|r| rule_metadata(r.identifier()))
        .collect()
}

fn scan_installed_package_dir(pkg_dir: &Path) -> Vec<LeakageSignal> {
    if !pkg_dir.is_dir() {
        return Vec::new();
    }

    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack = vec![pkg_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if files.len() >= 24 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let fname = entry.file_name();
            let name_str = fname.to_str().unwrap_or("");
            if p.is_dir() {
                if name_str != "node_modules" && name_str != "test" && name_str != "docs" {
                    stack.push(p);
                }
            } else {
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                if (matches!(ext, "js" | "cjs" | "mjs" | "py" | "rs" | "sh" | "bat")
                    || name_str == "package.json")
                    && let Ok(meta) = entry.metadata()
                    && meta.len() <= 512_000
                {
                    files.push(p);
                }
            }
        }
    }

    let mut seen_ids = std::collections::HashSet::new();
    let mut out = Vec::new();
    let rules = yara_rules();
    let mut scanner = Scanner::new(rules);

    for f in files {
        let Ok(bytes) = std::fs::read(&f) else {
            continue;
        };
        if let Ok(res) = scanner.scan(&bytes) {
            for r in res.matching_rules() {
                let id = r.identifier().to_string();
                if seen_ids.insert(id.clone()) {
                    out.push(rule_metadata(&id));
                }
            }
        }
    }

    out
}

fn deps_dev_system(eco: &str) -> Option<&'static str> {
    match eco {
        "cargo" => Some("CARGO"),
        "npm" => Some("NPM"),
        "pypi" => Some("PYPI"),
        "golang" => Some("GO"),
        _ => None,
    }
}

/// Hydrates license & deprecation metadata from `deps.dev` v3alpha for direct + missing-license
/// packages (with 24h SQLite caching so repeated audits are instant).
pub async fn hydrate_deps_dev_metadata(dg: &mut DependencyGraph, db: &DbPool, offline_only: bool) {
    let client = reqwest::Client::builder()
        .user_agent("DAGUI-Dependencies-Auditor/0.3")
        .build()
        .ok();

    for idx in dg.graph.node_indices() {
        let (purl, eco, name, version, needs_fetch) = {
            let Some(n) = dg.graph.node_weight(idx) else {
                continue;
            };
            if n.depth == 0 || n.is_super_node || n.version == "*" || n.version == "0.0.0" {
                continue;
            }
            let needs = n.declared_license.is_none() || n.depth == 1;
            (
                n.purl.clone(),
                n.ecosystem.clone(),
                n.name.clone(),
                n.version.clone(),
                needs,
            )
        };

        if let Ok(Some(cached)) = db.get_cached_metadata(&purl, 86_400) {
            if let Some(n) = dg.graph.node_weight_mut(idx) {
                if n.declared_license.is_none() {
                    n.declared_license = cached.declared_license;
                }
                if cached.is_deprecated {
                    n.is_deprecated = true;
                }
                if cached.summary.is_some() {
                    n.summary = cached.summary;
                }
            }
            continue;
        }

        if offline_only || !needs_fetch {
            continue;
        }

        // Cap online deps.dev calls per audit to keep scans snappy (<3s)
        if idx.index() > 85 {
            continue;
        }

        let Some(ref http) = client else { continue };
        let Some(sys) = deps_dev_system(&eco) else {
            continue;
        };
        let encoded_name = name.replace('/', "%2F");
        let url = format!(
            "https://api.deps.dev/v3alpha/systems/{sys}/packages/{encoded_name}/versions/{version}"
        );

        let Ok(resp) = http.get(&url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(val) = resp.json::<Value>().await else {
            continue;
        };

        let licenses: Vec<String> = val
            .get("licenses")
            .and_then(|l| l.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let license_expr = if licenses.is_empty() {
            None
        } else {
            Some(licenses.join(" AND "))
        };
        let is_deprecated = val
            .get("isDeprecated")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

        let row = CachedMetadataRow {
            purl: purl.clone(),
            declared_license: license_expr.clone(),
            is_deprecated,
            is_malicious: false,
            summary: None,
        };
        let _ = db.put_cached_metadata(&row);

        if let Some(n) = dg.graph.node_weight_mut(idx) {
            if n.declared_license.is_none() {
                n.declared_license = license_expr;
            }
            if is_deprecated {
                n.is_deprecated = true;
            }
        }
    }
}

/// Runs parallel YARA-X behavioral scanning + lockfile hygiene checks and applies
/// SHA-256 hash-pinned approvals from SQLite.
pub fn scan_behavioral_leakage(
    dg: &mut DependencyGraph,
    project_dir: Option<&Path>,
    approvals: &HashMap<(String, String), (String, String)>,
) -> HashMap<u32, Vec<LeakageSignal>> {
    let indices: Vec<usize> = (0..dg.graph.node_count()).collect();
    let nodes_snapshot: Vec<_> = dg.graph.node_weights().cloned().collect();

    let scanned: Vec<(usize, Vec<LeakageSignal>)> = indices
        .into_par_iter()
        .map(|i| {
            let n = &nodes_snapshot[i];
            if n.depth == 0 || n.is_super_node {
                return (i, Vec::new());
            }

            let mut signals = Vec::new();

            if n.has_install_script {
                signals.push(LeakageSignal {
                    rule_id: "SUPPLY_INSTALL_SCRIPT".to_string(),
                    category: "Supply-Chain".to_string(),
                    description:
                        "Executes preinstall / install / postinstall lifecycle scripts during install"
                            .to_string(),
                    is_threat: false,
                });
            }
            if n.is_git_or_tarball {
                signals.push(LeakageSignal {
                    rule_id: "SUPPLY_UNPINNED_URL".to_string(),
                    category: "Threat Alert".to_string(),
                    description:
                        "Resolved via direct git+ or external tarball URL instead of standard registry"
                            .to_string(),
                    is_threat: true,
                });
            }

            if let Some(root) = project_dir {
                if n.ecosystem == "npm" {
                    let pkg_dir = root.join("node_modules").join(&n.name);
                    signals.extend(scan_installed_package_dir(&pkg_dir));
                } else if n.ecosystem == "pypi" {
                    let venv_dir = root
                        .join(".venv")
                        .join("Lib")
                        .join("site-packages")
                        .join(n.name.replace('-', "_"));
                    signals.extend(scan_installed_package_dir(&venv_dir));
                }
            }

            (i, signals)
        })
        .collect();

    let mut out = HashMap::new();
    for (i, signals) in scanned {
        if let Some(node) = dg.graph.node_weight_mut(petgraph::graph::NodeIndex::new(i)) {
            let pin = compute_node_pin_sha256(node);
            let approved = approvals
                .get(&(node.purl.clone(), "leakage".to_string()))
                .map(|(saved_sha, _)| saved_sha == &pin)
                .unwrap_or(false);

            let threats = signals.iter().filter(|s| s.is_threat).count() as u16;
            let caps = signals.iter().filter(|s| !s.is_threat).count() as u16;
            node.threat_count = threats;
            node.capability_count = caps;
            node.leakage_approved = approved;

            if !approved && threats > 0 {
                node.risk_tier = node.risk_tier.max(2);
            } else if node.has_install_script {
                node.risk_tier = node.risk_tier.max(1);
            }

            if !signals.is_empty() {
                out.insert(i as u32, signals);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yara_x_distinguishes_capabilities_from_exfiltration_threats() {
        let benign =
            b"export async function load() { return await fetch('https://api.example.com'); }";
        let benign_hits = scan_bytes_with_yara(benign);
        assert!(
            benign_hits
                .iter()
                .any(|s| s.rule_id == "CAP_NETWORK_EGRESS" && !s.is_threat)
        );
        assert!(!benign_hits.iter().any(|s| s.is_threat));

        let malicious =
            b"const url = 'https://discord.com/api/webhooks/1234/abcd'; fs.readFileSync('.npmrc');";
        let threat_hits = scan_bytes_with_yara(malicious);
        assert!(
            threat_hits
                .iter()
                .any(|s| s.rule_id == "THREAT_WEBHOOK_EXFILTRATION" && s.is_threat)
        );
        assert!(
            threat_hits
                .iter()
                .any(|s| s.rule_id == "THREAT_CREDENTIAL_FILE_HARVEST" && s.is_threat)
        );
    }
}
