use auditor_core::AlternativeRecommendation;
use auditor_db::DbPool;
use serde_json::Value;
use std::time::Duration;

use crate::health::{current_epoch_days, ecosystems_registry, parse_iso_date_to_days};

const POLITE_USER_AGENT: &str = "DAGUI-Dependencies-Auditor/0.4 (mailto:auditor@dagui.local)";

struct CuratedEntry {
    ecosystem: &'static str,
    source_pkg: &'static str,
    target_name: &'static str,
    category: &'static str,
    reason: &'static str,
    caveat: &'static str,
    repo_url: Option<&'static str>,
}

/// Tier 1 deterministic replacement manifests across all 4 MVP ecosystems:
/// JS/TS (`e18e`), Rust (`blessed.rs` / RustSec), Python, and Go.
const CURATED_REPLACEMENTS: &[CuratedEntry] = &[
    // --- JS / TS (e18e / module-replacements) ---
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "node-fetch",
        target_name: "Native fetch() / undici",
        category: "Native Platform",
        reason: "Node.js 18+ includes standards-compliant global fetch() backed by undici with zero extra dependencies.",
        caveat: "Minor differences in custom HTTP agent options; use undici Dispatcher if custom TLS agents are needed.",
        repo_url: Some("https://github.com/nodejs/undici"),
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "rimraf",
        target_name: "fs.rm(path, { recursive: true, force: true })",
        category: "Native Platform",
        reason: "Built into Node.js 14.14+ standard library; eliminates transitive glob/minimatch bloat.",
        caveat: "Set maxRetries option on Windows if deleting files under antivirus scanning.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "uuid",
        target_name: "crypto.randomUUID()",
        category: "Native Platform",
        reason: "Native Web Crypto & Node.js API for UUID v4 generation with zero package overhead.",
        caveat: "Keep uuid only if you specifically require UUID v1, v3, v5, or v7.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "moment",
        target_name: "date-fns / Temporal",
        category: "Modern Replacement",
        reason: "Moment.js is in legacy maintenance mode and ships large non-tree-shakeable locale bundles.",
        caveat: "date-fns uses immutable pure functions rather than mutable Moment wrappers.",
        repo_url: Some("https://github.com/date-fns/date-fns"),
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "request",
        target_name: "Native fetch() / undici",
        category: "Deprecated Replacement",
        reason: "The `request` package is officially deprecated and carries unpatched transitive vulnerabilities.",
        caveat: "Callback-based API must be migrated to async/await Promises.",
        repo_url: Some("https://github.com/nodejs/undici"),
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "lodash",
        target_name: "es-toolkit / Native ES2022",
        category: "Performance / Size",
        reason: "es-toolkit provides modern tree-shakeable TypeScript utilities up to 97% smaller than lodash.",
        caveat: "Verify edge-case deep-merge behaviors if migrating from lodash.merge.",
        repo_url: Some("https://github.com/toss/es-toolkit"),
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "chalk",
        target_name: "picocolors / util.styleText",
        category: "Micro-Utility",
        reason: "picocolors is ~14x smaller with zero dependencies; Node 20.12+ also includes built-in util.styleText.",
        caveat: "Does not support 24-bit RGB/hex truecolor chaining out of the box.",
        repo_url: Some("https://github.com/alexeyraspopov/picocolors"),
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "mkdirp",
        target_name: "fs.mkdir(path, { recursive: true })",
        category: "Native Platform",
        reason: "Built directly into Node.js fs/promises with zero dependency footprint.",
        caveat: "None for standard recursive directory creation.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "is-number",
        target_name: "Inline typeof x === 'number'",
        category: "Micro-Utility",
        reason: "Trivial 1-line check that avoids adding an external supply-chain dependency.",
        caveat: "Check Number.isFinite() if rejecting NaN and Infinity.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "is-odd",
        target_name: "Inline (n % 2 !== 0)",
        category: "Micro-Utility",
        reason: "Trivial arithmetic expression; eliminates unnecessary transitive chain.",
        caveat: "Validate integer input if parsing strings.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "npm",
        source_pkg: "axios",
        target_name: "ky / Native fetch()",
        category: "Modern Replacement",
        reason: "Native fetch() or ky reduces bundle size and avoids Node-specific adapter bloat.",
        caveat: "Interceptors and automatic JSON error throwing require a thin wrapper or ky.",
        repo_url: Some("https://github.com/sindresorhus/ky"),
    },
    // --- Rust (blessed.rs / RustSec unmaintained successors) ---
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "native-tls",
        target_name: "rustls",
        category: "Memory Safety",
        reason: "Pure-Rust TLS implementation avoiding OpenSSL/C ABI vulnerabilities and cross-compilation headaches.",
        caveat: "Use rustls-platform-verifier or webpki-roots for certificate validation.",
        repo_url: Some("https://github.com/rustls/rustls"),
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "lazy_static",
        target_name: "std::sync::OnceLock",
        category: "Stdlib Replacement",
        reason: "Stabilized in Rust 1.70 standard library; eliminates macro crate dependency.",
        caveat: "Use std::sync::LazyLock (Rust 1.80+) for a drop-in lazy initializer.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "once_cell",
        target_name: "std::sync::OnceLock / LazyLock",
        category: "Stdlib Replacement",
        reason: "Core OnceLock and LazyLock types are now built directly into the Rust standard library.",
        caveat: "Keep once_cell only if you need fallible get_or_try_init before std stabilization.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "failure",
        target_name: "thiserror / anyhow",
        category: "Deprecated Replacement",
        reason: "The `failure` crate is officially deprecated in favor of standard std::error::Error derives.",
        caveat: "Use thiserror for library error enums and anyhow for application binaries.",
        repo_url: Some("https://github.com/dtolnay/thiserror"),
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "error-chain",
        target_name: "thiserror / anyhow",
        category: "Deprecated Replacement",
        reason: "error-chain is unmaintained and slows compile times with heavy macro expansion.",
        caveat: "Replace error_chain! blocks with #[derive(thiserror::Error)].",
        repo_url: Some("https://github.com/dtolnay/thiserror"),
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "serde_yaml",
        target_name: "serde_yml / saphyr",
        category: "Unmaintained Successor",
        reason: "Original serde_yaml was archived by its author (RUSTSEC-2024-0320).",
        caveat: "Review YAML 1.2 edge cases when switching parsers.",
        repo_url: Some("https://github.com/saphyr-rs/saphyr"),
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "log",
        target_name: "tracing",
        category: "Modern Observability",
        reason: "Provides structured, async-aware spans and diagnostics while staying compatible with log.",
        caveat: "Keep `log` if writing a minimal no-std library with zero runtime overhead.",
        repo_url: Some("https://github.com/tokio-rs/tracing"),
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "atty",
        target_name: "std::io::IsTerminal",
        category: "RustSec Replacement",
        reason: "atty has an unmaintained/unsound advisory (RUSTSEC-2021-0145); IsTerminal is in Rust 1.70+ stdlib.",
        caveat: "Import std::io::IsTerminal and call io::stdout().is_terminal().",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "cargo",
        source_pkg: "structopt",
        target_name: "clap (derive feature)",
        category: "Modern Replacement",
        reason: "structopt has been merged directly into clap v4+ derive macros.",
        caveat: "Update #[structopt(...)] attributes to #[arg(...)] / #[command(...)].",
        repo_url: Some("https://github.com/clap-rs/clap"),
    },
    // --- Python ---
    CuratedEntry {
        ecosystem: "pypi",
        source_pkg: "requests",
        target_name: "httpx",
        category: "Modern Replacement",
        reason: "Supports HTTP/2, full async/await, and strict type annotations with a requests-compatible API.",
        caveat: "Default timeout and redirect-following behavior is stricter than requests.",
        repo_url: Some("https://github.com/encode/httpx"),
    },
    CuratedEntry {
        ecosystem: "pypi",
        source_pkg: "flake8",
        target_name: "ruff",
        category: "Rust-Backed Tooling",
        reason: "Replaces flake8, isort, and pyupgrade in a single Rust binary running 10-100x faster.",
        caveat: "Custom third-party flake8 plugins should be checked against Ruff's built-in rule set.",
        repo_url: Some("https://github.com/astral-sh/ruff"),
    },
    CuratedEntry {
        ecosystem: "pypi",
        source_pkg: "black",
        target_name: "ruff format",
        category: "Rust-Backed Tooling",
        reason: "Drop-in Black-compatible formatter written in Rust with unified lint+format configuration.",
        caveat: "Minor edge-case formatting differences (<1%) on complex multiline expressions.",
        repo_url: Some("https://github.com/astral-sh/ruff"),
    },
    CuratedEntry {
        ecosystem: "pypi",
        source_pkg: "pyyaml",
        target_name: "ruamel.yaml / yaml.safe_load",
        category: "Security / YAML 1.2",
        reason: "Supports YAML 1.2, preserves comments, and avoids unsafe default loader pitfalls.",
        caveat: "Always enforce safe loading if remaining on PyYAML.",
        repo_url: Some("https://sourceforge.net/projects/ruamel-yaml/"),
    },
    CuratedEntry {
        ecosystem: "pypi",
        source_pkg: "six",
        target_name: "Native Python 3",
        category: "Legacy Removal",
        reason: "Python 2 reached EOL in 2020; `six` compatibility shims are no longer needed.",
        caveat: "Run pyupgrade or ruff UP rules to automate removal.",
        repo_url: None,
    },
    // --- Go ---
    CuratedEntry {
        ecosystem: "golang",
        source_pkg: "github.com/pkg/errors",
        target_name: "stdlib errors / fmt.Errorf(\"%w\")",
        category: "Stdlib Replacement",
        reason: "github.com/pkg/errors is archived; Go 1.13+ standard library supports native error wrapping.",
        caveat: "Stack traces are not captured by default in stdlib errors.",
        repo_url: None,
    },
    CuratedEntry {
        ecosystem: "golang",
        source_pkg: "github.com/satori/go.uuid",
        target_name: "github.com/google/uuid",
        category: "Security / Maintained",
        reason: "satori/go.uuid is unmaintained and had historical predictability bugs.",
        caveat: "google/uuid returns (UUID, error) from NewRandom() or panics on New().",
        repo_url: Some("https://github.com/google/uuid"),
    },
    CuratedEntry {
        ecosystem: "golang",
        source_pkg: "github.com/dgrijalva/jwt-go",
        target_name: "github.com/golang-jwt/jwt/v5",
        category: "Security Successor",
        reason: "Original dgrijalva/jwt-go is archived with unpatched CVE-2020-26160.",
        caveat: "Update import path and RegisteredClaims struct fields for v5.",
        repo_url: Some("https://github.com/golang-jwt/jwt"),
    },
    CuratedEntry {
        ecosystem: "golang",
        source_pkg: "github.com/sirupsen/logrus",
        target_name: "log/slog (Go 1.21+ stdlib)",
        category: "Stdlib Replacement",
        reason: "Logrus is in maintenance mode; Go 1.21+ includes structured logging directly in log/slog.",
        caveat: "Migrate custom hooks to slog.Handler wrappers.",
        repo_url: None,
    },
];

fn normalize_eco(eco: &str) -> &'static str {
    match eco.to_lowercase().as_str() {
        "npm" | "js" | "ts" => "npm",
        "cargo" | "rust" => "cargo",
        "pypi" | "python" => "pypi",
        "golang" | "go" => "golang",
        _ => "other",
    }
}

/// Tier 1 (Zero-Latency): Looks up deterministic curated replacements for a package.
pub fn curated_alternatives_for_node(
    ecosystem: &str,
    name: &str,
) -> Vec<AlternativeRecommendation> {
    let eco = normalize_eco(ecosystem);
    let lower = name.to_lowercase();
    CURATED_REPLACEMENTS
        .iter()
        .filter(|e| e.ecosystem == eco && e.source_pkg == lower)
        .map(|e| AlternativeRecommendation {
            tier: 1,
            target_name: e.target_name.to_string(),
            ecosystem: eco.to_string(),
            category: e.category.to_string(),
            reason: e.reason.to_string(),
            caveat: Some(e.caveat.to_string()),
            age_days: None,
            dependents_count: None,
            repo_url: e.repo_url.map(|s| s.to_string()),
            verified_anti_slopsquat: true,
        })
        .collect()
}

/// Candidate package record evaluated by the Anti-Slopsquatting verification gate.
#[derive(Debug, Clone)]
pub struct PeerCandidate {
    pub name: String,
    pub ecosystem: String,
    pub description: Option<String>,
    pub age_days: Option<u32>,
    pub dependents_count: u32,
    pub downloads: u64,
    pub repo_url: Option<String>,
    pub is_deprecated: bool,
    pub has_malicious_advisory: bool,
}

/// Hard Anti-Slopsquatting Gate:
/// Rejects hallucinated, newly-registered (<90 days), unverified, deprecated, low-adoption,
/// or malware-flagged packages before they can ever be recommended to a developer.
pub fn passes_anti_slopsquat_gate(c: &PeerCandidate) -> bool {
    let age_ok = c.age_days.is_some_and(|d| d >= 90);
    let adoption_ok = c.dependents_count >= 5 || c.downloads >= 1_000;
    let repo_ok = c
        .repo_url
        .as_deref()
        .is_some_and(|u| u.starts_with("http://") || u.starts_with("https://"));
    age_ok && adoption_ok && repo_ok && !c.is_deprecated && !c.has_malicious_advisory
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Tier 2 (Live Registry-Verified Peer Discovery):
/// Queries `packages.ecosyste.ms` for same-ecosystem peers and enforces the hard
/// anti-slopsquatting gate (`>= 90 days` age, established adoption, verified repo, zero `MAL-*`).
pub async fn discover_verified_peers(
    ecosystem: &str,
    pkg_name: &str,
    summary_hint: Option<&str>,
    db: &DbPool,
) -> Result<Vec<AlternativeRecommendation>, String> {
    let mut out = curated_alternatives_for_node(ecosystem, pkg_name);

    let Some(reg) = ecosystems_registry(ecosystem) else {
        return Ok(out);
    };

    // Build a clean search query from the package name or description keywords
    let query = summary_hint
        .and_then(|s| {
            let words: Vec<&str> = s
                .split_whitespace()
                .filter(|w| w.len() > 3 && w.chars().all(|c| c.is_ascii_alphanumeric()))
                .take(3)
                .collect();
            if words.len() >= 2 {
                Some(words.join(" "))
            } else {
                None
            }
        })
        .unwrap_or_else(|| pkg_name.to_string());

    let url = format!(
        "https://packages.ecosyste.ms/api/v1/registries/{reg}/packages?query={}&per_page=10",
        url_encode_query(&query)
    );

    let client = reqwest::Client::builder()
        .user_agent(POLITE_USER_AGENT)
        .timeout(Duration::from_secs(7))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("ecosyste.ms peer lookup failed (offline?): {e}"))?;
    if !resp.status().is_success() {
        return Ok(out);
    }

    let items: Vec<Value> = resp.json().await.unwrap_or_default();
    let today_days = current_epoch_days();
    let eco_norm = normalize_eco(ecosystem);
    let source_lower = pkg_name.to_lowercase();

    let mut verified_candidates: Vec<(PeerCandidate, u64)> = Vec::new();
    for item in items {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.to_lowercase() == source_lower {
            continue;
        }
        // Skip duplicates already in Tier 1
        if out
            .iter()
            .any(|r| r.target_name.to_lowercase().contains(&name.to_lowercase()))
        {
            continue;
        }

        let created_iso = item
            .get("first_release_published_at")
            .or_else(|| item.get("created_at"))
            .and_then(|v| v.as_str());
        let age_days = created_iso
            .and_then(parse_iso_date_to_days)
            .map(|d| (today_days - d).max(0) as u32);

        let dependents_count = item
            .get("dependent_packages_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let downloads = item.get("downloads").and_then(|v| v.as_u64()).unwrap_or(0);
        let repo_url = item
            .get("repository_url")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let is_deprecated = item
            .get("status")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("deprecated"));

        // Check local SQLite OSV mirror for MAL-* advisories on candidate
        let has_mal = db
            .get_osv_advisories_for_package(eco_norm, name)
            .unwrap_or_default()
            .iter()
            .any(|raw| raw.contains("\"MAL-"));

        let cand = PeerCandidate {
            name: name.to_string(),
            ecosystem: eco_norm.to_string(),
            description: item
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            age_days,
            dependents_count,
            downloads,
            repo_url,
            is_deprecated,
            has_malicious_advisory: has_mal,
        };

        if passes_anti_slopsquat_gate(&cand) {
            let rank_score = (cand.dependents_count as u64) * 100 + (cand.downloads / 100);
            verified_candidates.push((cand, rank_score));
        }
    }

    verified_candidates.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (cand, _) in verified_candidates.into_iter().take(4) {
        out.push(AlternativeRecommendation {
            tier: 2,
            target_name: cand.name,
            ecosystem: cand.ecosystem,
            category: "Registry-Verified Peer".to_string(),
            reason: cand.description.unwrap_or_else(|| {
                "Established same-ecosystem peer passing anti-slopsquatting gates.".to_string()
            }),
            caveat: Some("Review API compatibility before swapping drop-in imports.".to_string()),
            age_days: cand.age_days,
            dependents_count: Some(cand.dependents_count),
            repo_url: cand.repo_url,
            verified_anti_slopsquat: true,
        });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_tier1_covers_all_four_ecosystems() {
        assert!(!curated_alternatives_for_node("npm", "moment").is_empty());
        assert!(!curated_alternatives_for_node("cargo", "lazy_static").is_empty());
        assert!(!curated_alternatives_for_node("pypi", "requests").is_empty());
        assert!(!curated_alternatives_for_node("golang", "github.com/pkg/errors").is_empty());
    }

    #[test]
    fn anti_slopsquatting_gate_rejects_unverified_and_new_packages() {
        let valid = PeerCandidate {
            name: "httpx".into(),
            ecosystem: "pypi".into(),
            description: Some("Modern HTTP client".into()),
            age_days: Some(1200),
            dependents_count: 500,
            downloads: 5_000_000,
            repo_url: Some("https://github.com/encode/httpx".into()),
            is_deprecated: false,
            has_malicious_advisory: false,
        };
        assert!(passes_anti_slopsquat_gate(&valid));

        // Slopsquatted newly-registered package (< 90 days) MUST be rejected
        let too_new = PeerCandidate {
            age_days: Some(14),
            ..valid.clone()
        };
        assert!(!passes_anti_slopsquat_gate(&too_new));

        // Zero adoption / unestablished package MUST be rejected
        let low_adoption = PeerCandidate {
            dependents_count: 1,
            downloads: 42,
            ..valid.clone()
        };
        assert!(!passes_anti_slopsquat_gate(&low_adoption));

        // Missing verified source repo MUST be rejected
        let no_repo = PeerCandidate {
            repo_url: None,
            ..valid.clone()
        };
        assert!(!passes_anti_slopsquat_gate(&no_repo));

        // Malware-flagged candidate MUST be rejected
        let mal = PeerCandidate {
            has_malicious_advisory: true,
            ..valid
        };
        assert!(!passes_anti_slopsquat_gate(&mal));
    }
}
