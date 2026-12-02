use auditor_core::{DependencyGraph, RateLimitInfo};
use auditor_db::KeyringStore;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::Command;

use crate::parse_lockfile_content;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubRepoRef {
    pub owner: String,
    pub repo: String,
}

impl GitHubRepoRef {
    pub fn canonical_url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.repo)
    }
}

/// Parses `https://github.com/owner/repo`, `github.com/owner/repo.git`, or `owner/repo`.
pub fn parse_github_url(input: &str) -> Result<GitHubRepoRef, String> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("GitHub repository URL cannot be empty".to_string());
    }

    let stripped = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("github.com/"))
        .unwrap_or(trimmed);

    let mut parts = stripped.split('/').filter(|s| !s.is_empty());
    let owner = parts
        .next()
        .ok_or_else(|| format!("Invalid GitHub repository reference: '{input}'"))?;
    let repo_raw = parts
        .next()
        .ok_or_else(|| format!("Invalid GitHub repository reference: '{input}'"))?;
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);

    if owner.is_empty() || repo.is_empty() {
        return Err(format!("Invalid GitHub repository reference: '{input}'"));
    }

    Ok(GitHubRepoRef {
        owner: owner.to_string(),
        repo: repo.to_string(),
    })
}

#[derive(Deserialize)]
struct RepoMetaResponse {
    default_branch: String,
}

#[derive(Deserialize)]
struct GitTreeResponse {
    tree: Vec<GitTreeEntry>,
}

#[derive(Deserialize)]
struct GitTreeEntry {
    path: String,
    #[serde(rename = "type")]
    entry_type: String,
}

pub struct GitHubFastAuditResult {
    pub repo: GitHubRepoRef,
    pub ecosystem: String,
    pub lockfile_path: String,
    pub graph: DependencyGraph,
    pub rate_limit: Option<RateLimitInfo>,
}

fn extract_rate_limit(headers: &HeaderMap, authenticated: bool) -> Option<RateLimitInfo> {
    let remaining = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok())?;
    let limit = headers
        .get("x-ratelimit-limit")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(if authenticated { 5000 } else { 60 });
    let reset_epoch = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    Some(RateLimitInfo {
        remaining,
        limit,
        reset_epoch,
        authenticated,
    })
}

fn lockfile_priority(path: &str) -> Option<u8> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    // Prefer root-level lockfiles over nested ones
    let depth_penalty: u8 = if path.contains('/') { 20 } else { 0 };
    let base = match file_name {
        "Cargo.lock" => 1,
        "package-lock.json" => 2,
        "uv.lock" => 3,
        "poetry.lock" => 4,
        "go.mod" => 5,
        "pyproject.toml" => 6,
        "requirements.txt" => 7,
        _ => return None,
    };
    Some(base + depth_penalty)
}

/// Zero-Clone Fast Audit using GitHub REST Git Trees API + raw file fetch.
/// Automatically uses the Rust-only OS keyring PAT when present (5,000 req/hr vs 60 req/hr).
pub async fn github_fast_audit(repo_input: &str) -> Result<GitHubFastAuditResult, String> {
    let repo_ref = parse_github_url(repo_input)?;
    let token = KeyringStore::get_github_token_internal().ok().flatten();
    let authenticated = token.is_some();

    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static("DAGUI-Dependencies-Auditor/0.1"),
    );
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/vnd.github+json"),
    );
    if let Some(ref pat) = token
        && let Ok(val) = HeaderValue::from_str(&format!("Bearer {pat}"))
    {
        headers.insert(AUTHORIZATION, val);
    }

    let client = reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

    // 1. Fetch repository metadata (default branch)
    let repo_url = format!(
        "https://api.github.com/repos/{}/{}",
        repo_ref.owner, repo_ref.repo
    );
    let repo_resp = client
        .get(&repo_url)
        .send()
        .await
        .map_err(|e| format!("GitHub API request failed: {e}"))?;

    let mut last_rate = extract_rate_limit(repo_resp.headers(), authenticated);
    if !repo_resp.status().is_success() {
        return Err(format!(
            "GitHub API returned {} for {}/{} (store a GitHub PAT in OS Keyring if private or rate-limited)",
            repo_resp.status(),
            repo_ref.owner,
            repo_ref.repo
        ));
    }

    let meta: RepoMetaResponse = repo_resp
        .json()
        .await
        .map_err(|e| format!("Failed to decode GitHub repo metadata: {e}"))?;

    // 2. Fetch recursive Git Tree (1 call up to 100k paths)
    let tree_url = format!(
        "https://api.github.com/repos/{}/{}/git/trees/{}?recursive=1",
        repo_ref.owner, repo_ref.repo, meta.default_branch
    );
    let tree_resp = client
        .get(&tree_url)
        .send()
        .await
        .map_err(|e| format!("GitHub Git Trees request failed: {e}"))?;
    if let Some(r) = extract_rate_limit(tree_resp.headers(), authenticated) {
        last_rate = Some(r);
    }
    if !tree_resp.status().is_success() {
        return Err(format!(
            "GitHub Git Trees API returned {}",
            tree_resp.status()
        ));
    }

    let tree_data: GitTreeResponse = tree_resp
        .json()
        .await
        .map_err(|e| format!("Failed to decode GitHub Git Tree: {e}"))?;

    // Pick highest-priority lockfile in the tree
    let best_lock = tree_data
        .tree
        .iter()
        .filter(|e| e.entry_type == "blob")
        .filter_map(|e| lockfile_priority(&e.path).map(|prio| (prio, e.path.as_str())))
        .min_by_key(|(prio, _)| *prio)
        .map(|(_, path)| path.to_string())
        .ok_or_else(|| {
            format!(
                "No supported lockfile (Cargo.lock, package-lock.json, go.mod, uv.lock, poetry.lock, pyproject.toml, requirements.txt) found in {}/{}",
                repo_ref.owner, repo_ref.repo
            )
        })?;

    // 3. Fetch raw lockfile content via GitHub Contents raw media type (supports up to 100 MB)
    let content_url = format!(
        "https://api.github.com/repos/{}/{}/contents/{}?ref={}",
        repo_ref.owner, repo_ref.repo, best_lock, meta.default_branch
    );
    let file_resp = client
        .get(&content_url)
        .header(ACCEPT, "application/vnd.github.raw+json")
        .send()
        .await
        .map_err(|e| format!("Failed to fetch lockfile '{best_lock}': {e}"))?;
    if let Some(r) = extract_rate_limit(file_resp.headers(), authenticated) {
        last_rate = Some(r);
    }
    if !file_resp.status().is_success() {
        return Err(format!(
            "GitHub Contents API returned {} for '{best_lock}'",
            file_resp.status()
        ));
    }

    let raw_content = file_resp
        .text()
        .await
        .map_err(|e| format!("Failed to read lockfile body: {e}"))?;

    let file_name = best_lock.rsplit('/').next().unwrap_or(&best_lock);
    let (ecosystem, graph) = parse_lockfile_content(file_name, &raw_content)?;

    Ok(GitHubFastAuditResult {
        repo: repo_ref,
        ecosystem,
        lockfile_path: best_lock,
        graph,
        rate_limit: last_rate,
    })
}

/// Performs a shallow clone (`git clone --depth 1 --filter=blob:none`) into an ephemeral
/// workspace under the OS temp directory so `auditor-usage` can run full AST call-site scanning.
pub fn shallow_clone_repo(repo_input: &str) -> Result<PathBuf, String> {
    let repo_ref = parse_github_url(repo_input)?;
    let target_dir = std::env::temp_dir()
        .join("dagui_deep_scans")
        .join(format!("{}_{}", repo_ref.owner, repo_ref.repo));

    if target_dir.exists() {
        let _ = std::fs::remove_dir_all(&target_dir);
    }
    if let Some(parent) = target_dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create temp clone directory: {e}"))?;
    }

    let clone_url = format!("{}.git", repo_ref.canonical_url());
    let output = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--single-branch",
            &clone_url,
            &target_dir.to_string_lossy(),
        ])
        .output()
        .map_err(|e| {
            format!("Failed to invoke 'git' for deep scan (ensure git is installed on PATH): {e}")
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git shallow clone failed: {}", stderr.trim()));
    }

    Ok(target_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_url_variants() {
        assert_eq!(
            parse_github_url("https://github.com/pmndrs/zustand").unwrap(),
            GitHubRepoRef {
                owner: "pmndrs".into(),
                repo: "zustand".into()
            }
        );
        assert_eq!(
            parse_github_url("tauri-apps/tauri.git/").unwrap(),
            GitHubRepoRef {
                owner: "tauri-apps".into(),
                repo: "tauri".into()
            }
        );
    }
}
