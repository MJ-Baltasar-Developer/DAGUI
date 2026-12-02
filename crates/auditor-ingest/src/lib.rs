pub mod github;

use auditor_core::{DepEdge, DepNode, DependencyGraph, DiscoveredLockfile};
use petgraph::graph::NodeIndex;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Parses a Rust `Cargo.lock` (V1–V4) from string content into a `DependencyGraph`.
pub fn parse_cargo_lock_str(content: &str) -> Result<DependencyGraph, String> {
    let lockfile = cargo_lock::Lockfile::from_str(content)
        .map_err(|e| format!("Failed to parse Cargo.lock: {e}"))?;

    let mut dg = DependencyGraph::new();
    let mut by_name_version: HashMap<(String, String), NodeIndex> = HashMap::new();
    let mut by_name: HashMap<String, Vec<NodeIndex>> = HashMap::new();

    for pkg in &lockfile.packages {
        let name = pkg.name.as_str().to_string();
        let version = pkg.version.to_string();
        let purl = format!("pkg:cargo/{name}@{version}");

        let mut node = DepNode::simple(
            purl,
            name.clone(),
            version.clone(),
            "cargo".to_string(),
            0,
            false,
            0,
        );
        node.integrity_hash = pkg.checksum.as_ref().map(ToString::to_string);
        if let Some(src) = &pkg.source
            && src.is_git()
        {
            node.is_git_or_tarball = true;
        }

        let idx = dg.upsert_node(node);

        if pkg.source.is_none() {
            dg.root_indices.push(idx);
        }

        by_name_version.insert((name.clone(), version), idx);
        by_name.entry(name).or_default().push(idx);
    }

    for pkg in &lockfile.packages {
        let src_key = (pkg.name.as_str().to_string(), pkg.version.to_string());
        let Some(&src_idx) = by_name_version.get(&src_key) else {
            continue;
        };

        for dep in &pkg.dependencies {
            let dep_name = dep.name.as_str().to_string();
            let dep_ver = dep.version.to_string();
            let dst_idx = by_name_version
                .get(&(dep_name.clone(), dep_ver))
                .copied()
                .or_else(|| by_name.get(&dep_name).and_then(|v| v.first().copied()));

            if let Some(dst) = dst_idx {
                dg.add_edge(
                    src_idx,
                    dst,
                    DepEdge {
                        scope: "runtime".to_string(),
                        version_constraint: None,
                    },
                );
            }
        }
    }

    dg.compute_depths();
    Ok(dg)
}

/// Parses a Rust `Cargo.lock` file from disk.
pub fn parse_cargo_lock(path: &Path) -> Result<DependencyGraph, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read Cargo.lock at {}: {e}", path.display()))?;
    parse_cargo_lock_str(&content)
}

fn extract_npm_name_from_key(key: &str) -> String {
    if let Some((_, tail)) = key.rsplit_once("node_modules/") {
        tail.to_string()
    } else {
        key.to_string()
    }
}

/// Parses an npm `package-lock.json` (lockfileVersion 1, 2, or 3) from string content.
pub fn parse_package_lock_str(raw: &str) -> Result<DependencyGraph, String> {
    let json: Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid JSON in package-lock.json: {e}"))?;

    let mut dg = DependencyGraph::new();

    if let Some(packages_obj) = json.get("packages").and_then(|v| v.as_object()) {
        let mut key_to_idx: HashMap<String, NodeIndex> = HashMap::new();
        let mut name_to_indices: HashMap<String, Vec<NodeIndex>> = HashMap::new();

        let root_name = json
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("npm-project")
            .to_string();
        let root_version = json
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();

        for (key, entry) in packages_obj {
            let is_root = key.is_empty();
            let name = if is_root {
                entry
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| root_name.clone())
            } else {
                entry
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| extract_npm_name_from_key(key))
            };
            let version = entry
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or(if is_root { &root_version } else { "0.0.0" })
                .to_string();

            let purl = format!("pkg:npm/{name}@{version}");
            let mut node = DepNode::simple(
                purl,
                name.clone(),
                version,
                "npm".to_string(),
                if is_root { 0 } else { 1 },
                false,
                0,
            );
            node.integrity_hash = entry
                .get("integrity")
                .and_then(|v| v.as_str())
                .map(String::from);
            node.declared_license = entry
                .get("license")
                .and_then(|v| v.as_str())
                .map(String::from);
            let has_scripts = entry
                .get("hasInstallScript")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || entry
                    .get("scripts")
                    .and_then(|v| v.as_object())
                    .map(|s| {
                        s.contains_key("preinstall")
                            || s.contains_key("install")
                            || s.contains_key("postinstall")
                    })
                    .unwrap_or(false);
            node.has_install_script = !is_root && has_scripts;
            if let Some(resolved) = entry.get("resolved").and_then(|v| v.as_str())
                && (resolved.starts_with("git+")
                    || resolved.starts_with("github:")
                    || (!resolved.contains("registry.npmjs.org")
                        && !resolved.contains("registry.yarnpkg.com")
                        && (resolved.ends_with(".tgz") || resolved.ends_with(".tar.gz"))))
            {
                node.is_git_or_tarball = true;
            }
            if entry.get("deprecated").is_some() {
                node.is_deprecated = true;
            }

            let idx = dg.upsert_node(node);

            if is_root {
                dg.root_indices.push(idx);
            }

            key_to_idx.insert(key.clone(), idx);
            name_to_indices.entry(name).or_default().push(idx);
        }

        for (key, entry) in packages_obj {
            let Some(&src_idx) = key_to_idx.get(key) else {
                continue;
            };

            let scopes = [
                ("dependencies", "runtime"),
                ("devDependencies", "dev"),
                ("optionalDependencies", "optional"),
                ("peerDependencies", "peer"),
            ];

            for (field, scope_label) in scopes {
                let Some(dep_map) = entry.get(field).and_then(|v| v.as_object()) else {
                    continue;
                };

                for (dep_name, constraint_val) in dep_map {
                    let dst_idx = resolve_npm_key(key, dep_name, &key_to_idx).or_else(|| {
                        name_to_indices
                            .get(dep_name)
                            .and_then(|v| v.first().copied())
                    });

                    if let Some(dst) = dst_idx {
                        dg.add_edge(
                            src_idx,
                            dst,
                            DepEdge {
                                scope: scope_label.to_string(),
                                version_constraint: constraint_val.as_str().map(String::from),
                            },
                        );
                    }
                }
            }
        }
    } else if let Some(deps_obj) = json.get("dependencies").and_then(|v| v.as_object()) {
        let root_name = json
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("npm-project")
            .to_string();
        let root_version = json
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();
        let root_idx = dg.upsert_node(DepNode::simple(
            format!("pkg:npm/{root_name}@{root_version}"),
            root_name,
            root_version,
            "npm".to_string(),
            0,
            false,
            0,
        ));
        dg.root_indices.push(root_idx);

        let mut name_to_idx: HashMap<String, NodeIndex> = HashMap::new();
        for (dep_name, entry) in deps_obj {
            let version = entry
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("0.0.0")
                .to_string();
            let idx = dg.upsert_node(DepNode::simple(
                format!("pkg:npm/{dep_name}@{version}"),
                dep_name.clone(),
                version,
                "npm".to_string(),
                1,
                true,
                0,
            ));
            name_to_idx.insert(dep_name.clone(), idx);
            dg.add_edge(
                root_idx,
                idx,
                DepEdge {
                    scope: if entry.get("dev").and_then(|v| v.as_bool()).unwrap_or(false) {
                        "dev".to_string()
                    } else {
                        "runtime".to_string()
                    },
                    version_constraint: None,
                },
            );
        }

        for (dep_name, entry) in deps_obj {
            let Some(&src_idx) = name_to_idx.get(dep_name) else {
                continue;
            };
            if let Some(reqs) = entry.get("requires").and_then(|v| v.as_object()) {
                for (req_name, constraint) in reqs {
                    if let Some(&dst_idx) = name_to_idx.get(req_name) {
                        dg.add_edge(
                            src_idx,
                            dst_idx,
                            DepEdge {
                                scope: "runtime".to_string(),
                                version_constraint: constraint.as_str().map(String::from),
                            },
                        );
                    }
                }
            }
        }
    } else {
        return Err(
            "Unrecognized package-lock.json structure (missing packages/dependencies)".to_string(),
        );
    }

    dg.compute_depths();
    Ok(dg)
}

pub fn parse_package_lock(path: &Path) -> Result<DependencyGraph, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "Failed to read package-lock.json at {}: {e}",
            path.display()
        )
    })?;
    parse_package_lock_str(&raw)
}

fn resolve_npm_key(
    parent_key: &str,
    dep_name: &str,
    key_to_idx: &HashMap<String, NodeIndex>,
) -> Option<NodeIndex> {
    if !parent_key.is_empty() {
        let nested = format!("{parent_key}/node_modules/{dep_name}");
        if let Some(&idx) = key_to_idx.get(&nested) {
            return Some(idx);
        }
    }
    let hoisted = format!("node_modules/{dep_name}");
    key_to_idx.get(&hoisted).copied()
}

/// Parses a Go `go.mod` file into a `DependencyGraph` (`pkg:golang/{module}@{version}`),
/// distinguishing direct dependencies (depth 1) from `// indirect` transitive modules (depth 2).
pub fn parse_go_mod_str(content: &str) -> Result<DependencyGraph, String> {
    let mut dg = DependencyGraph::new();
    let mut module_name = "go-module".to_string();
    let mut direct_deps: Vec<(String, String)> = Vec::new();
    let mut indirect_deps: Vec<(String, String)> = Vec::new();

    let mut in_require_block = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("module ") {
            module_name = rest
                .split_whitespace()
                .next()
                .unwrap_or("go-module")
                .trim_matches('"')
                .to_string();
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require_block = true;
            continue;
        }
        if in_require_block && line == ")" {
            in_require_block = false;
            continue;
        }

        let target_line = if let Some(rest) = line.strip_prefix("require ") {
            if rest.trim() == "(" {
                in_require_block = true;
                continue;
            }
            Some(rest)
        } else if in_require_block {
            Some(line)
        } else {
            None
        };

        if let Some(req) = target_line {
            let is_indirect = req.contains("// indirect");
            let code_part = req.split("//").next().unwrap_or(req).trim();
            let mut tokens = code_part.split_whitespace();
            if let (Some(mod_path), Some(ver)) = (tokens.next(), tokens.next()) {
                let entry = (mod_path.trim_matches('"').to_string(), ver.to_string());
                if is_indirect {
                    indirect_deps.push(entry);
                } else {
                    direct_deps.push(entry);
                }
            }
        }
    }

    let root = dg.upsert_node(DepNode::simple(
        format!("pkg:golang/{module_name}@0.0.0"),
        module_name,
        "0.0.0".to_string(),
        "golang".to_string(),
        0,
        false,
        0,
    ));
    dg.root_indices.push(root);

    let mut direct_indices = Vec::new();
    for (name, ver) in direct_deps {
        let idx = dg.upsert_node(DepNode::simple(
            format!("pkg:golang/{name}@{ver}"),
            name,
            ver,
            "golang".to_string(),
            1,
            true,
            0,
        ));
        dg.add_edge(
            root,
            idx,
            DepEdge {
                scope: "runtime".to_string(),
                version_constraint: None,
            },
        );
        direct_indices.push(idx);
    }

    // Attach `// indirect` modules under direct hubs (or root if none) so depth=2 is preserved
    for (k, (name, ver)) in indirect_deps.into_iter().enumerate() {
        let idx = dg.upsert_node(DepNode::simple(
            format!("pkg:golang/{name}@{ver}"),
            name,
            ver,
            "golang".to_string(),
            2,
            false,
            0,
        ));
        let parent = if !direct_indices.is_empty() {
            direct_indices[k % direct_indices.len()]
        } else {
            root
        };
        dg.add_edge(
            parent,
            idx,
            DepEdge {
                scope: "indirect".to_string(),
                version_constraint: None,
            },
        );
    }

    dg.compute_depths();
    Ok(dg)
}

/// Parses a Python `requirements.txt` (PEP 508 specifiers) into a `DependencyGraph`.
pub fn parse_requirements_txt_str(content: &str) -> Result<DependencyGraph, String> {
    let mut dg = DependencyGraph::new();
    let root = dg.upsert_node(DepNode::simple(
        "pkg:pypi/python-project@0.0.0".to_string(),
        "python-project".to_string(),
        "0.0.0".to_string(),
        "pypi".to_string(),
        0,
        false,
        0,
    ));
    dg.root_indices.push(root);

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let spec = line.split(';').next().unwrap_or(line).trim();
        let (name, version) = split_pep508(spec);
        if name.is_empty() {
            continue;
        }
        let idx = dg.upsert_node(DepNode::simple(
            format!("pkg:pypi/{name}@{version}"),
            name,
            version,
            "pypi".to_string(),
            1,
            true,
            0,
        ));
        dg.add_edge(
            root,
            idx,
            DepEdge {
                scope: "runtime".to_string(),
                version_constraint: Some(spec.to_string()),
            },
        );
    }

    dg.compute_depths();
    Ok(dg)
}

fn split_pep508(spec: &str) -> (String, String) {
    let ops = ["==", ">=", "<=", "~=", "!=", ">", "<"];
    for op in ops {
        if let Some((lhs, rhs)) = spec.split_once(op) {
            let name = lhs.split('[').next().unwrap_or(lhs).trim().to_string();
            let ver = rhs.split(',').next().unwrap_or(rhs).trim().to_string();
            return (name, if ver.is_empty() { "*".to_string() } else { ver });
        }
    }
    let name = spec.split('[').next().unwrap_or(spec).trim().to_string();
    (name, "*".to_string())
}

/// Parses Python `uv.lock` or `poetry.lock` (TOML `[[package]]` tables with transitive edges).
pub fn parse_python_toml_lock_str(content: &str) -> Result<DependencyGraph, String> {
    let val: toml::Value = toml::from_str(content)
        .map_err(|e| format!("Failed to parse Python TOML lockfile: {e}"))?;

    let mut dg = DependencyGraph::new();
    let packages = val
        .get("package")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "No [[package]] entries found in Python lockfile".to_string())?;

    let mut by_name: HashMap<String, NodeIndex> = HashMap::new();
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let version = pkg
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();
        let norm = name.to_lowercase();
        let idx = dg.upsert_node(DepNode::simple(
            format!("pkg:pypi/{name}@{version}"),
            name.to_string(),
            version,
            "pypi".to_string(),
            1,
            false,
            0,
        ));
        // In `uv.lock`, local editable/virtual roots have `source = { virtual = "." }` or `{ editable = "." }`
        if let Some(src) = pkg.get("source").and_then(|s| s.as_table())
            && (src.contains_key("virtual") || src.contains_key("editable"))
        {
            dg.root_indices.push(idx);
        }
        by_name.insert(norm, idx);
    }

    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(&src_idx) = by_name.get(&name.to_lowercase()) else {
            continue;
        };

        // `uv.lock` uses `dependencies = [{ name = "..." }]`; `poetry.lock` uses `[package.dependencies]` table
        if let Some(dep_arr) = pkg.get("dependencies").and_then(|v| v.as_array()) {
            for dep in dep_arr {
                if let Some(dep_name) = dep.get("name").and_then(|v| v.as_str())
                    && let Some(&dst_idx) = by_name.get(&dep_name.to_lowercase())
                {
                    dg.add_edge(
                        src_idx,
                        dst_idx,
                        DepEdge {
                            scope: "runtime".to_string(),
                            version_constraint: None,
                        },
                    );
                }
            }
        } else if let Some(dep_tbl) = pkg.get("dependencies").and_then(|v| v.as_table()) {
            for dep_name in dep_tbl.keys() {
                if let Some(&dst_idx) = by_name.get(&dep_name.to_lowercase()) {
                    dg.add_edge(
                        src_idx,
                        dst_idx,
                        DepEdge {
                            scope: "runtime".to_string(),
                            version_constraint: None,
                        },
                    );
                }
            }
        }
    }

    dg.compute_depths();
    Ok(dg)
}

/// Parses Python `pyproject.toml` (`[project.dependencies]` and `[tool.poetry.dependencies]`).
pub fn parse_pyproject_toml_str(content: &str) -> Result<DependencyGraph, String> {
    let val: toml::Value =
        toml::from_str(content).map_err(|e| format!("Failed to parse pyproject.toml: {e}"))?;

    let mut dg = DependencyGraph::new();
    let root_name = val
        .get("project")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .or_else(|| {
            val.get("tool")
                .and_then(|t| t.get("poetry"))
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
        })
        .unwrap_or("python-project")
        .to_string();
    let root_ver = val
        .get("project")
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0")
        .to_string();

    let root = dg.upsert_node(DepNode::simple(
        format!("pkg:pypi/{root_name}@{root_ver}"),
        root_name,
        root_ver,
        "pypi".to_string(),
        0,
        false,
        0,
    ));
    dg.root_indices.push(root);

    if let Some(deps) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        for dep in deps {
            if let Some(spec) = dep.as_str() {
                let (name, ver) = split_pep508(spec);
                let idx = dg.upsert_node(DepNode::simple(
                    format!("pkg:pypi/{name}@{ver}"),
                    name,
                    ver,
                    "pypi".to_string(),
                    1,
                    true,
                    0,
                ));
                dg.add_edge(
                    root,
                    idx,
                    DepEdge {
                        scope: "runtime".to_string(),
                        version_constraint: Some(spec.to_string()),
                    },
                );
            }
        }
    }

    if let Some(poetry_deps) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_table())
    {
        for (name, spec_val) in poetry_deps {
            if name.eq_ignore_ascii_case("python") {
                continue;
            }
            let ver = spec_val
                .as_str()
                .map(String::from)
                .or_else(|| {
                    spec_val
                        .get("version")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| "*".to_string());
            let idx = dg.upsert_node(DepNode::simple(
                format!("pkg:pypi/{name}@{ver}"),
                name.clone(),
                ver,
                "pypi".to_string(),
                1,
                true,
                0,
            ));
            dg.add_edge(
                root,
                idx,
                DepEdge {
                    scope: "runtime".to_string(),
                    version_constraint: None,
                },
            );
        }
    }

    dg.compute_depths();
    Ok(dg)
}

/// Dispatches in-memory lockfile parsing by filename (used by both local disk and GitHub Zero-Clone).
pub fn parse_lockfile_content(
    file_name: &str,
    content: &str,
) -> Result<(String, DependencyGraph), String> {
    match file_name {
        "Cargo.lock" => Ok(("cargo".to_string(), parse_cargo_lock_str(content)?)),
        "package-lock.json" => Ok(("npm".to_string(), parse_package_lock_str(content)?)),
        "go.mod" => Ok(("golang".to_string(), parse_go_mod_str(content)?)),
        "uv.lock" | "poetry.lock" => Ok(("pypi".to_string(), parse_python_toml_lock_str(content)?)),
        "pyproject.toml" => Ok(("pypi".to_string(), parse_pyproject_toml_str(content)?)),
        "requirements.txt" => Ok(("pypi".to_string(), parse_requirements_txt_str(content)?)),
        _ => Err(format!(
            "Unsupported lockfile '{file_name}'. Supported: Cargo.lock, package-lock.json, go.mod, uv.lock, poetry.lock, pyproject.toml, requirements.txt."
        )),
    }
}

/// Auto-detects and parses any supported lockfile from either a file path or a project directory.
/// Returns `(ecosystem, label, project_root_dir, DependencyGraph)`.
pub fn parse_lockfile_auto(
    path: &Path,
) -> Result<(String, String, PathBuf, DependencyGraph), String> {
    let target: PathBuf = if path.is_dir() {
        let candidates = [
            "Cargo.lock",
            "package-lock.json",
            "go.mod",
            "uv.lock",
            "poetry.lock",
            "pyproject.toml",
            "requirements.txt",
        ];
        candidates
            .iter()
            .map(|c| path.join(c))
            .find(|p| p.exists())
            .ok_or_else(|| {
                format!(
                    "No supported lockfile found in {} (checked Cargo.lock, package-lock.json, go.mod, uv.lock, poetry.lock, pyproject.toml, requirements.txt)",
                    path.display()
                )
            })?
    } else {
        path.to_path_buf()
    };

    let project_dir = target
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    let raw = std::fs::read_to_string(&target)
        .map_err(|e| format!("Failed to read {}: {e}", target.display()))?;
    let (ecosystem, dg) = parse_lockfile_content(file_name, &raw)?;
    let label = target.display().to_string();

    Ok((ecosystem, label, project_dir, dg))
}

/// Discovers all supported lockfiles in a project directory so polyglot repositories
/// (e.g. Cargo.lock + package-lock.json) can expose one-click ecosystem tabs.
pub fn discover_project_lockfiles(dir: &Path) -> Vec<DiscoveredLockfile> {
    let candidates = [
        ("Cargo.lock", "cargo"),
        ("package-lock.json", "npm"),
        ("go.mod", "golang"),
        ("uv.lock", "pypi"),
        ("poetry.lock", "pypi"),
        ("pyproject.toml", "pypi"),
        ("requirements.txt", "pypi"),
    ];
    let mut found = Vec::new();
    let mut seen_pypi = false;

    for (fname, eco) in candidates {
        if eco == "pypi" && seen_pypi {
            continue;
        }
        let p = dir.join(fname);
        if p.exists()
            && let Ok(raw) = std::fs::read_to_string(&p)
            && let Ok((_, dg)) = parse_lockfile_content(fname, &raw)
        {
            if eco == "pypi" {
                seen_pypi = true;
            }
            found.push(DiscoveredLockfile {
                ecosystem: eco.to_string(),
                file_name: fname.to_string(),
                path: p.display().to_string(),
                node_count: dg.graph.node_count() as u32,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workspace_cargo_lock() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let cargo_lock = workspace_root.join("Cargo.lock");
        if cargo_lock.exists() {
            let dg = parse_cargo_lock(&cargo_lock).expect("workspace Cargo.lock should parse");
            assert!(dg.graph.node_count() > 100);
            assert!(dg.graph.edge_count() > 100);
        }
    }

    #[test]
    fn parses_workspace_package_lock_json() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let pkg_lock = workspace_root.join("package-lock.json");
        if pkg_lock.exists() {
            let dg = parse_package_lock(&pkg_lock).expect("package-lock.json should parse");
            assert!(dg.graph.node_count() > 10);
            assert!(dg.graph.edge_count() > 10);
        }
    }

    #[test]
    fn parses_go_mod_fixture() {
        let gomod = r#"
module github.com/example/service

go 1.24

require (
    github.com/gin-gonic/gin v1.10.0
    golang.org/x/sync v0.8.0 // indirect
)
"#;
        let dg = parse_go_mod_str(gomod).expect("go.mod should parse");
        assert_eq!(dg.graph.node_count(), 3);
        let (direct, transitive) = dg.direct_and_transitive_counts();
        assert_eq!(direct, 1);
        assert_eq!(transitive, 1);
    }

    #[test]
    fn parses_python_requirements_and_uv_lock() {
        let reqs = "requests>=2.31.0\nPyYAML==6.0.2\n# comment\n-r dev.txt\n";
        let dg_req = parse_requirements_txt_str(reqs).expect("requirements.txt should parse");
        assert_eq!(dg_req.graph.node_count(), 3);

        let uv_lock = r#"
version = 1

[[package]]
name = "demo-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "httpx" }]

[[package]]
name = "httpx"
version = "0.28.0"
dependencies = [{ name = "anyio" }]

[[package]]
name = "anyio"
version = "4.6.0"
"#;
        let dg_uv = parse_python_toml_lock_str(uv_lock).expect("uv.lock should parse");
        assert_eq!(dg_uv.graph.node_count(), 3);
        assert_eq!(dg_uv.graph.edge_count(), 2);
    }
}
