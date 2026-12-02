use auditor_core::{CallSite, DependencyGraph, UsageStatus};
use ignore::WalkBuilder;
use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, Expression, Statement};
use oxc_parser::Parser;
use oxc_span::SourceType;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Per-package usage record extracted from project source files.
#[derive(Debug, Clone, Default)]
pub struct PackageUsage {
    pub imported_symbols: Vec<String>,
    pub call_sites: Vec<CallSite>,
}

#[derive(Debug, Clone, Default)]
pub struct UsageReport {
    /// Keyed by normalized package name (lowercase, hyphens/underscores unified where appropriate).
    pub by_package: HashMap<String, PackageUsage>,
    pub active_direct_count: u32,
    pub unused_bloat_count: u32,
    pub phantom_packages: Vec<String>,
}

#[derive(Debug, Clone)]
struct RawImportHit {
    package_key: String,
    file_path: String,
    line: u32,
    symbols: Vec<String>,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".git",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".next",
];

/// Walks a local project directory in parallel (respecting `.gitignore`), parses JS/TS via OXC
/// and Rust/Python/Go via Tree-sitter, and joins call-sites onto `dg`.
pub fn scan_and_attach_usage(project_root: &Path, dg: &mut DependencyGraph) -> UsageReport {
    let mut files: Vec<PathBuf> = Vec::new();
    let walker = WalkBuilder::new(project_root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_str().unwrap_or_default();
            !SKIP_DIRS.contains(&name)
        })
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(
            ext,
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "rs" | "py" | "go"
        ) {
            files.push(path.to_path_buf());
        }
    }

    let root_owned = project_root.to_path_buf();
    let all_hits: Vec<RawImportHit> = files
        .par_iter()
        .flat_map(|file| {
            let Ok(source) = std::fs::read_to_string(file) else {
                return Vec::new();
            };
            let rel_path = file
                .strip_prefix(&root_owned)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");

            let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
            match ext {
                "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => {
                    extract_js_ts_imports(&source, &rel_path, file)
                }
                "rs" => extract_rust_imports(&source, &rel_path),
                "py" => extract_python_imports(&source, &rel_path),
                "go" => extract_go_imports(&source, &rel_path),
                _ => Vec::new(),
            }
        })
        .collect();

    // Aggregate hits by normalized package key
    let mut by_pkg: HashMap<String, PackageUsage> = HashMap::new();
    for hit in all_hits {
        let entry = by_pkg.entry(hit.package_key).or_default();
        for sym in &hit.symbols {
            if !entry.imported_symbols.contains(sym) && entry.imported_symbols.len() < 40 {
                entry.imported_symbols.push(sym.clone());
            }
        }
        if entry.call_sites.len() < 50 {
            entry.call_sites.push(CallSite {
                file_path: hit.file_path,
                line: hit.line,
                symbols: hit.symbols,
            });
        }
    }

    // Match extracted usage against declared graph nodes
    let mut matched_keys: HashSet<String> = HashSet::new();
    let mut active_direct = 0u32;
    let mut unused_bloat = 0u32;

    for node in dg.graph.node_weights_mut() {
        if node.depth == 0 {
            node.usage_status = UsageStatus::Unknown;
            continue;
        }

        let lookup_key = normalize_pkg_lookup(&node.ecosystem, &node.name);
        let found = by_pkg.contains_key(&lookup_key);
        if found {
            matched_keys.insert(lookup_key);
        }

        if node.depth == 1 {
            if found {
                node.usage_status = UsageStatus::ActiveDirect;
                active_direct += 1;
            } else {
                node.usage_status = UsageStatus::UnusedBloat;
                unused_bloat += 1;
            }
        } else {
            node.usage_status = if found {
                UsageStatus::ActiveDirect
            } else {
                UsageStatus::TransitiveOnly
            };
        }
    }

    let phantom_packages: Vec<String> = by_pkg
        .keys()
        .filter(|k| !matched_keys.contains(*k))
        .take(40)
        .cloned()
        .collect();

    UsageReport {
        by_package: by_pkg,
        active_direct_count: active_direct,
        unused_bloat_count: unused_bloat,
        phantom_packages,
    }
}

/// Normalizes a package name for matching between lockfiles and AST import specifiers.
pub fn normalize_pkg_lookup(ecosystem: &str, name: &str) -> String {
    match ecosystem {
        "cargo" => name.to_lowercase().replace('-', "_"),
        "pypi" => {
            let lower = name.to_lowercase().replace('-', "_");
            pypi_dist_to_module(&lower).to_string()
        }
        "npm" => name.to_lowercase(),
        "golang" => name.to_lowercase(),
        _ => name.to_lowercase(),
    }
}

fn pypi_dist_to_module(dist_lower: &str) -> &str {
    match dist_lower {
        "pyyaml" => "yaml",
        "pillow" => "pil",
        "scikit_learn" => "sklearn",
        "beautifulsoup4" => "bs4",
        "python_dotenv" => "dotenv",
        "opencv_python" => "cv2",
        "pyjwt" => "jwt",
        "python_dateutil" => "dateutil",
        "google_api_python_client" => "googleapiclient",
        other => other,
    }
}

fn byte_offset_to_line(source: &str, offset: usize) -> u32 {
    let clamped = offset.min(source.len());
    source[..clamped].bytes().filter(|&b| b == b'\n').count() as u32 + 1
}

/// Normalizes an npm import specifier (e.g. `@react-three/fiber/foo` -> `@react-three/fiber`,
/// `three/webgpu` -> `three`). Returns `None` for relative or Node built-in imports.
fn normalize_npm_specifier(spec: &str) -> Option<String> {
    if spec.starts_with('.') || spec.starts_with('/') || spec.starts_with("node:") {
        return None;
    }
    if spec.starts_with('@') {
        let mut parts = spec.split('/');
        let scope = parts.next()?;
        let pkg = parts.next()?;
        Some(format!("{scope}/{pkg}").to_lowercase())
    } else {
        let pkg = spec.split('/').next()?;
        Some(pkg.to_lowercase())
    }
}

fn extract_js_ts_imports(source: &str, rel_path: &str, file: &Path) -> Vec<RawImportHit> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file).unwrap_or_default();
    let parsed = Parser::new(&allocator, source, source_type).parse();

    let mut hits = Vec::new();

    for stmt in &parsed.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                if let Some(spec) = decl.source.value.as_str()
                    && let Some(pkg) = normalize_npm_specifier(spec)
                {
                    let mut syms = Vec::new();
                    if let Some(specifiers) = &decl.specifiers {
                        for s in specifiers {
                            match s {
                                    oxc_ast::ast::ImportDeclarationSpecifier::ImportSpecifier(
                                        is,
                                    ) => {
                                        syms.push(is.imported.name().to_string());
                                    }
                                    oxc_ast::ast::ImportDeclarationSpecifier::ImportDefaultSpecifier(
                                        id,
                                    ) => {
                                        syms.push(id.local.name.to_string());
                                    }
                                    oxc_ast::ast::ImportDeclarationSpecifier::ImportNamespaceSpecifier(
                                        ns,
                                    ) => {
                                        syms.push(format!("* as {}", ns.local.name));
                                    }
                                }
                        }
                    }
                    hits.push(RawImportHit {
                        package_key: pkg,
                        file_path: rel_path.to_string(),
                        line: byte_offset_to_line(source, decl.span.start as usize),
                        symbols: syms,
                    });
                }
            }
            Statement::ExportAllDeclaration(decl) => {
                if let Some(spec) = decl.source.value.as_str()
                    && let Some(pkg) = normalize_npm_specifier(spec)
                {
                    hits.push(RawImportHit {
                        package_key: pkg,
                        file_path: rel_path.to_string(),
                        line: byte_offset_to_line(source, decl.span.start as usize),
                        symbols: vec!["export *".to_string()],
                    });
                }
            }
            Statement::ExpressionStatement(expr_stmt) => {
                if let Expression::CallExpression(call) = &expr_stmt.expression
                    && let Expression::Identifier(id) = &call.callee
                    && id.name == "require"
                    && let Some(Argument::StringLiteral(lit)) = call.arguments.first()
                    && let Some(spec) = lit.value.as_str()
                    && let Some(pkg) = normalize_npm_specifier(spec)
                {
                    hits.push(RawImportHit {
                        package_key: pkg,
                        file_path: rel_path.to_string(),
                        line: byte_offset_to_line(source, call.span.start as usize),
                        symbols: vec!["require()".to_string()],
                    });
                }
            }
            _ => {}
        }
    }

    hits
}

fn extract_rust_imports(source: &str, rel_path: &str) -> Vec<RawImportHit> {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let mut hits = Vec::new();
    let mut cursor = tree.walk();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        match node.kind() {
            "use_declaration" => {
                if let Ok(text) = node.utf8_text(source.as_bytes()) {
                    let trimmed = text
                        .trim_start_matches("pub")
                        .trim()
                        .trim_start_matches("use")
                        .trim()
                        .trim_start_matches("::");
                    if let Some(crate_ident) = trimmed
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .find(|s| !s.is_empty())
                        && !matches!(
                            crate_ident,
                            "crate" | "self" | "super" | "std" | "core" | "alloc"
                        )
                    {
                        let sym = trimmed
                            .trim_end_matches(';')
                            .chars()
                            .take(64)
                            .collect::<String>();
                        hits.push(RawImportHit {
                            package_key: crate_ident.to_lowercase(),
                            file_path: rel_path.to_string(),
                            line: node.start_position().row as u32 + 1,
                            symbols: vec![sym],
                        });
                    }
                }
            }
            "extern_crate_declaration" => {
                if let Ok(text) = node.utf8_text(source.as_bytes()) {
                    let parts: Vec<&str> = text.split_whitespace().collect();
                    if let Some(name) = parts.get(2) {
                        let clean = name.trim_end_matches(';');
                        hits.push(RawImportHit {
                            package_key: clean.to_lowercase(),
                            file_path: rel_path.to_string(),
                            line: node.start_position().row as u32 + 1,
                            symbols: vec![format!("extern crate {clean}")],
                        });
                    }
                }
            }
            _ => {
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }

    hits
}

fn extract_python_imports(source: &str, rel_path: &str) -> Vec<RawImportHit> {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let mut hits = Vec::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        // Skip `if TYPE_CHECKING:` blocks per SESSION_0_ARCHITECTURE.md
        if node.kind() == "if_statement"
            && let Ok(text) = node.utf8_text(source.as_bytes())
            && text.lines().next().unwrap_or("").contains("TYPE_CHECKING")
        {
            continue;
        }

        match node.kind() {
            "import_statement" => {
                if let Ok(text) = node.utf8_text(source.as_bytes()) {
                    let rest = text.trim_start_matches("import").trim();
                    for item in rest.split(',') {
                        let mod_name = item
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .split('.')
                            .next()
                            .unwrap_or("");
                        if !mod_name.is_empty() {
                            hits.push(RawImportHit {
                                package_key: mod_name.to_lowercase(),
                                file_path: rel_path.to_string(),
                                line: node.start_position().row as u32 + 1,
                                symbols: vec![item.trim().to_string()],
                            });
                        }
                    }
                }
            }
            "import_from_statement" => {
                if let Ok(text) = node.utf8_text(source.as_bytes()) {
                    let rest = text.trim_start_matches("from").trim();
                    if rest.starts_with('.') {
                        continue; // relative import
                    }
                    if let Some((mod_part, sym_part)) = rest.split_once("import") {
                        let top = mod_part.trim().split('.').next().unwrap_or("").trim();
                        if !top.is_empty() {
                            let syms: Vec<String> = sym_part
                                .trim()
                                .trim_matches(|c| c == '(' || c == ')')
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            hits.push(RawImportHit {
                                package_key: top.to_lowercase(),
                                file_path: rel_path.to_string(),
                                line: node.start_position().row as u32 + 1,
                                symbols: syms,
                            });
                        }
                    }
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }

    hits
}

fn extract_go_imports(source: &str, rel_path: &str) -> Vec<RawImportHit> {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let mut hits = Vec::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        if node.kind() == "import_spec" {
            if let Ok(text) = node.utf8_text(source.as_bytes())
                && let Some(start_q) = text.find('"')
                && let Some(end_q) = text[start_q + 1..].find('"')
            {
                let path = &text[start_q + 1..start_q + 1 + end_q];
                // External Go modules contain a domain dot in the first segment
                if path.split('/').next().unwrap_or("").contains('.') {
                    let parts: Vec<&str> = path.split('/').collect();
                    let module_key = if parts.len() >= 3 {
                        format!("{}/{}/{}", parts[0], parts[1], parts[2]).to_lowercase()
                    } else {
                        path.to_lowercase()
                    };
                    hits.push(RawImportHit {
                        package_key: module_key,
                        file_path: rel_path.to_string(),
                        line: node.start_position().row as u32 + 1,
                        symbols: vec![path.to_string()],
                    });
                }
            }
        } else {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                stack.push(child);
            }
        }
    }

    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_js_ts_imports_with_oxc() {
        let code = r#"
import { useRef } from "react";
import { WebGPURenderer } from "three/webgpu";
import { open } from "@tauri-apps/plugin-dialog";
import "./App.css";
"#;
        let hits = extract_js_ts_imports(code, "src/App.tsx", Path::new("src/App.tsx"));
        let keys: Vec<&str> = hits.iter().map(|h| h.package_key.as_str()).collect();
        assert!(keys.contains(&"react"));
        assert!(keys.contains(&"three"));
        assert!(keys.contains(&"@tauri-apps/plugin-dialog"));
        assert_eq!(keys.len(), 3);
    }

    #[test]
    fn extracts_rust_python_and_go_imports_with_tree_sitter() {
        let rs = "use petgraph::graph::DiGraph;\nuse std::collections::HashMap;\n";
        let rs_hits = extract_rust_imports(rs, "src/lib.rs");
        assert_eq!(rs_hits.len(), 1);
        assert_eq!(rs_hits[0].package_key, "petgraph");

        let py = "import yaml\nfrom typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import mypy_extensions\n";
        let py_hits = extract_python_imports(py, "app.py");
        assert!(py_hits.iter().any(|h| h.package_key == "yaml"));
        assert!(!py_hits.iter().any(|h| h.package_key == "mypy_extensions"));

        let go = "package main\nimport (\n\t\"fmt\"\n\t\"github.com/gin-gonic/gin\"\n)\n";
        let go_hits = extract_go_imports(go, "main.go");
        assert_eq!(go_hits.len(), 1);
        assert_eq!(go_hits[0].package_key, "github.com/gin-gonic/gin");
    }
}
