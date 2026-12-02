use keyring::Entry;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use specta::Type;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const KEYRING_SERVICE: &str = "com.dagui.auditor";
const GITHUB_PAT_ACCOUNT: &str = "github_pat";

/// Map of `(purl, approval_kind)` to `(pin_sha256, note)`.
pub type ApprovalMap = HashMap<(String, String), (String, String)>;

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct CachedMetadataRow {
    pub purl: String,
    pub declared_license: Option<String>,
    pub is_deprecated: bool,
    pub is_malicious: bool,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotPackageEntry {
    pub purl: String,
    pub name: String,
    pub version: String,
    pub ecosystem: String,
}

#[derive(Debug, Clone)]
pub struct ScanSnapshotRow {
    pub id: String,
    pub source_label: String,
    pub ecosystem: String,
    pub node_count: u32,
    pub edge_count: u32,
    pub vuln_count: u32,
    pub created_at: u32,
}

/// Lightweight thread-safe SQLite connection pool wrapper for Tauri state.
/// Synchronous `rusqlite` calls should be invoked inside `tokio::task::spawn_blocking`.
#[derive(Clone)]
pub struct DbPool {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct PingResponse {
    pub status: String,
    pub db_journal_mode: String,
    pub schema_tables: Vec<String>,
}

impl DbPool {
    /// Opens (or creates) the SQLite database at `db_path`, enables WAL mode and
    /// foreign keys, and initializes the Dependencies Auditor schema.
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create app data directory: {e}"))?;
        }

        let conn = Connection::open(db_path)
            .map_err(|e| format!("Failed to open SQLite database: {e}"))?;

        Self::configure_and_migrate(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens an in-memory SQLite database (used in unit tests).
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("Failed to open in-memory SQLite database: {e}"))?;
        Self::configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn configure_and_migrate(conn: &Connection) -> Result<(), String> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS projects (
                id                   TEXT PRIMARY KEY,
                name                 TEXT NOT NULL,
                source_type          TEXT NOT NULL,
                repo_url             TEXT,
                local_path           TEXT,
                commit_sha           TEXT,
                distribution_profile TEXT NOT NULL DEFAULT 'proprietary_static',
                created_at           INTEGER NOT NULL,
                updated_at           INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS packages (
                purl                 TEXT PRIMARY KEY,
                ecosystem            TEXT NOT NULL,
                name                 TEXT NOT NULL,
                version              TEXT NOT NULL,
                integrity_hash       TEXT,
                declared_license     TEXT,
                detected_license     TEXT,
                is_deprecated        INTEGER NOT NULL DEFAULT 0,
                libyear              REAL,
                updated_at           INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS graph_edges (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id           TEXT NOT NULL,
                source_purl          TEXT NOT NULL,
                target_purl          TEXT NOT NULL,
                scope                TEXT NOT NULL DEFAULT 'runtime',
                version_constraint   TEXT,
                depth                INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (target_purl) REFERENCES packages(purl) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_graph_edges_project
                ON graph_edges(project_id);
            CREATE INDEX IF NOT EXISTS idx_graph_edges_source_target
                ON graph_edges(project_id, source_purl, target_purl);

            CREATE TABLE IF NOT EXISTS audit_findings (
                id                       TEXT PRIMARY KEY,
                project_id               TEXT NOT NULL,
                package_purl             TEXT NOT NULL,
                category                 TEXT NOT NULL,
                severity                 TEXT NOT NULL,
                advisory_id              TEXT,
                title                    TEXT NOT NULL,
                description              TEXT,
                epss_score               REAL,
                in_kev                   INTEGER NOT NULL DEFAULT 0,
                reachability_tier        TEXT,
                risk_accepted_until_hash TEXT,
                created_at               INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_findings_project
                ON audit_findings(project_id);
            CREATE INDEX IF NOT EXISTS idx_audit_findings_package
                ON audit_findings(package_purl);

            -- Session 3: Offline OSV vulnerability mirror & 24h query cache
            CREATE TABLE IF NOT EXISTS osv_advisories (
                ecosystem    TEXT NOT NULL,
                package_name TEXT NOT NULL,
                advisory_id  TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                updated_at   INTEGER NOT NULL,
                PRIMARY KEY (ecosystem, package_name, advisory_id)
            );

            CREATE INDEX IF NOT EXISTS idx_osv_lookup
                ON osv_advisories(ecosystem, package_name);

            -- Session 3: deps.dev package license & findings cache (24h TTL)
            CREATE TABLE IF NOT EXISTS package_metadata_cache (
                purl             TEXT PRIMARY KEY,
                declared_license TEXT,
                is_deprecated    INTEGER NOT NULL DEFAULT 0,
                is_malicious     INTEGER NOT NULL DEFAULT 0,
                summary          TEXT,
                updated_at       INTEGER NOT NULL
            );

            -- Session 3: SHA-256 hash-pinned risk acceptances & license clarifications
            CREATE TABLE IF NOT EXISTS hash_pinned_approvals (
                purl          TEXT NOT NULL,
                approval_kind TEXT NOT NULL,
                pin_sha256    TEXT NOT NULL,
                note          TEXT NOT NULL,
                created_at    INTEGER NOT NULL,
                PRIMARY KEY (purl, approval_kind)
            );

            -- Session 4: Maintenance health (OpenSSF Scorecard & CHAOSS) 24h cache
            CREATE TABLE IF NOT EXISTS health_cache (
                purl         TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                updated_at   INTEGER NOT NULL
            );

            -- Session 4: Historical scan snapshots for Graph Diffing
            CREATE TABLE IF NOT EXISTS scan_snapshots (
                id            TEXT PRIMARY KEY,
                source_label  TEXT NOT NULL,
                ecosystem     TEXT NOT NULL,
                node_count    INTEGER NOT NULL,
                edge_count    INTEGER NOT NULL,
                vuln_count    INTEGER NOT NULL,
                packages_json TEXT NOT NULL,
                created_at    INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scan_snapshots_created
                ON scan_snapshots(created_at DESC);
            "#,
        )
        .map_err(|e| format!("Failed to initialize SQLite schema: {e}"))?;

        Ok(())
    }

    pub fn health_check(&self) -> Result<PingResponse, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;

        let db_journal_mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .map_err(|e| format!("Failed to query journal_mode: {e}"))?;

        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;",
            )
            .map_err(|e| format!("Failed to prepare schema query: {e}"))?;

        let tables_iter = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("Failed to query schema tables: {e}"))?;

        let mut schema_tables = Vec::new();
        for table in tables_iter {
            schema_tables.push(table.map_err(|e| format!("Row read error: {e}"))?);
        }

        Ok(PingResponse {
            status: "pong".to_string(),
            db_journal_mode,
            schema_tables,
        })
    }

    /// Bulk-inserts `(ecosystem_lower, package_lower, advisory_id, payload_json)` into SQLite WAL.
    pub fn upsert_osv_advisories(
        &self,
        rows: &[(String, String, String, String)],
    ) -> Result<usize, String> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to start OSV transaction: {e}"))?;
        let ts = now_epoch();
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO osv_advisories (ecosystem, package_name, advisory_id, payload_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5);",
                )
                .map_err(|e| format!("Failed to prepare OSV insert: {e}"))?;

            for (eco, pkg, id, json) in rows {
                stmt.execute(params![
                    eco.to_lowercase(),
                    pkg.to_lowercase(),
                    id,
                    json,
                    ts
                ])
                .map_err(|e| format!("Failed to insert OSV row: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit OSV batch: {e}"))?;
        Ok(rows.len())
    }

    pub fn get_osv_advisories_for_package(
        &self,
        ecosystem: &str,
        package_name: &str,
    ) -> Result<Vec<String>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT payload_json FROM osv_advisories WHERE ecosystem = ?1 AND package_name = ?2;",
            )
            .map_err(|e| format!("Failed to prepare OSV lookup: {e}"))?;

        let rows = stmt
            .query_map(
                params![ecosystem.to_lowercase(), package_name.to_lowercase()],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| format!("OSV query failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("OSV row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn osv_mirror_count(&self, ecosystem: Option<&str>) -> Result<u32, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let count: i64 = if let Some(eco) = ecosystem {
            conn.query_row(
                "SELECT COUNT(*) FROM osv_advisories WHERE ecosystem = ?1;",
                params![eco.to_lowercase()],
                |r| r.get(0),
            )
            .map_err(|e| format!("OSV count failed: {e}"))?
        } else {
            conn.query_row("SELECT COUNT(*) FROM osv_advisories;", [], |r| r.get(0))
                .map_err(|e| format!("OSV count failed: {e}"))?
        };
        Ok(count.max(0) as u32)
    }

    pub fn get_cached_metadata(
        &self,
        purl: &str,
        ttl_secs: i64,
    ) -> Result<Option<CachedMetadataRow>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let cutoff = now_epoch() - ttl_secs;
        conn.query_row(
            "SELECT purl, declared_license, is_deprecated, is_malicious, summary
             FROM package_metadata_cache WHERE purl = ?1 AND updated_at >= ?2;",
            params![purl, cutoff],
            |r| {
                Ok(CachedMetadataRow {
                    purl: r.get(0)?,
                    declared_license: r.get(1)?,
                    is_deprecated: r.get::<_, i64>(2)? != 0,
                    is_malicious: r.get::<_, i64>(3)? != 0,
                    summary: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("Metadata cache read failed: {e}"))
    }

    pub fn put_cached_metadata(&self, row: &CachedMetadataRow) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO package_metadata_cache
             (purl, declared_license, is_deprecated, is_malicious, summary, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            params![
                row.purl,
                row.declared_license,
                i64::from(row.is_deprecated),
                i64::from(row.is_malicious),
                row.summary,
                now_epoch()
            ],
        )
        .map_err(|e| format!("Metadata cache write failed: {e}"))?;
        Ok(())
    }

    /// Stores a SHA-256 hash-pinned approval (`"leakage"` or `"license:<spdx>"`).
    /// Automatically invalidated whenever the package's `pin_sha256` changes in a future update.
    pub fn upsert_hash_approval(
        &self,
        purl: &str,
        approval_kind: &str,
        pin_sha256: &str,
        note: &str,
    ) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO hash_pinned_approvals (purl, approval_kind, pin_sha256, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5);",
            params![purl, approval_kind, pin_sha256, note, now_epoch()],
        )
        .map_err(|e| format!("Failed to save hash-pinned approval: {e}"))?;
        Ok(())
    }

    /// Returns all stored approvals as `ApprovalMap` (`(purl, approval_kind) -> (pin_sha256, note)`).
    pub fn load_all_approvals(&self) -> Result<ApprovalMap, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT purl, approval_kind, pin_sha256, note FROM hash_pinned_approvals;")
            .map_err(|e| format!("Failed to query approvals: {e}"))?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|e| format!("Failed to read approvals: {e}"))?;

        let mut map = HashMap::new();
        for row in rows {
            let (purl, kind, sha, note) = row.map_err(|e| format!("Approval row error: {e}"))?;
            map.insert((purl, kind), (sha, note));
        }
        Ok(map)
    }

    pub fn get_cached_health(&self, purl: &str, ttl_secs: i64) -> Result<Option<String>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let cutoff = now_epoch() - ttl_secs;
        conn.query_row(
            "SELECT payload_json FROM health_cache WHERE purl = ?1 AND updated_at >= ?2;",
            params![purl, cutoff],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("Health cache read failed: {e}"))
    }

    pub fn put_cached_health(&self, purl: &str, payload_json: &str) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO health_cache (purl, payload_json, updated_at)
             VALUES (?1, ?2, ?3);",
            params![purl, payload_json, now_epoch()],
        )
        .map_err(|e| format!("Health cache write failed: {e}"))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_scan_snapshot(
        &self,
        source_label: &str,
        ecosystem: &str,
        node_count: u32,
        edge_count: u32,
        vuln_count: u32,
        packages: &[SnapshotPackageEntry],
    ) -> Result<String, String> {
        let ts = now_epoch();
        let id = format!(
            "snap-{ts}-{}",
            packages.len().wrapping_mul(31) ^ (node_count as usize)
        );
        let packages_json = serde_json::to_string(packages)
            .map_err(|e| format!("Failed to serialize snapshot packages: {e}"))?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO scan_snapshots
             (id, source_label, ecosystem, node_count, edge_count, vuln_count, packages_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                id,
                source_label,
                ecosystem,
                i64::from(node_count),
                i64::from(edge_count),
                i64::from(vuln_count),
                packages_json,
                ts
            ],
        )
        .map_err(|e| format!("Failed to save scan snapshot: {e}"))?;

        // Keep the latest 40 snapshots so the local database stays compact
        let _ = conn.execute(
            "DELETE FROM scan_snapshots WHERE id NOT IN (
                SELECT id FROM scan_snapshots ORDER BY created_at DESC LIMIT 40
            );",
            [],
        );

        Ok(id)
    }

    pub fn list_scan_snapshots(&self, limit: u32) -> Result<Vec<ScanSnapshotRow>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, source_label, ecosystem, node_count, edge_count, vuln_count, created_at
                 FROM scan_snapshots ORDER BY created_at DESC LIMIT ?1;",
            )
            .map_err(|e| format!("Failed to prepare snapshot list query: {e}"))?;

        let rows = stmt
            .query_map(params![i64::from(limit)], |r| {
                Ok(ScanSnapshotRow {
                    id: r.get(0)?,
                    source_label: r.get(1)?,
                    ecosystem: r.get(2)?,
                    node_count: r.get::<_, i64>(3)?.max(0) as u32,
                    edge_count: r.get::<_, i64>(4)?.max(0) as u32,
                    vuln_count: r.get::<_, i64>(5)?.max(0) as u32,
                    created_at: r.get::<_, i64>(6)?.max(0) as u32,
                })
            })
            .map_err(|e| format!("Failed to query snapshots: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("Snapshot row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn load_scan_snapshot(
        &self,
        snapshot_id: &str,
    ) -> Result<Option<(ScanSnapshotRow, Vec<SnapshotPackageEntry>)>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let row = conn
            .query_row(
                "SELECT id, source_label, ecosystem, node_count, edge_count, vuln_count, created_at, packages_json
                 FROM scan_snapshots WHERE id = ?1;",
                params![snapshot_id],
                |r| {
                    Ok((
                        ScanSnapshotRow {
                            id: r.get(0)?,
                            source_label: r.get(1)?,
                            ecosystem: r.get(2)?,
                            node_count: r.get::<_, i64>(3)?.max(0) as u32,
                            edge_count: r.get::<_, i64>(4)?.max(0) as u32,
                            vuln_count: r.get::<_, i64>(5)?.max(0) as u32,
                            created_at: r.get::<_, i64>(6)?.max(0) as u32,
                        },
                        r.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("Failed to load snapshot: {e}"))?;

        if let Some((meta, json)) = row {
            let pkgs: Vec<SnapshotPackageEntry> = serde_json::from_str(&json)
                .map_err(|e| format!("Failed to parse snapshot packages JSON: {e}"))?;
            Ok(Some((meta, pkgs)))
        } else {
            Ok(None)
        }
    }
}

/// Rust-only OS credential storage backed by Windows Credential Manager / macOS Keychain.
/// Secrets are never returned to JavaScript.
pub struct KeyringStore;

impl KeyringStore {
    fn entry(account: &str) -> Result<Entry, String> {
        Entry::new(KEYRING_SERVICE, account)
            .map_err(|e| format!("Failed to initialize OS keyring entry: {e}"))
    }

    pub fn store_github_token(token: &str) -> Result<(), String> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err("Token cannot be empty".to_string());
        }
        Self::entry(GITHUB_PAT_ACCOUNT)?
            .set_password(trimmed)
            .map_err(|e| format!("Failed to store token in OS keyring: {e}"))
    }

    pub fn has_github_token() -> Result<bool, String> {
        match Self::entry(GITHUB_PAT_ACCOUNT)?.get_password() {
            Ok(secret) => Ok(!secret.is_empty()),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(format!("Failed to query OS keyring: {e}")),
        }
    }

    /// Rust-only accessor for authenticated backend HTTP clients (e.g. GitHub API).
    /// Must NEVER be exposed directly to JavaScript / Tauri invoke commands.
    pub fn get_github_token_internal() -> Result<Option<String>, String> {
        match Self::entry(GITHUB_PAT_ACCOUNT)?.get_password() {
            Ok(secret) if !secret.is_empty() => Ok(Some(secret)),
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("Failed to read token from OS keyring: {e}")),
        }
    }

    pub fn clear_github_token() -> Result<(), String> {
        match Self::entry(GITHUB_PAT_ACCOUNT)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("Failed to delete token from OS keyring: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializes_sqlite_wal_and_hash_pinned_approvals() {
        let pool = DbPool::open_in_memory().expect("in-memory SQLite pool should initialize");
        let health = pool.health_check().expect("health_check should succeed");
        assert_eq!(health.status, "pong");
        assert!(health.schema_tables.contains(&"osv_advisories".to_string()));
        assert!(
            health
                .schema_tables
                .contains(&"hash_pinned_approvals".to_string())
        );

        pool.upsert_hash_approval("pkg:npm/demo@1.0.0", "leakage", "sha256-abc", "Reviewed")
            .unwrap();
        let approvals = pool.load_all_approvals().unwrap();
        assert_eq!(
            approvals.get(&("pkg:npm/demo@1.0.0".into(), "leakage".into())),
            Some(&("sha256-abc".into(), "Reviewed".into()))
        );

        // Session 4: health_cache & scan_snapshots verification
        assert!(health.schema_tables.contains(&"health_cache".to_string()));
        assert!(health.schema_tables.contains(&"scan_snapshots".to_string()));

        pool.put_cached_health("pkg:cargo/serde@1.0.0", r#"{"status":"Healthy"}"#)
            .unwrap();
        assert_eq!(
            pool.get_cached_health("pkg:cargo/serde@1.0.0", 86_400)
                .unwrap()
                .as_deref(),
            Some(r#"{"status":"Healthy"}"#)
        );

        let snap_id = pool
            .save_scan_snapshot(
                "Cargo.lock",
                "cargo",
                2,
                1,
                0,
                &[SnapshotPackageEntry {
                    purl: "pkg:cargo/serde@1.0.0".into(),
                    name: "serde".into(),
                    version: "1.0.0".into(),
                    ecosystem: "cargo".into(),
                }],
            )
            .unwrap();
        let snaps = pool.list_scan_snapshots(10).unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].id, snap_id);
        let (_, pkgs) = pool.load_scan_snapshot(&snap_id).unwrap().unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "serde");
    }
}
