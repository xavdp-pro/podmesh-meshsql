// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deterministic SQL Gate & Controlled `MySqlDialect` Compatibility Translator.
//!
//! Enforces Council `P0` determinism and safety invariants before any statement enters Raft:
//! - Rejects `ATTACH` / `DETACH` (non-atomic in SQLite WAL across power loss).
//! - Rejects `PRAGMA synchronous = OFF` and `PRAGMA journal_mode = ...` overrides.
//! - Rejects non-deterministic write functions (`RANDOM()`, `UUID()`, `NEWID()`).
//! - Rejects InnoDB locking reads (`SELECT ... FOR UPDATE` / `LOCK IN SHARE MODE`) fail-closed
//!   so callers never silently lose pessimistic row-lock semantics.
//! - Materializes leader-evaluated `NOW()` / `CURRENT_TIMESTAMP` literals before Raft append so
//!   every replica applies bit-for-bit identical values.
//! - Optionally translates controlled MariaDB/MySQL idioms (`AUTO_INCREMENT`, backticks,
//!   `ON DUPLICATE KEY UPDATE col = VALUES(col)`) into deterministic `STRICT`-compatible SQLite SQL.

use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    Expr, LockType, OnConflict, OnConflictAction, OnInsert, Query, SelectItem, SetExpr,
    SqliteOnConflict, Statement,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect};
use sqlparser::parser::Parser;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

/// Kernel `SO_PEERCRED` least-privilege SQL role enforced on Unix Domain Sockets (`--uid-acl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UidSqlRole {
    /// Full DDL + DML + cluster/partition administrative operations (`DB engine` / migration steward).
    #[default]
    Admin,
    /// Runtime application process (`SELECT`, `INSERT`, `UPDATE`, `DELETE` only; zero `CREATE`/`ALTER`/`DROP`/`TRUNCATE` or admin control ops).
    AppDml,
    /// Append-only audit/event writer (`SELECT` and pure non-overwriting `INSERT` only; rejects `UPDATE`, `DELETE`, `REPLACE`, and DDL).
    AppendOnly,
    /// Strictly read-only consumer (`SELECT` / `EXPLAIN SELECT` / `Status` only; rejects all `/tx` writes and admin control ops).
    Reader,
}

impl UidSqlRole {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Self::Admin),
            "app" | "app-dml" | "app_dml" | "dml" => Ok(Self::AppDml),
            "append" | "append-only" | "append_only" => Ok(Self::AppendOnly),
            "reader" | "read-only" | "read_only" | "ro" => Ok(Self::Reader),
            other => Err(format!(
                "Unknown UID SQL role '{}' (expected admin, app, append, or reader)",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::AppDml => "app",
            Self::AppendOnly => "append",
            Self::Reader => "reader",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialectProfile {
    #[default]
    Standard,
    MysqlCompat,
}

#[derive(Clone)]
struct CachedWriteTemplate {
    rewritten_sql: Arc<String>,
    needs_timestamp_materialization: bool,
}

const TEMPLATE_SHARDS: usize = 8;
const MAX_TEMPLATES_PER_SHARD: usize = 512;

fn shard_idx(profile: SqlDialectProfile, sql: &str) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    profile.hash(&mut h);
    sql.hash(&mut h);
    (h.finish() as usize) & (TEMPLATE_SHARDS - 1)
}

fn read_template_shards() -> &'static [Mutex<HashMap<(SqlDialectProfile, String), Arc<String>>>; TEMPLATE_SHARDS] {
    static CACHE: OnceLock<[Mutex<HashMap<(SqlDialectProfile, String), Arc<String>>>; TEMPLATE_SHARDS]> =
        OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| Mutex::new(HashMap::with_capacity(64))))
}

fn write_template_shards() -> &'static [Mutex<HashMap<(SqlDialectProfile, String), CachedWriteTemplate>>; TEMPLATE_SHARDS] {
    static CACHE: OnceLock<[Mutex<HashMap<(SqlDialectProfile, String), CachedWriteTemplate>>; TEMPLATE_SHARDS]> =
        OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| Mutex::new(HashMap::with_capacity(64))))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for GuardError {}

/// Enforces kernel `SO_PEERCRED` least-privilege `UidSqlRole` on a write transaction statement.
pub fn validate_statement_for_uid_role(
    raw_sql: &str,
    profile: SqlDialectProfile,
    role: UidSqlRole,
) -> Result<(), GuardError> {
    if role == UidSqlRole::Admin {
        return Ok(());
    }
    if role == UidSqlRole::Reader {
        return Err(GuardError {
            code: "ErrWriteForbiddenForReaderRole",
            message: "Read-only UID role 'reader' is forbidden from executing write transactions"
                .to_string(),
        });
    }

    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err(GuardError {
            code: "EmptyStatement",
            message: "SQL statement cannot be empty".to_string(),
        });
    }

    let upper = trimmed.to_ascii_uppercase();
    for forbidden_prefix in [
        "PRAGMA ",
        "PRAGMA;",
        "ATTACH ",
        "DETACH ",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
    ] {
        if upper == forbidden_prefix.trim() || upper.starts_with(forbidden_prefix) {
            return Err(GuardError {
                code: "ErrDdlForbiddenForAppRole",
                message: format!(
                    "Engine/schema directive '{}' requires 'admin' UID role",
                    forbidden_prefix.trim()
                ),
            });
        }
    }

    let stmts = match profile {
        SqlDialectProfile::Standard => Parser::parse_sql(&GenericDialect {}, trimmed),
        SqlDialectProfile::MysqlCompat => Parser::parse_sql(&MySqlDialect {}, trimmed),
    }
    .map_err(|e| GuardError {
        code: "SqlSyntaxError",
        message: e.to_string(),
    })?;

    if stmts.len() != 1 {
        return Err(GuardError {
            code: "MultiStatementForbidden",
            message: "Each statement entry in TransactionCommand must contain exactly 1 statement"
                .to_string(),
        });
    }

    let upper_check = trimmed.to_ascii_uppercase();
    if role != UidSqlRole::Admin
        && (upper_check.contains("_MESHSQL_META") || upper_check.contains("_MESHSQL_DEDUP"))
    {
        return Err(GuardError {
            code: "ErrEngineTableForbidden",
            message: "Internal engine tables (_meshsql_meta, _meshsql_dedup) are restricted to 'admin' UID role"
                .to_string(),
        });
    }

    match role {
        UidSqlRole::Admin => Ok(()),
        UidSqlRole::Reader => Err(GuardError {
            code: "ErrWriteForbiddenForReaderRole",
            message: "Read-only UID role 'reader' is forbidden from executing write transactions"
                .to_string(),
        }),
        UidSqlRole::AppDml => match &stmts[0] {
            Statement::Insert(_)
            | Statement::Update(_)
            | Statement::Delete(_)
            | Statement::Query(_) => Ok(()),
            _ => Err(GuardError {
                code: "ErrDdlForbiddenForAppRole",
                message: "Application UID role 'app' is restricted to DML (SELECT/INSERT/UPDATE/DELETE); DDL requires 'admin' UID role"
                    .to_string(),
            }),
        },
        UidSqlRole::AppendOnly => match &stmts[0] {
            Statement::Query(_) => Ok(()),
            Statement::Insert(ins) => {
                let mutates_existing = ins.replace_into
                    || matches!(ins.or, Some(SqliteOnConflict::Replace))
                    || matches!(
                        ins.on,
                        Some(OnInsert::DuplicateKeyUpdate(_))
                            | Some(OnInsert::OnConflict(OnConflict {
                                action: OnConflictAction::DoUpdate(_),
                                ..
                            }))
                    );
                if mutates_existing {
                    Err(GuardError {
                        code: "ErrMutationForbiddenForAppendRole",
                        message: "Append-only UID role 'append' forbids overwriting REPLACE or ON CONFLICT DO UPDATE"
                            .to_string(),
                    })
                } else {
                    Ok(())
                }
            }
            _ => Err(GuardError {
                code: "ErrMutationForbiddenForAppendRole",
                message: "Append-only UID role 'append' is restricted to pure INSERT and SELECT"
                    .to_string(),
            }),
        },
    }
}

/// Inspects and normalizes a write statement prior to Raft log append.
pub fn validate_and_normalize_write_sql(
    raw_sql: &str,
    profile: SqlDialectProfile,
    leader_now_iso: &str,
) -> Result<String, GuardError> {
    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err(GuardError {
            code: "EmptyStatement",
            message: "SQL statement cannot be empty".to_string(),
        });
    }

    // A3.1 Fast-path: check sharded validated write template cache before invoking sqlparser
    let sidx = shard_idx(profile, trimmed);
    if let Ok(guard) = write_template_shards()[sidx].lock() {
        if let Some(entry) = guard.get(&(profile, trimmed.to_string())) {
            return if entry.needs_timestamp_materialization {
                Ok(materialize_deterministic_now(
                    entry.rewritten_sql.as_str(),
                    leader_now_iso,
                ))
            } else {
                Ok(entry.rewritten_sql.as_ref().clone())
            };
        }
    }

    let upper = trimmed.to_ascii_uppercase();

    if upper.contains("'NOW'") || upper.contains("\"NOW\"") {
        return Err(GuardError {
            code: "NonDeterministicTimeForbidden",
            message: "SQLite ('now') time modifiers diverge across replicas; pass explicit ISO-8601 UTC parameters or NOW()/CURRENT_TIMESTAMP"
                .to_string(),
        });
    }

    // 1. Fast structural rejections for SQLite-specific unsafe statements
    if upper.starts_with("ATTACH ") || upper.starts_with("DETACH ") {
        return Err(GuardError {
            code: "AttachForbidden",
            message: "ATTACH/DETACH DATABASE breaks WAL crash atomicity; use MeshSQL partitions"
                .to_string(),
        });
    }
    if upper.starts_with("PRAGMA ") {
        if upper.contains("SYNCHRONOUS") || upper.contains("JOURNAL_MODE") {
            return Err(GuardError {
                code: "UnsafePragmaForbidden",
                message: "Mutating PRAGMA journal_mode or synchronous is forbidden by LAW 1"
                    .to_string(),
            });
        }
    }

    // 2. Parse AST with sqlparser to catch locking clauses, multi-statement smuggling, and non-determinism
    let stmts = match profile {
        SqlDialectProfile::Standard => Parser::parse_sql(&GenericDialect {}, trimmed),
        SqlDialectProfile::MysqlCompat => Parser::parse_sql(&MySqlDialect {}, trimmed),
    }
    .map_err(|e| GuardError {
        code: "SqlSyntaxError",
        message: e.to_string(),
    })?;

    if stmts.len() != 1 {
        return Err(GuardError {
            code: "MultiStatementForbidden",
            message: "Each statement entry in TransactionCommand must contain exactly 1 statement"
                .to_string(),
        });
    }

    inspect_statement_ast(&stmts[0], true)?;

    // 3. Controlled normalization (MySQL compat rewrites cached per template; timestamps materialized per tx)
    let rewritten = if profile == SqlDialectProfile::MysqlCompat {
        rewrite_mysql_idioms(trimmed)?
    } else {
        trimmed.to_string()
    };

    let rewritten_upper = rewritten.to_ascii_uppercase();
    let needs_ts =
        rewritten_upper.contains("NOW()") || rewritten_upper.contains("CURRENT_TIMESTAMP");

    if let Ok(mut guard) = write_template_shards()[sidx].lock() {
        if guard.len() >= MAX_TEMPLATES_PER_SHARD {
            guard.clear();
        }
        guard.insert(
            (profile, trimmed.to_string()),
            CachedWriteTemplate {
                rewritten_sql: Arc::new(rewritten.clone()),
                needs_timestamp_materialization: needs_ts,
            },
        );
    }

    if needs_ts {
        Ok(materialize_deterministic_now(&rewritten, leader_now_iso))
    } else {
        Ok(rewritten)
    }
}

/// Validates a read-only query (`SELECT` / `EXPLAIN`) and rejects mutating or locking constructs.
pub fn validate_read_only_sql(
    raw_sql: &str,
    profile: SqlDialectProfile,
) -> Result<String, GuardError> {
    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err(GuardError {
            code: "EmptyStatement",
            message: "SQL query cannot be empty".to_string(),
        });
    }

    // A3.1 Fast-path: check sharded validated read template cache before invoking sqlparser
    let sidx = shard_idx(profile, trimmed);
    if let Ok(guard) = read_template_shards()[sidx].lock() {
        if let Some(valid) = guard.get(&(profile, trimmed.to_string())) {
            return Ok(valid.as_ref().clone());
        }
    }

    let stmts = match profile {
        SqlDialectProfile::Standard => Parser::parse_sql(&GenericDialect {}, trimmed),
        SqlDialectProfile::MysqlCompat => Parser::parse_sql(&MySqlDialect {}, trimmed),
    }
    .map_err(|e| GuardError {
        code: "SqlSyntaxError",
        message: e.to_string(),
    })?;

    if stmts.len() != 1 {
        return Err(GuardError {
            code: "MultiStatementForbidden",
            message: "Read query must contain exactly 1 SELECT or EXPLAIN statement".to_string(),
        });
    }

    match &stmts[0] {
        Statement::Query(q) => inspect_query_ast(q, false)?,
        Statement::Explain { statement, .. } => {
            if let Statement::Query(q) = statement.as_ref() {
                inspect_query_ast(q, false)?;
            } else {
                return Err(GuardError {
                    code: "WriteInReadPathForbidden",
                    message: "Only EXPLAIN SELECT is permitted on the read path".to_string(),
                });
            }
        }
        _ => {
            return Err(GuardError {
                code: "WriteInReadPathForbidden",
                message: "Mutating or DDL statements are forbidden on the read endpoint; use /v1/tx"
                    .to_string(),
            });
        }
    }

    let out = trimmed.to_string();
    if let Ok(mut guard) = read_template_shards()[sidx].lock() {
        if guard.len() >= MAX_TEMPLATES_PER_SHARD {
            guard.clear();
        }
        guard.insert((profile, out.clone()), Arc::new(out.clone()));
    }

    Ok(out)
}

fn inspect_statement_ast(stmt: &Statement, is_write_path: bool) -> Result<(), GuardError> {
    // Scan AST debug/display representation for forbidden non-deterministic functions in writes
    if is_write_path {
        let rendered = stmt.to_string().to_ascii_uppercase();
        for forbidden_fn in ["RANDOM()", "UUID()", "UUID_SHORT()", "NEWID()", "RAND()"] {
            if rendered.contains(forbidden_fn) {
                return Err(GuardError {
                    code: "NonDeterministicFunctionForbidden",
                    message: format!(
                        "Non-deterministic function '{}' is forbidden in replicated writes; pass an explicit parameter",
                        forbidden_fn
                    ),
                });
            }
        }
    }

    match stmt {
        Statement::Query(q) => inspect_query_ast(q, is_write_path),
        Statement::StartTransaction { .. }
        | Statement::Commit { .. }
        | Statement::Rollback { .. }
        | Statement::Savepoint { .. } => Err(GuardError {
            code: "ExplicitTransactionControlForbidden",
            message: "Transaction boundaries are governed by TransactionCommand envelopes, not raw BEGIN/COMMIT statements".to_string(),
        }),
        _ => Ok(()),
    }
}

fn inspect_query_ast(query: &Query, _is_write_path: bool) -> Result<(), GuardError> {
    if !query.locks.is_empty() {
        let lock_desc = query
            .locks
            .iter()
            .map(|l| match l.lock_type {
                LockType::Update => "FOR UPDATE",
                LockType::Share => "FOR SHARE",
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(GuardError {
            code: "LockingReadUnsupported",
            message: format!(
                "Locking read '{}' is rejected fail-closed rather than silently ignored",
                lock_desc
            ),
        });
    }

    if let SetExpr::Select(sel) = query.body.as_ref() {
        for item in &sel.projection {
            if let SelectItem::UnnamedExpr(Expr::Function(f))
            | SelectItem::ExprWithAlias {
                expr: Expr::Function(f),
                ..
            } = item
            {
                let fname = f.name.to_string().to_ascii_uppercase();
                if fname == "SLEEP" || fname == "BENCHMARK" {
                    return Err(GuardError {
                        code: "BlockingFunctionForbidden",
                        message: format!("Function '{}' is forbidden", fname),
                    });
                }
            }
        }
    }
    Ok(())
}

fn materialize_deterministic_now(sql: &str, leader_now_iso: &str) -> String {
    // Replace standalone `NOW()` outside string literals with the leader's ISO-8601 UTC timestamp
    let mut out = String::with_capacity(sql.len() + 16);
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok && i + 5 <= bytes.len() && bytes[i..i + 5].eq_ignore_ascii_case(b"NOW()") {
                out.push('\'');
                out.push_str(&leader_now_iso.replace('\'', "''"));
                out.push('\'');
                i += 5;
                continue;
            }
            if prev_ok
                && i + 17 <= bytes.len()
                && bytes[i..i + 17].eq_ignore_ascii_case(b"CURRENT_TIMESTAMP")
                && (i + 17 == bytes.len()
                    || !(bytes[i + 17].is_ascii_alphanumeric() || bytes[i + 17] == b'_'))
            {
                out.push('\'');
                out.push_str(&leader_now_iso.replace('\'', "''"));
                out.push('\'');
                i += 17;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn rewrite_mysql_idioms(sql: &str) -> Result<String, GuardError> {
    let mut s = sql.trim().trim_end_matches(';').to_string();

    // 1. Rewrite `AUTO_INCREMENT` -> `AUTOINCREMENT` (when paired with INTEGER PRIMARY KEY)
    s = replace_ci_outside_quotes(&s, "AUTO_INCREMENT", "AUTOINCREMENT");

    // 2. Strip trailing MySQL `ENGINE=InnoDB ...` table options on CREATE TABLE
    if s.len() >= 12 && s[..12].eq_ignore_ascii_case("CREATE TABLE") {
        if let Some(rparen) = s.rfind(')') {
            let tail = s[rparen + 1..].trim();
            let tail_upper = tail.to_ascii_uppercase();
            if tail_upper.starts_with("ENGINE") || tail_upper.starts_with("DEFAULT CHARSET") {
                s.truncate(rparen + 1);
            }
        }
    }

    // 3. Rewrite `ON DUPLICATE KEY UPDATE col = VALUES(col)` -> `ON CONFLICT DO UPDATE SET col = excluded.col`
    if let Some(pos) = find_ci_outside_quotes(&s, "ON DUPLICATE KEY UPDATE") {
        let head = s[..pos].trim_end();
        let update_clause = s[pos + "ON DUPLICATE KEY UPDATE".len()..].trim();
        let converted = rewrite_values_fn_to_excluded(update_clause);
        s = format!("{} ON CONFLICT DO UPDATE SET {}", head, converted);
    }

    Ok(s)
}

fn find_ci_outside_quotes(sql: &str, needle_upper: &str) -> Option<usize> {
    let nlen = needle_upper.len();
    let bytes = sql.as_bytes();
    if bytes.len() < nlen {
        return None;
    }
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i <= bytes.len() - nlen {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single
            && !in_double
            && bytes[i..i + nlen].eq_ignore_ascii_case(needle_upper.as_bytes())
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn replace_ci_outside_quotes(sql: &str, needle_upper: &str, replacement: &str) -> String {
    let nlen = needle_upper.len();
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_single
            && !in_double
            && i + nlen <= bytes.len()
            && bytes[i..i + nlen].eq_ignore_ascii_case(needle_upper.as_bytes())
        {
            out.push_str(replacement);
            i += nlen;
            continue;
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn rewrite_values_fn_to_excluded(clause: &str) -> String {
    // Convert `VALUES(col_name)` -> `excluded.col_name`
    let mut out = String::with_capacity(clause.len() + 16);
    let bytes = clause.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"VALUES(") {
            if let Some(rel_end) = clause[i + 7..].find(')') {
                let col = clause[i + 7..i + 7 + rel_end].trim().trim_matches('`');
                out.push_str("excluded.");
                out.push_str(col);
                i += 7 + rel_end + 1;
                continue;
            }
        }
        let ch = clause[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
