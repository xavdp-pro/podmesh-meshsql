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
use sqlparser::ast::{Expr, LockType, Query, SelectItem, SetExpr, Statement};
use sqlparser::dialect::{GenericDialect, MySqlDialect};
use sqlparser::parser::Parser;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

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
