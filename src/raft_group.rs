// SPDX-License-Identifier: AGPL-3.0-or-later
//! `OpenRaft 0.9.21` (`storage-v2`) Deterministic SQL State Machine, Group-Commit Applier,
//! Quarantine Generation Self-Healing, and Elastic `1 -> 2 -> 3+` Peer Membership.

use crate::cas_snapshot::{CasSnapshotStore, SnapshotManifest};
use crate::sql_guard::{
    validate_and_normalize_write_sql, validate_read_only_sql, SqlDialectProfile,
};
use openraft::error::{
    InstallSnapshotError, NetworkError, PayloadTooLarge, RPCError, RaftError, RemoteError,
    Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    BasicNode, Config as RaftConfig, Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, LogState,
    Raft, RaftLogReader, RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StorageIOError,
    StoredMembership, Vote,
};
use rusqlite::types::Value as RusqliteValue;
use rusqlite::{params, params_from_iter, Connection, ErrorCode, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Cursor, Write};
use std::ops::{Bound, RangeBounds};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

/// Minimum bundled SQLite version (`3.51.3` = `3_051_003`) required per Council `P0` audit
/// to include the upstream fix for the `WAL-reset` corruption bug.
pub const MIN_SAFE_SQLITE_VERSION_NUMBER: i32 = 3_051_003;

pub fn assert_safe_sqlite_version() -> io::Result<String> {
    let num = rusqlite::version_number();
    let ver = rusqlite::version().to_string();
    if num < MIN_SAFE_SQLITE_VERSION_NUMBER {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "Bundled SQLite {} ({}) is older than mandatory 3.51.3 ({})",
                ver, num, MIN_SAFE_SQLITE_VERSION_NUMBER
            ),
        ));
    }
    Ok(ver)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SqlParam {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
}

impl SqlParam {
    pub fn to_rusqlite(&self) -> RusqliteValue {
        match self {
            SqlParam::Null => RusqliteValue::Null,
            SqlParam::Bool(b) => RusqliteValue::Integer(i64::from(*b)),
            SqlParam::Int(i) => RusqliteValue::Integer(*i),
            SqlParam::Float(f) => RusqliteValue::Real(*f),
            SqlParam::Text(s) => RusqliteValue::Text(s.clone()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParameterizedStatement {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlParam>,
}

/// Deterministic, bounded transaction envelope replicated through OpenRaft.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionCommand {
    pub protocol_version: u32,
    pub group_id: String,
    pub client_id: String,
    pub request_id: String,
    pub statements: Vec<ParameterizedStatement>,
    pub materialized_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxApplyResult {
    pub ok: bool,
    pub deduplicated: bool,
    pub rows_affected_per_stmt: Vec<usize>,
    pub total_rows_affected: usize,
    pub last_insert_rowid: i64,
    pub applied_log_index: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReadConsistency {
    #[default]
    Linearizable,
    LocalStale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopologyPolicy {
    /// `1` -> 1 Voter; `2` -> 1 Voter + 1 Caught-Up Hot Learner; `3+` -> All Full Voters (`quorum = floor(N/2)+1`)
    #[default]
    ElasticAuto,
    /// Promotes every added node to Voter immediately (at `N=2`, `quorum = 2/2`, 0 server failures tolerated)
    StrictQuorum,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub consistency: ReadConsistency,
    pub last_applied_index: Option<u64>,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealReport {
    pub group_id: String,
    pub healthy_before: bool,
    pub healed: bool,
    pub old_generation: u64,
    pub active_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantined_path: Option<String>,
    pub chunks_fetched_from_peers: usize,
    pub raft_entries_replayed: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyStatus {
    pub group_id: String,
    pub node_id: u64,
    pub leader_id: Option<u64>,
    pub state: String,
    pub voters: Vec<u64>,
    pub learners: Vec<u64>,
    pub write_quorum_required: usize,
    pub write_node_failures_tolerated: usize,
    pub mode_summary: String,
    pub last_applied_index: Option<u64>,
    pub active_generation: u64,
}

openraft::declare_raft_types!(
    pub SqlRaftTypes:
        D = TransactionCommand,
        R = TxApplyResult,
        NodeId = u64,
        Node = BasicNode,
        Entry = Entry<SqlRaftTypes>,
        SnapshotData = Cursor<Vec<u8>>,
        AsyncRuntime = openraft::TokioRuntime,
);

pub type SqlRaft = Raft<SqlRaftTypes>;

fn storage_err(msg: impl std::fmt::Display) -> StorageError<u64> {
    StorageIOError::new(
        ErrorSubject::Store,
        ErrorVerb::Write,
        openraft::AnyError::error(msg.to_string()),
    )
    .into()
}

/// Durable SQLite WAL store for OpenRaft votes, committed marker, and log entries (`raft.sqlite`).
#[derive(Clone)]
pub struct DurableLogStore {
    conn: Arc<Mutex<Connection>>,
}

impl DurableLogStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS raft_meta (
                 k TEXT PRIMARY KEY,
                 v TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS raft_logs (
                 idx INTEGER PRIMARY KEY,
                 entry_json TEXT NOT NULL
             ) STRICT;",
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn set_meta<T: Serialize>(&self, k: &str, v: &T) -> Result<(), StorageError<u64>> {
        let json = serde_json::to_string(v).map_err(storage_err)?;
        let c = self
            .conn
            .lock()
            .map_err(|_| storage_err("raft log mutex poisoned"))?;
        c.execute(
            "INSERT INTO raft_meta(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![k, json],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    fn get_meta<T: DeserializeOwned>(&self, k: &str) -> Result<Option<T>, StorageError<u64>> {
        let c = self
            .conn
            .lock()
            .map_err(|_| storage_err("raft log mutex poisoned"))?;
        let raw: Option<String> = c
            .query_row("SELECT v FROM raft_meta WHERE k = ?1", params![k], |r| {
                r.get(0)
            })
            .optional()
            .map_err(storage_err)?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s).map_err(storage_err)?)),
            None => Ok(None),
        }
    }

    pub fn read_entries_after(
        &self,
        after_idx_exclusive: u64,
        up_to_inclusive: u64,
    ) -> io::Result<Vec<Entry<SqlRaftTypes>>> {
        if after_idx_exclusive >= up_to_inclusive {
            return Ok(Vec::new());
        }
        let c = self
            .conn
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "raft log mutex poisoned"))?;
        let mut stmt = c
            .prepare(
                "SELECT entry_json FROM raft_logs WHERE idx > ?1 AND idx <= ?2 ORDER BY idx ASC",
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map(
                params![after_idx_exclusive as i64, up_to_inclusive as i64],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let entry: Entry<SqlRaftTypes> = serde_json::from_str(&s)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            out.push(entry);
        }
        Ok(out)
    }

    pub fn read_committed_sync(&self) -> io::Result<Option<LogId<u64>>> {
        Ok(self
            .get_meta::<Option<LogId<u64>>>("committed")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
            .flatten())
    }
}

impl RaftLogReader<SqlRaftTypes> for DurableLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<SqlRaftTypes>>, StorageError<u64>> {
        let start = match range.start_bound() {
            Bound::Included(&x) => x,
            Bound::Excluded(&x) => x.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(&x) => x,
            Bound::Excluded(&x) => {
                if x == 0 {
                    return Ok(Vec::new());
                }
                x - 1
            }
            Bound::Unbounded => i64::MAX as u64,
        }
        .min(i64::MAX as u64);
        if start > end {
            return Ok(Vec::new());
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let c = this
                .conn
                .lock()
                .map_err(|_| storage_err("raft log mutex poisoned"))?;
            let mut stmt = c
                .prepare("SELECT entry_json FROM raft_logs WHERE idx >= ?1 AND idx <= ?2 ORDER BY idx ASC")
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![start as i64, end as i64], |r| r.get::<_, String>(0))
                .map_err(storage_err)?;
            let mut out = Vec::new();
            for r in rows {
                let s = r.map_err(storage_err)?;
                out.push(serde_json::from_str(&s).map_err(storage_err)?);
            }
            Ok(out)
        })
        .await
        .map_err(storage_err)?
    }
}

impl RaftLogStorage<SqlRaftTypes> for DurableLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<SqlRaftTypes>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let purged: Option<LogId<u64>> = this.get_meta("purged")?;
            let c = this
                .conn
                .lock()
                .map_err(|_| storage_err("raft log mutex poisoned"))?;
            let last_raw: Option<String> = c
                .query_row(
                    "SELECT entry_json FROM raft_logs ORDER BY idx DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage_err)?;
            let last_log_id = match last_raw {
                Some(s) => Some(
                    serde_json::from_str::<Entry<SqlRaftTypes>>(&s)
                        .map_err(storage_err)?
                        .log_id,
                ),
                None => purged,
            };
            Ok(LogState {
                last_purged_log_id: purged,
                last_log_id,
            })
        })
        .await
        .map_err(storage_err)?
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let v = vote.clone();
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.set_meta("vote", &v))
            .await
            .map_err(storage_err)?
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.get_meta("vote"))
            .await
            .map_err(storage_err)?
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.set_meta("committed", &committed))
            .await
            .map_err(storage_err)?
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            Ok(this.get_meta::<Option<LogId<u64>>>("committed")?.flatten())
        })
        .await
        .map_err(storage_err)?
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<SqlRaftTypes>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<SqlRaftTypes>> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            {
                let mut c = this
                    .conn
                    .lock()
                    .map_err(|_| storage_err("raft log mutex poisoned"))?;
                let tx = c.transaction().map_err(storage_err)?;
                for e in &entries {
                    let json = serde_json::to_string(e).map_err(storage_err)?;
                    tx.execute(
                        "INSERT INTO raft_logs(idx, entry_json) VALUES(?1, ?2)
                         ON CONFLICT(idx) DO UPDATE SET entry_json = excluded.entry_json",
                        params![e.log_id.index as i64, json],
                    )
                    .map_err(storage_err)?;
                }
                tx.commit().map_err(storage_err)?;
            }
            callback.log_io_completed(Ok(()));
            Ok(())
        })
        .await
        .map_err(storage_err)?
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let c = this
                .conn
                .lock()
                .map_err(|_| storage_err("raft log mutex poisoned"))?;
            c.execute(
                "DELETE FROM raft_logs WHERE idx >= ?1",
                params![log_id.index as i64],
            )
            .map_err(storage_err)?;
            Ok(())
        })
        .await
        .map_err(storage_err)?
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = this
                .conn
                .lock()
                .map_err(|_| storage_err("raft log mutex poisoned"))?;
            let tx = c.transaction().map_err(storage_err)?;
            tx.execute(
                "DELETE FROM raft_logs WHERE idx <= ?1",
                params![log_id.index as i64],
            )
            .map_err(storage_err)?;
            tx.execute(
                "INSERT INTO raft_meta(k, v) VALUES('purged', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![serde_json::to_string(&log_id).map_err(storage_err)?],
            )
            .map_err(storage_err)?;
            tx.commit().map_err(storage_err)?;
            Ok(())
        })
        .await
        .map_err(storage_err)?
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GenerationPointer {
    pub active_generation: u64,
    pub updated_at: String,
}

struct ActiveDbState {
    generation: u64,
    db_path: PathBuf,
    conn: Option<Connection>,
    last_applied: Option<LogId<u64>>,
    membership: StoredMembership<u64, BasicNode>,
    schema_epoch: u64,
    latest_snapshot: Option<SnapshotManifest>,
}

/// Durable SQL State Machine with per-generation directories, atomic batch apply,
/// differential `64 KiB` `BLAKE3` CAS snapshots, and quarantine self-healing.
pub struct SqlStateMachine {
    pub cluster_id: String,
    pub group_id: String,
    pub group_dir: PathBuf,
    pub cas_store: CasSnapshotStore,
    pub self_public_url: String,
    pub cluster_token: String,
    inner: AsyncMutex<ActiveDbState>,
    peer_urls: Mutex<Vec<String>>,
    /// Warm read-only WAL connections keyed by `(generation, schema_epoch)` so `SELECT`s
    /// reuse SQLite's page cache and `prepare_cached` bytecode without writer contention.
    reader_pool: Mutex<Vec<(u64, u64, Connection)>>,
}

impl SqlStateMachine {
    pub fn open(
        cluster_id: &str,
        group_id: &str,
        group_dir: &Path,
        cas_store: CasSnapshotStore,
        self_public_url: String,
        cluster_token: String,
    ) -> io::Result<Arc<Self>> {
        assert_safe_sqlite_version()?;
        fs::create_dir_all(group_dir.join("generations"))?;
        fs::create_dir_all(group_dir.join("snapshots"))?;

        let ptr_path = group_dir.join("current_generation.json");
        let generation = if ptr_path.exists() {
            let raw = fs::read(&ptr_path)?;
            let ptr: GenerationPointer = serde_json::from_slice(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            ptr.active_generation
        } else {
            let init_ptr = GenerationPointer {
                active_generation: 1,
                updated_at: chrono::Utc::now().to_rfc3339(),
            };
            atomic_write_json(&ptr_path, &init_ptr)?;
            1
        };

        let gen_dir = group_dir
            .join("generations")
            .join(format!("gen-{}", generation));
        fs::create_dir_all(&gen_dir)?;
        let db_path = gen_dir.join("state.db");
        let conn = open_and_init_state_db(&db_path)?;
        let (last_applied, membership, schema_epoch) = load_internal_meta(&conn)?;

        let snap_path = group_dir.join("snapshots").join("latest_snapshot.json");
        let latest_snapshot = if snap_path.exists() {
            fs::read(&snap_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<SnapshotManifest>(&b).ok())
        } else {
            None
        };

        Ok(Arc::new(Self {
            cluster_id: cluster_id.to_string(),
            group_id: group_id.to_string(),
            group_dir: group_dir.to_path_buf(),
            cas_store,
            self_public_url,
            cluster_token,
            inner: AsyncMutex::new(ActiveDbState {
                generation,
                db_path,
                conn: Some(conn),
                last_applied,
                membership,
                schema_epoch,
                latest_snapshot,
            }),
            peer_urls: Mutex::new(Vec::new()),
            reader_pool: Mutex::new(Vec::new()),
        }))
    }

    pub fn register_peer_url(&self, url: &str) {
        let clean = url.trim_end_matches('/').to_string();
        if clean.is_empty() || clean == self.self_public_url.trim_end_matches('/') {
            return;
        }
        if let Ok(mut list) = self.peer_urls.lock() {
            if !list.contains(&clean) {
                list.push(clean);
            }
        }
    }

    pub fn known_peer_urls(&self) -> Vec<String> {
        self.peer_urls.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub async fn active_generation_and_applied(&self) -> (u64, Option<LogId<u64>>) {
        let g = self.inner.lock().await;
        (g.generation, g.last_applied)
    }

    pub async fn latest_snapshot_manifest(&self) -> Option<SnapshotManifest> {
        let g = self.inner.lock().await;
        g.latest_snapshot.clone()
    }

    /// Executes a read-only `SELECT` / `EXPLAIN` query against a pooled warm WAL reader connection
    /// so readers reuse SQLite's 64 MiB page cache and `prepare_cached` bytecode without writer contention.
    pub async fn execute_read_query(
        self: &Arc<Self>,
        sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Result<QueryResultSet, String> {
        let validated_sql = validate_read_only_sql(sql, dialect).map_err(|e| e.to_string())?;
        let (db_path, generation, schema_epoch, last_applied_index) = {
            let g = self.inner.lock().await;
            if g.conn.is_none() {
                return Err(
                    "[ReplicaQuarantined] Active database generation is quarantined pending heal"
                        .to_string(),
                );
            }
            (
                g.db_path.clone(),
                g.generation,
                g.schema_epoch,
                g.last_applied.map(|l| l.index),
            )
        };

        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut pooled_conn = None;
            if let Ok(mut pool) = this.reader_pool.lock() {
                while let Some((g_id, s_ep, c)) = pool.pop() {
                    if g_id == generation && s_ep == schema_epoch {
                        pooled_conn = Some(c);
                        break;
                    }
                }
            }

            let conn = match pooled_conn {
                Some(c) => c,
                None => {
                    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
                    let c = Connection::open_with_flags(&db_path, flags)
                        .map_err(|e| format!("[ReadOpenError] {}", e))?;
                    c.busy_timeout(Duration::from_secs(5))
                        .map_err(|e| e.to_string())?;
                    let _ = c.execute_batch(
                        "PRAGMA cache_size = -65536;
                         PRAGMA temp_store = MEMORY;",
                    );
                    c
                }
            };

            let query_res = (|| -> Result<QueryResultSet, String> {
                let mut stmt = conn
                    .prepare_cached(&validated_sql)
                    .map_err(|e| format!("[QueryPrepareError] {}", e))?;
                let col_names: Vec<String> =
                    stmt.column_names().map(|s| s.to_string()).collect();
                let col_count = col_names.len();
                let bound: Vec<RusqliteValue> = params.iter().map(|p| p.to_rusqlite()).collect();

                let mut rows_iter = stmt
                    .query(params_from_iter(bound.iter()))
                    .map_err(|e| format!("[QueryExecError] {}", e))?;
                let mut rows_out = Vec::new();
                while let Some(row) = rows_iter
                    .next()
                    .map_err(|e| format!("[RowFetchError] {}", e))?
                {
                    let mut rvec = Vec::with_capacity(col_count);
                    for idx in 0..col_count {
                        let v: RusqliteValue =
                            row.get(idx).map_err(|e| format!("[CellDecodeError] {}", e))?;
                        let jv = match v {
                            RusqliteValue::Null => serde_json::Value::Null,
                            RusqliteValue::Integer(i) => serde_json::json!(i),
                            RusqliteValue::Real(f) => serde_json::json!(f),
                            RusqliteValue::Text(s) => serde_json::Value::String(s),
                            RusqliteValue::Blob(b) => {
                                serde_json::json!({ "$hex": hex::encode(b) })
                            }
                        };
                        rvec.push(jv);
                    }
                    rows_out.push(rvec);
                }

                Ok(QueryResultSet {
                    columns: col_names,
                    rows: rows_out,
                    consistency,
                    last_applied_index,
                    generation,
                })
            })();

            if query_res.is_ok() {
                if let Ok(mut pool) = this.reader_pool.lock() {
                    if pool.len() < 16 {
                        pool.push((generation, schema_epoch, conn));
                    }
                }
            }

            query_res
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Captures and persists a `64 KiB` `BLAKE3` CAS snapshot of the current generation.
    pub async fn seal_cas_snapshot(self: &Arc<Self>) -> io::Result<SnapshotManifest> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = this.inner.blocking_lock();
            if g.conn.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "cannot snapshot a quarantined generation",
                ));
            }
            if let Some(ref c) = g.conn {
                let _ = c.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
            let mut cas_urls = this.known_peer_urls();
            if !this.self_public_url.is_empty() {
                cas_urls.insert(0, this.self_public_url.trim_end_matches('/').to_string());
            }
            let staging_dir = this.group_dir.join("snapshots");
            let manifest = this.cas_store.capture_sqlite_snapshot(
                &g.db_path,
                &staging_dir,
                &this.cluster_id,
                &this.group_id,
                g.generation,
                g.schema_epoch,
                g.last_applied,
                g.membership.clone(),
                cas_urls,
            )?;
            atomic_write_json(&staging_dir.join("latest_snapshot.json"), &manifest)?;
            atomic_write_json(
                &staging_dir.join(format!("{}.json", manifest.snapshot_id)),
                &manifest,
            )?;
            g.latest_snapshot = Some(manifest.clone());
            Ok(manifest)
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
    }

    /// Verifies active SQLite B-tree integrity (`PRAGMA integrity_check`). If corruption or
    /// disk bit-rot is detected, quarantines the broken generation, reconstructs `gen-(N+1)`
    /// from the latest `BLAKE3`-verified CAS snapshot (hydrating any corrupted chunks from peers),
    /// replays the durable Raft log suffix, verifies `integrity_check`, and swaps online!
    pub async fn verify_and_heal(
        self: &Arc<Self>,
        log_store: &DurableLogStore,
    ) -> io::Result<HealReport> {
        let (is_healthy, old_gen, db_path_now, cached_snap) = {
            let g = self.inner.lock().await;
            let healthy = check_sqlite_file_integrity(&g.db_path);
            (
                healthy && g.conn.is_some(),
                g.generation,
                g.db_path.clone(),
                g.latest_snapshot.clone(),
            )
        };

        if is_healthy {
            return Ok(HealReport {
                group_id: this_group(&self.group_id),
                healthy_before: true,
                healed: false,
                old_generation: old_gen,
                active_generation: old_gen,
                quarantined_path: None,
                chunks_fetched_from_peers: 0,
                raft_entries_replayed: 0,
                detail: "PRAGMA integrity_check == ok".to_string(),
            });
        }

        // 1. Obtain a verified SnapshotManifest (local or fetched from healthy peers)
        let peer_urls = self.known_peer_urls();
        let manifest = match cached_snap {
            Some(m) if m.verify_envelope().is_ok() => m,
            _ => fetch_peer_snapshot_manifest(&self.group_id, &peer_urls, &self.cluster_token)
                .await?,
        };

        // 2. Hydrate any missing or bit-rotted 64 KiB CAS chunks from peers
        let fetched_chunks = self
            .cas_store
            .hydrate_missing_chunks(&manifest, &peer_urls, &self.cluster_token)
            .await?;

        // 3. Quarantine broken generation, materialize gen-(old+1), and replay Raft log suffix
        let this = self.clone();
        let log_store = log_store.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = this.inner.blocking_lock();
            // Drop open SQLite file descriptors BEFORE renaming directory
            g.conn = None;
            if let Ok(mut rp) = this.reader_pool.lock() {
                rp.clear();
            }

            let old_gen_dir = db_path_now
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| {
                    this.group_dir
                        .join("generations")
                        .join(format!("gen-{}", g.generation))
                });
            let quarantine_dir = this.group_dir.join("generations").join(format!(
                "gen-{}.quarantined-{}",
                g.generation,
                chrono::Utc::now().timestamp()
            ));
            let quarantined_path = if old_gen_dir.exists() {
                fs::rename(&old_gen_dir, &quarantine_dir)?;
                Some(quarantine_dir.display().to_string())
            } else {
                None
            };

            let new_gen = g.generation + 1;
            let new_gen_dir = this
                .group_dir
                .join("generations")
                .join(format!("gen-{}", new_gen));
            let new_db_path = this
                .cas_store
                .materialize_generation(&manifest, &new_gen_dir)?;
            let mut new_conn = open_and_init_state_db(&new_db_path)?;

            let snap_idx = manifest.last_applied.map(|l| l.index).unwrap_or(0);
            let committed_opt = log_store.read_committed_sync()?;
            let target_idx = committed_opt
                .map(|l| l.index)
                .unwrap_or(snap_idx)
                .max(snap_idx);
            let suffix = log_store.read_entries_after(snap_idx, target_idx)?;
            let replayed_count = suffix.len();

            let mut applied = manifest.last_applied;
            let mut membership = manifest.membership.clone();
            let mut schema_epoch = manifest.schema_epoch;

            if !suffix.is_empty() {
                apply_entries_to_conn(
                    &mut new_conn,
                    &suffix,
                    &mut applied,
                    &mut membership,
                    &mut schema_epoch,
                    new_gen,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            }

            if !check_sqlite_file_integrity(&new_db_path) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reconstructed generation failed post-replay integrity_check",
                ));
            }

            let ptr = GenerationPointer {
                active_generation: new_gen,
                updated_at: chrono::Utc::now().to_rfc3339(),
            };
            atomic_write_json(&this.group_dir.join("current_generation.json"), &ptr)?;

            let prev_gen = g.generation;
            g.generation = new_gen;
            g.db_path = new_db_path;
            g.conn = Some(new_conn);
            g.last_applied = applied;
            g.membership = membership;
            g.schema_epoch = schema_epoch;
            g.latest_snapshot = Some(manifest);

            Ok(HealReport {
                group_id: this.group_id.clone(),
                healthy_before: false,
                healed: true,
                old_generation: prev_gen,
                active_generation: new_gen,
                quarantined_path,
                chunks_fetched_from_peers: fetched_chunks,
                raft_entries_replayed: replayed_count,
                detail: format!(
                    "Quarantined gen-{}, restored verified CAS snapshot + replayed {} Raft log entries into gen-{}",
                    prev_gen, replayed_count, new_gen
                ),
            })
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
    }
}

fn this_group(s: &str) -> String {
    s.to_string()
}

fn check_sqlite_file_integrity(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(path, flags) else {
        return false;
    };
    let Ok(res) = conn.query_row::<String, _, _>("PRAGMA integrity_check", [], |r| r.get(0)) else {
        return false;
    };
    if !res.eq_ignore_ascii_case("ok") {
        return false;
    }
    conn.query_row::<i64, _, _>("SELECT COUNT(*) FROM _meshsql_meta", [], |r| r.get(0))
        .is_ok()
}

async fn fetch_peer_snapshot_manifest(
    group_id: &str,
    peer_urls: &[String],
    cluster_token: &str,
) -> io::Result<SnapshotManifest> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    for base in peer_urls {
        let url = format!("{}/v1/groups/{}/latest-snapshot", base, group_id);
        if let Ok(resp) = client
            .get(&url)
            .header("x-meshsql-token", cluster_token)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(m) = resp.json::<SnapshotManifest>().await {
                    if m.verify_envelope().is_ok() {
                        return Ok(m);
                    }
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no verified SnapshotManifest available locally or from peers",
    ))
}

fn open_and_init_state_db(path: &Path) -> io::Result<Connection> {
    let conn = Connection::open(path).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -65536;
         PRAGMA temp_store = MEMORY;
         CREATE TABLE IF NOT EXISTS _meshsql_meta (
             k TEXT PRIMARY KEY,
             v TEXT NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS _meshsql_dedup (
             client_id TEXT NOT NULL,
             request_id TEXT NOT NULL,
             log_index INTEGER NOT NULL,
             result_json TEXT NOT NULL,
             PRIMARY KEY (client_id, request_id)
         ) STRICT;",
    )
    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    Ok(conn)
}

fn load_internal_meta(
    conn: &Connection,
) -> io::Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>, u64)> {
    let applied_raw: Option<String> = conn
        .query_row(
            "SELECT v FROM _meshsql_meta WHERE k = 'last_applied'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let last_applied = match applied_raw {
        Some(s) => serde_json::from_str(&s)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        None => None,
    };

    let memb_raw: Option<String> = conn
        .query_row(
            "SELECT v FROM _meshsql_meta WHERE k = 'membership'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let membership = match memb_raw {
        Some(s) => serde_json::from_str(&s)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        None => StoredMembership::default(),
    };

    let epoch_raw: Option<String> = conn
        .query_row(
            "SELECT v FROM _meshsql_meta WHERE k = 'schema_epoch'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let schema_epoch = epoch_raw
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1u64);

    Ok((last_applied, membership, schema_epoch))
}

fn is_fatal_storage_error(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(
            ErrorCode::DatabaseCorrupt
                | ErrorCode::NotADatabase
                | ErrorCode::DiskFull
                | ErrorCode::SystemIoFailure
                | ErrorCode::CannotOpen
                | ErrorCode::ReadOnly
        )
    )
}

/// Applies an ordered batch of committed Raft entries inside ONE outer SQLite transaction,
/// committing `{user SQL mutations + _meshsql_dedup + _meshsql_meta(last_applied)}` atomically.
fn apply_entries_to_conn(
    conn: &mut Connection,
    entries: &[Entry<SqlRaftTypes>],
    applied_out: &mut Option<LogId<u64>>,
    membership_out: &mut StoredMembership<u64, BasicNode>,
    schema_epoch_out: &mut u64,
    generation: u64,
) -> Result<Vec<TxApplyResult>, StorageError<u64>> {
    let tx = conn.transaction().map_err(storage_err)?;
    let mut results = Vec::with_capacity(entries.len());

    for (batch_pos, entry) in entries.iter().enumerate() {
        let log_idx = entry.log_id.index;
        let res = match &entry.payload {
            EntryPayload::Blank => TxApplyResult {
                ok: true,
                deduplicated: false,
                rows_affected_per_stmt: Vec::new(),
                total_rows_affected: 0,
                last_insert_rowid: 0,
                applied_log_index: log_idx,
                error_code: None,
                error_message: None,
            },
            EntryPayload::Membership(m) => {
                *membership_out = StoredMembership::new(Some(entry.log_id), m.clone());
                TxApplyResult {
                    ok: true,
                    deduplicated: false,
                    rows_affected_per_stmt: Vec::new(),
                    total_rows_affected: 0,
                    last_insert_rowid: 0,
                    applied_log_index: log_idx,
                    error_code: None,
                    error_message: None,
                }
            }
            EntryPayload::Normal(cmd) => {
                // 1. Check idempotency cache for `(client_id, request_id)`
                let cached: Option<String> = tx
                    .query_row(
                        "SELECT result_json FROM _meshsql_dedup WHERE client_id = ?1 AND request_id = ?2",
                        params![cmd.client_id, cmd.request_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(storage_err)?;

                if let Some(json) = cached {
                    let mut prev: TxApplyResult =
                        serde_json::from_str(&json).map_err(storage_err)?;
                    prev.deduplicated = true;
                    prev
                } else {
                    // 2. Isolate statement execution inside a SAVEPOINT so deterministic SQL
                    // constraint errors roll back cleanly without aborting sibling batch entries.
                    let sp_name = format!("sp_apply_{}", batch_pos);
                    tx.execute_batch(&format!("SAVEPOINT {};", sp_name))
                        .map_err(storage_err)?;

                    let mut per_stmt = Vec::with_capacity(cmd.statements.len());
                    let mut total_rows = 0usize;
                    let mut bumped_schema = false;
                    let mut exec_err: Option<rusqlite::Error> = None;

                    for st in &cmd.statements {
                        let upper = st.sql.trim_start().to_ascii_uppercase();
                        let is_ddl = upper.starts_with("CREATE ")
                            || upper.starts_with("ALTER ")
                            || upper.starts_with("DROP ");
                        if is_ddl {
                            bumped_schema = true;
                        }
                        let bound: Vec<RusqliteValue> =
                            st.params.iter().map(|p| p.to_rusqlite()).collect();
                        let exec_res = if is_ddl {
                            tx.execute(&st.sql, params_from_iter(bound.iter()))
                        } else {
                            tx.prepare_cached(&st.sql)
                                .and_then(|mut s| s.execute(params_from_iter(bound.iter())))
                        };
                        match exec_res {
                            Ok(changed) => {
                                per_stmt.push(changed);
                                total_rows = total_rows.saturating_add(changed);
                            }
                            Err(e) => {
                                exec_err = Some(e);
                                break;
                            }
                        }
                    }

                    let outcome = if let Some(err) = exec_err {
                        if is_fatal_storage_error(&err) {
                            return Err(storage_err(format!("fatal SQLite storage error: {}", err)));
                        }
                        tx.execute_batch(&format!(
                            "ROLLBACK TO SAVEPOINT {0}; RELEASE SAVEPOINT {0};",
                            sp_name
                        ))
                        .map_err(storage_err)?;
                        TxApplyResult {
                            ok: false,
                            deduplicated: false,
                            rows_affected_per_stmt: Vec::new(),
                            total_rows_affected: 0,
                            last_insert_rowid: 0,
                            applied_log_index: log_idx,
                            error_code: Some("SqlConstraintOrExecutionError".to_string()),
                            error_message: Some(err.to_string()),
                        }
                    } else {
                        tx.execute_batch(&format!("RELEASE SAVEPOINT {};", sp_name))
                            .map_err(storage_err)?;
                        if bumped_schema {
                            *schema_epoch_out = schema_epoch_out.saturating_add(1);
                        }
                        TxApplyResult {
                            ok: true,
                            deduplicated: false,
                            rows_affected_per_stmt: per_stmt,
                            total_rows_affected: total_rows,
                            last_insert_rowid: tx.last_insert_rowid(),
                            applied_log_index: log_idx,
                            error_code: None,
                            error_message: None,
                        }
                    };

                    if !cmd.client_id.is_empty() && !cmd.request_id.is_empty() {
                        let res_json = serde_json::to_string(&outcome).map_err(storage_err)?;
                        tx.execute(
                            "INSERT INTO _meshsql_dedup(client_id, request_id, log_index, result_json)
                             VALUES(?1, ?2, ?3, ?4)
                             ON CONFLICT(client_id, request_id) DO UPDATE SET result_json = excluded.result_json",
                            params![cmd.client_id, cmd.request_id, log_idx as i64, res_json],
                        )
                        .map_err(storage_err)?;
                        // Bounded retention of last 10,000 log indices of dedup entries
                        if log_idx > 10_000 && log_idx % 256 == 0 {
                            let cutoff = (log_idx - 10_000) as i64;
                            let _ = tx.execute(
                                "DELETE FROM _meshsql_dedup WHERE log_index < ?1",
                                params![cutoff],
                            );
                        }
                    }
                    outcome
                }
            }
        };

        *applied_out = Some(entry.log_id);
        results.push(res);
    }

    // Persist `last_applied`, `membership`, `schema_epoch`, and `generation` inside the SAME commit
    let applied_json = serde_json::to_string(applied_out).map_err(storage_err)?;
    let memb_json = serde_json::to_string(membership_out).map_err(storage_err)?;
    for (k, v) in [
        ("last_applied", applied_json),
        ("membership", memb_json),
        ("schema_epoch", schema_epoch_out.to_string()),
        ("generation", generation.to_string()),
    ] {
        tx.execute(
            "INSERT INTO _meshsql_meta(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![k, v],
        )
        .map_err(storage_err)?;
    }

    tx.commit().map_err(storage_err)?;
    Ok(results)
}

impl RaftStateMachine<SqlRaftTypes> for Arc<SqlStateMachine> {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), StorageError<u64>> {
        let g = self.inner.lock().await;
        Ok((g.last_applied, g.membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<TxApplyResult>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<SqlRaftTypes>> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = this.inner.blocking_lock();
            let generation = g.generation;
            let mut applied = g.last_applied;
            let mut membership = g.membership.clone();
            let mut schema_epoch = g.schema_epoch;
            let conn = g
                .conn
                .as_mut()
                .ok_or_else(|| storage_err("active SQLite generation is quarantined"))?;

            let out = apply_entries_to_conn(
                conn,
                &entries,
                &mut applied,
                &mut membership,
                &mut schema_epoch,
                generation,
            )?;
            g.last_applied = applied;
            g.membership = membership;
            g.schema_epoch = schema_epoch;
            Ok(out)
        })
        .await
        .map_err(storage_err)?
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        let raw = snapshot.into_inner();
        let manifest: SnapshotManifest = serde_json::from_slice(&raw).map_err(storage_err)?;
        manifest.verify_envelope().map_err(storage_err)?;
        if manifest.last_applied != meta.last_log_id {
            return Err(storage_err(
                "SnapshotManifest.last_applied differs from SnapshotMeta.last_log_id",
            ));
        }

        // Differential hydration: fetch ONLY missing 64 KiB BLAKE3 chunks from CAS peers!
        let peer_urls = self.known_peer_urls();
        self.cas_store
            .hydrate_missing_chunks(&manifest, &peer_urls, &self.cluster_token)
            .await
            .map_err(storage_err)?;

        let this = self.clone();
        let meta_membership = meta.last_membership.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = this.inner.blocking_lock();
            g.conn = None;
            if let Ok(mut rp) = this.reader_pool.lock() {
                rp.clear();
            }

            let new_gen = g.generation + 1;
            let new_gen_dir = this
                .group_dir
                .join("generations")
                .join(format!("gen-{}", new_gen));
            let new_db_path = this
                .cas_store
                .materialize_generation(&manifest, &new_gen_dir)
                .map_err(storage_err)?;
            let new_conn = open_and_init_state_db(&new_db_path).map_err(storage_err)?;

            // Ensure _meshsql_meta inside the materialized DB matches snapshot metadata
            let applied_json = serde_json::to_string(&manifest.last_applied).map_err(storage_err)?;
            let memb_json = serde_json::to_string(&meta_membership).map_err(storage_err)?;
            new_conn
                .execute(
                    "INSERT INTO _meshsql_meta(k, v) VALUES('last_applied', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    params![applied_json],
                )
                .map_err(storage_err)?;
            new_conn
                .execute(
                    "INSERT INTO _meshsql_meta(k, v) VALUES('membership', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    params![memb_json],
                )
                .map_err(storage_err)?;

            let ptr = GenerationPointer {
                active_generation: new_gen,
                updated_at: chrono::Utc::now().to_rfc3339(),
            };
            atomic_write_json(&this.group_dir.join("current_generation.json"), &ptr)
                .map_err(storage_err)?;
            atomic_write_json(
                &this.group_dir.join("snapshots").join("latest_snapshot.json"),
                &manifest,
            )
            .map_err(storage_err)?;

            g.generation = new_gen;
            g.db_path = new_db_path;
            g.conn = Some(new_conn);
            g.last_applied = manifest.last_applied;
            g.membership = meta_membership;
            g.schema_epoch = manifest.schema_epoch;
            g.latest_snapshot = Some(manifest);
            Ok(())
        })
        .await
        .map_err(storage_err)?
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<SqlRaftTypes>>, StorageError<u64>> {
        let cached = {
            let g = self.inner.lock().await;
            g.latest_snapshot.clone()
        };
        let Some(manifest) = cached else {
            return Ok(None);
        };
        let bytes = serde_json::to_vec(&manifest).map_err(storage_err)?;
        Ok(Some(Snapshot {
            meta: SnapshotMeta {
                last_log_id: manifest.last_applied,
                last_membership: manifest.membership,
                snapshot_id: manifest.snapshot_id,
            },
            snapshot: Box::new(Cursor::new(bytes)),
        }))
    }
}

impl RaftSnapshotBuilder<SqlRaftTypes> for Arc<SqlStateMachine> {
    async fn build_snapshot(&mut self) -> Result<Snapshot<SqlRaftTypes>, StorageError<u64>> {
        let manifest = self.seal_cas_snapshot().await.map_err(storage_err)?;
        let bytes = serde_json::to_vec(&manifest).map_err(storage_err)?;
        Ok(Snapshot {
            meta: SnapshotMeta {
                last_log_id: manifest.last_applied,
                last_membership: manifest.membership,
                snapshot_id: manifest.snapshot_id,
            },
            snapshot: Box::new(Cursor::new(bytes)),
        })
    }
}

#[derive(Clone)]
pub struct HttpRaftNetworkFactory {
    pub group_id: String,
    pub cluster_token: String,
    pub client: reqwest::Client,
    pub sm: Arc<SqlStateMachine>,
}

pub struct HttpRaftPeer {
    pub target: u64,
    pub node: BasicNode,
    pub group_id: String,
    pub cluster_token: String,
    pub client: reqwest::Client,
}

impl RaftNetworkFactory<SqlRaftTypes> for HttpRaftNetworkFactory {
    type Network = HttpRaftPeer;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> Self::Network {
        self.sm.register_peer_url(&node.addr);
        HttpRaftPeer {
            target,
            node: node.clone(),
            group_id: self.group_id.clone(),
            cluster_token: self.cluster_token.clone(),
            client: self.client.clone(),
        }
    }
}

impl HttpRaftPeer {
    async fn post_rpc<Req, Resp, ErrType>(
        &self,
        op: &str,
        req: &Req,
    ) -> Result<Resp, RPCError<u64, BasicNode, RaftError<u64, ErrType>>>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
        ErrType: std::error::Error + DeserializeOwned,
    {
        let base = self.node.addr.trim_end_matches('/');
        let url = format!("{}/raft/{}/{}", base, self.group_id, op);
        let resp = self
            .client
            .post(&url)
            .header("x-meshsql-token", &self.cluster_token)
            .json(req)
            .send()
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::Other,
                format!("HTTP {} from {}: {}", status, url, text),
            ))));
        }

        let parsed: Result<Resp, RaftError<u64, ErrType>> = resp
            .json()
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;

        match parsed {
            Ok(v) => Ok(v),
            Err(raft_err) => Err(RPCError::RemoteError(RemoteError::new(
                self.target,
                raft_err,
            ))),
        }
    }
}

impl RaftNetwork<SqlRaftTypes> for HttpRaftPeer {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<SqlRaftTypes>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        if rpc.entries.len() > 256 {
            return Err(RPCError::PayloadTooLarge(
                PayloadTooLarge::new_entries_hint(256),
            ));
        }
        self.post_rpc("append", &rpc).await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<SqlRaftTypes>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, BasicNode, RaftError<u64, InstallSnapshotError>>,
    > {
        self.post_rpc("snapshot", &rpc).await
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        self.post_rpc("vote", &rpc).await
    }
}

/// Complete autonomous Raft-replicated SQLite group (`1 Group = 1 Transactional Domain`).
pub struct SqlRaftGroup {
    pub cluster_id: String,
    pub group_id: String,
    pub node_id: u64,
    pub self_url: String,
    pub raft: SqlRaft,
    pub log_store: DurableLogStore,
    pub state_machine: Arc<SqlStateMachine>,
}

impl SqlRaftGroup {
    pub async fn start(
        cluster_id: &str,
        group_id: &str,
        node_id: u64,
        self_url: &str,
        group_dir: &Path,
        cas_store: CasSnapshotStore,
        cluster_token: &str,
        bootstrap_single: bool,
    ) -> io::Result<Arc<Self>> {
        if cluster_token.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cluster_token must be at least 16 characters",
            ));
        }
        fs::create_dir_all(group_dir)?;
        let log_store = DurableLogStore::open(&group_dir.join("raft.sqlite"))?;
        let state_machine = SqlStateMachine::open(
            cluster_id,
            group_id,
            group_dir,
            cas_store,
            self_url.to_string(),
            cluster_token.to_string(),
        )?;

        let cfg = RaftConfig {
            cluster_name: format!("{}:{}", cluster_id, group_id),
            heartbeat_interval: 250,
            election_timeout_min: 600,
            election_timeout_max: 1100,
            install_snapshot_timeout: 30_000,
            snapshot_max_chunk_size: 4 * 1024 * 1024,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(4096),
            max_in_snapshot_log_to_keep: 64,
            ..Default::default()
        }
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        let network = HttpRaftNetworkFactory {
            group_id: group_id.to_string(),
            cluster_token: cluster_token.to_string(),
            client: http_client,
            sm: state_machine.clone(),
        };

        let raft = SqlRaft::new(
            node_id,
            Arc::new(cfg),
            network,
            log_store.clone(),
            state_machine.clone(),
        )
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

        if bootstrap_single {
            let initialized = raft
                .is_initialized()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            if !initialized {
                let mut nodes = BTreeMap::new();
                nodes.insert(
                    node_id,
                    BasicNode {
                        addr: self_url.to_string(),
                    },
                );
                raft.initialize(nodes)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            }
        }

        Ok(Arc::new(Self {
            cluster_id: cluster_id.to_string(),
            group_id: group_id.to_string(),
            node_id,
            self_url: self_url.to_string(),
            raft,
            log_store,
            state_machine,
        }))
    }

    pub async fn wait_for_leader(&self, timeout: Duration) -> Option<u64> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(leader) = self.raft.current_leader().await {
                return Some(leader);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    /// Validates, normalizes, and proposes a deterministic SQL transaction to Raft,
    /// forwarding transparently to the current leader if invoked on a follower/learner.
    pub async fn execute_write_tx(
        &self,
        client_id: String,
        request_id: String,
        raw_statements: Vec<ParameterizedStatement>,
        dialect: SqlDialectProfile,
    ) -> Result<TxApplyResult, String> {
        if raw_statements.is_empty() {
            return Err("[EmptyTransaction] Transaction requires at least 1 statement".to_string());
        }
        let now_iso = chrono::Utc::now().to_rfc3339();
        let mut normalized = Vec::with_capacity(raw_statements.len());
        let mut template_cache: HashMap<String, String> = HashMap::new();
        for st in raw_statements {
            let clean_sql = if let Some(cached) = template_cache.get(&st.sql) {
                cached.clone()
            } else {
                let c = validate_and_normalize_write_sql(&st.sql, dialect, &now_iso)
                    .map_err(|e| e.to_string())?;
                template_cache.insert(st.sql.clone(), c.clone());
                c
            };
            normalized.push(ParameterizedStatement {
                sql: clean_sql,
                params: st.params,
            });
        }

        let cmd = TransactionCommand {
            protocol_version: 1,
            group_id: self.group_id.clone(),
            client_id,
            request_id,
            statements: normalized,
            materialized_at_utc: now_iso,
        };

        match self.raft.client_write(cmd.clone()).await {
            Ok(resp) => Ok(resp.data),
            Err(RaftError::APIError(openraft::error::ClientWriteError::ForwardToLeader(fwd))) => {
                if let Some(leader_node) = fwd.leader_node {
                    let url = format!(
                        "{}/v1/groups/{}/tx-internal",
                        leader_node.addr.trim_end_matches('/'),
                        self.group_id
                    );
                    let client = reqwest::Client::builder()
                        .timeout(Duration::from_secs(10))
                        .build()
                        .map_err(|e| e.to_string())?;
                    let r = client
                        .post(&url)
                        .header("x-meshsql-token", &self.state_machine.cluster_token)
                        .json(&cmd)
                        .send()
                        .await
                        .map_err(|e| format!("[ForwardToLeaderFailed] {}", e))?;
                    if !r.status().is_success() {
                        return Err(format!(
                            "[LeaderRejected] {}",
                            r.text().await.unwrap_or_default()
                        ));
                    }
                    r.json::<TxApplyResult>().await.map_err(|e| e.to_string())
                } else {
                    Err("[NoActiveLeader] Cluster election in progress; retry shortly".to_string())
                }
            }
            Err(e) => Err(format!("[RaftWriteError] {}", e)),
        }
    }

    pub async fn execute_forwarded_cmd(
        &self,
        cmd: TransactionCommand,
    ) -> Result<TxApplyResult, String> {
        let resp = self
            .raft
            .client_write(cmd)
            .await
            .map_err(|e| format!("[RaftWriteError] {}", e))?;
        Ok(resp.data)
    }

    pub async fn execute_query(
        &self,
        sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Result<QueryResultSet, String> {
        if consistency == ReadConsistency::Linearizable {
            match self.raft.ensure_linearizable().await {
                Ok(_) => {}
                Err(RaftError::APIError(openraft::error::CheckIsLeaderError::ForwardToLeader(
                    fwd,
                ))) => {
                    if let Some(leader_node) = fwd.leader_node {
                        let url = format!(
                            "{}/v1/groups/{}/query",
                            leader_node.addr.trim_end_matches('/'),
                            self.group_id
                        );
                        let client = reqwest::Client::builder()
                            .timeout(Duration::from_secs(10))
                            .build()
                            .map_err(|e| e.to_string())?;
                        let body = serde_json::json!({
                            "sql": sql,
                            "params": params,
                            "dialect": dialect,
                            "consistency": consistency,
                        });
                        let r = client
                            .post(&url)
                            .header("x-meshsql-token", &self.state_machine.cluster_token)
                            .json(&body)
                            .send()
                            .await
                            .map_err(|e| format!("[ForwardLinearizableReadFailed] {}", e))?;
                        if !r.status().is_success() {
                            return Err(format!(
                                "[LeaderReadRejected] {}",
                                r.text().await.unwrap_or_default()
                            ));
                        }
                        return r.json::<QueryResultSet>().await.map_err(|e| e.to_string());
                    }
                    return Err("[NoActiveLeader] Linearizable read unavailable during election".to_string());
                }
                Err(e) => return Err(format!("[LinearizableBarrierError] {}", e)),
            }
        }
        self.state_machine
            .execute_read_query(sql, params, dialect, consistency)
            .await
    }

    /// Elastic MeshFS-style `peer add`:
    /// 1. Registers peer URL and seals a fresh CAS snapshot if data exists.
    /// 2. Admits peer as Learner (`blocking = true`) until hydrated & caught up.
    /// 3. Under `ElasticAuto`:
    ///    - `N = 2` -> keeps `1 Voter + 1 Hot Learner` (zero write freeze on peer reboot!).
    ///    - `N >= 3` -> promotes all `N` nodes to Full Voters via OpenRaft Joint Consensus!
    pub async fn add_peer(
        &self,
        peer_id: u64,
        peer_url: String,
        policy: TopologyPolicy,
    ) -> Result<TopologyStatus, String> {
        let clean_url = peer_url.trim_end_matches('/').to_string();
        self.state_machine.register_peer_url(&clean_url);

        self.raft
            .add_learner(
                peer_id,
                BasicNode {
                    addr: clean_url.clone(),
                },
                true,
            )
            .await
            .map_err(|e| format!("[AddLearnerError] {}", e))?;

        let metrics = self.raft.metrics().borrow().clone();
        let mut all_nodes: BTreeSet<u64> = metrics.membership_config.voter_ids().collect();
        for (id, _) in metrics.membership_config.nodes() {
            all_nodes.insert(*id);
        }
        all_nodes.insert(peer_id);

        let should_promote_voters = match policy {
            TopologyPolicy::StrictQuorum => true,
            TopologyPolicy::ElasticAuto => all_nodes.len() >= 3,
        };

        if should_promote_voters {
            self.raft
                .change_membership(all_nodes, true)
                .await
                .map_err(|e| format!("[PromoteMembershipError] {}", e))?;
        }

        Ok(self.topology_status().await)
    }

    /// Elastic `peer remove`: safely steps down membership while quorum holds.
    /// Under `ElasticAuto`, stepping down `3 -> 2` transitions cleanly to `1 Primary Voter + 1 Hot Learner`
    /// (`retain = true` before pruning the removed node) so the remaining 2-server pair never locks up!
    pub async fn remove_peer(
        &self,
        remove_id: u64,
        policy: TopologyPolicy,
    ) -> Result<TopologyStatus, String> {
        let metrics = self.raft.metrics().borrow().clone();
        let mut remaining: BTreeSet<u64> = metrics
            .membership_config
            .nodes()
            .map(|(id, _)| *id)
            .filter(|id| *id != remove_id)
            .collect();

        if remaining.is_empty() {
            return Err("[CannotRemoveLastNode] At least 1 node must remain in the group".to_string());
        }

        if policy == TopologyPolicy::ElasticAuto && remaining.len() == 2 {
            // Pick current leader (if among remaining) or lowest remaining node ID as sole voter,
            // keeping the 2nd survivor as a caught-up learner (`retain = true`), then drop `remove_id`.
            let sole_voter = metrics
                .current_leader
                .filter(|l| remaining.contains(l))
                .unwrap_or_else(|| *remaining.iter().next().unwrap());
            let mut target_voters = BTreeSet::new();
            target_voters.insert(sole_voter);

            // First transition voters to `{sole_voter}` while retaining learners, then drop `remove_id`
            self.raft
                .change_membership(target_voters.clone(), true)
                .await
                .map_err(|e| format!("[StepDownToTwoAutoError] {}", e))?;
            // Remove `remove_id` from learner set by changing membership with `retain = false` only if 1 node,
            // or using `Members` change; in OpenRaft 0.9, `ChangeMembers::RemoveNodes` removes learner cleanly:
            let mut drop_set = BTreeSet::new();
            drop_set.insert(remove_id);
            self.raft
                .change_membership(
                    openraft::ChangeMembers::RemoveNodes(drop_set),
                    false,
                )
                .await
                .map_err(|e| format!("[DropRemovedLearnerError] {}", e))?;
        } else {
            // Either StrictQuorum or remaining == 1 or remaining >= 3
            let _ = &mut remaining;
            self.raft
                .change_membership(remaining, false)
                .await
                .map_err(|e| format!("[RemoveMembershipError] {}", e))?;
        }

        Ok(self.topology_status().await)
    }

    pub async fn topology_status(&self) -> TopologyStatus {
        let m = self.raft.metrics().borrow().clone();
        let voters: BTreeSet<u64> = m.membership_config.voter_ids().collect();
        let all_ids: BTreeSet<u64> = m.membership_config.nodes().map(|(id, _)| *id).collect();
        let learners: Vec<u64> = all_ids.difference(&voters).copied().collect();
        let voters_vec: Vec<u64> = voters.iter().copied().collect();
        let vcount = voters_vec.len();
        let quorum = (vcount / 2) + 1;
        let tolerated = vcount.saturating_sub(quorum);

        let mode_summary = match (vcount, learners.len()) {
            (1, 0) => "1 voter (solo mode; 0 network RTT; tolerates 0 server failures)".to_string(),
            (1, l) => format!(
                "1 primary voter + {} hot learner(s) (primary survives learner reboot; add 3rd peer for RPO=0 auto-HA)",
                l
            ),
            (2, _) => "2 strict voters; quorum 2/2; write availability tolerates 0 server failures".to_string(),
            (v, l) => format!(
                "{} voters (+ {} learners); quorum {}/{}; RPO=0 auto-failover tolerates {} server failure(s)",
                v, l, quorum, v, tolerated
            ),
        };

        let (gen, applied) = self.state_machine.active_generation_and_applied().await;
        TopologyStatus {
            group_id: self.group_id.clone(),
            node_id: self.node_id,
            leader_id: m.current_leader,
            state: format!("{:?}", m.state),
            voters: voters_vec,
            learners,
            write_quorum_required: quorum,
            write_node_failures_tolerated: tolerated,
            mode_summary,
            last_applied_index: applied.map(|l| l.index),
            active_generation: gen,
        }
    }
}

pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(df) = File::open(parent) {
            let _ = df.sync_all();
        }
    }
    Ok(())
}
