// SPDX-License-Identifier: AGPL-3.0-or-later
//! `OpenRaft 0.9.21` (`storage-v2`) Deterministic SQL State Machine, Single-`fdatasync` Segment
//! Log Integration (`A1`), Work-Conserving `SuperBatch` Write Coalescer (`A2`), Zero-RTT / Pinned
//! Reader Fast-Path (`A3`), Direct `MSF1` Binary Row Encoder (`A4`), Quarantine Self-Healing, and
//! Elastic `1 -> 2 -> 3+` Peer Membership (`#![forbid(unsafe_code)]`).

use crate::cas_snapshot::{CasSnapshotStore, SnapshotManifest};
use crate::f1_proto::{
    encode_f1_error, extract_err_code, finalize_f1_frame, put_sqlite_value_ref, put_str16,
    STATUS_OK_QUERY,
};
use crate::segment_log::SegmentLogStore;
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
use openraft::storage::RaftStateMachine;
use openraft::{
    BasicNode, Config as RaftConfig, Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, Raft,
    RaftSnapshotBuilder, ServerState, Snapshot, SnapshotMeta, StorageError, StorageIOError,
    StoredMembership,
};
use rusqlite::types::Value as RusqliteValue;
use rusqlite::{params, params_from_iter, Connection, ErrorCode, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock as StdRwLock};
use std::time::Duration;
use tokio::sync::{oneshot, Mutex as AsyncMutex, Notify};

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
                "Bundled SQLite {} ({}) is older than mandatory WAL-reset-safe 3.51.3 (3051003)",
                ver, num
            ),
        ));
    }
    Ok(ver)
}

mod hex_blob_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct HexEnvelope {
        #[serde(rename = "$hex")]
        hex: String,
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        HexEnvelope {
            hex: hex::encode(bytes),
        }
        .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let env = HexEnvelope::deserialize(deserializer)?;
        hex::decode(&env.hex).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SqlParam {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    #[serde(with = "hex_blob_serde")]
    Blob(Vec<u8>),
}

impl SqlParam {
    pub fn to_rusqlite(&self) -> RusqliteValue {
        match self {
            SqlParam::Null => RusqliteValue::Null,
            SqlParam::Bool(b) => RusqliteValue::Integer(i64::from(*b)),
            SqlParam::Int(i) => RusqliteValue::Integer(*i),
            SqlParam::Float(f) => RusqliteValue::Real(*f),
            SqlParam::Text(s) => RusqliteValue::Text(s.clone()),
            SqlParam::Blob(b) => RusqliteValue::Blob(b.clone()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParameterizedStatement {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlParam>,
}

/// Deterministic, bounded client transaction envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionCommand {
    pub protocol_version: u16,
    pub group_id: String,
    pub client_id: String,
    pub request_id: String,
    pub statements: Vec<ParameterizedStatement>,
    pub materialized_at_utc: String,
}

/// Coalesced Raft payload (`SuperBatch` of `1..=128` independent client `TransactionCommand`s
/// sharing a single Raft `fdatasync` and a single outer SQLite WAL transaction).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaftWriteBatch {
    pub commands: Vec<TransactionCommand>,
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
    #[default]
    ElasticAuto,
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
        D = RaftWriteBatch,
        R = Vec<TxApplyResult>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GenerationPointer {
    pub active_generation: u64,
    pub updated_at: String,
}

/// Lock-free / `StdRwLock`-published snapshot of the active SQLite generation so readers never
/// contend with the Raft writer `AsyncMutex` (`Pillar A3.2`).
#[derive(Clone)]
struct ActiveReadView {
    generation: u64,
    schema_epoch: u64,
    db_path: PathBuf,
    last_applied_index: Option<u64>,
    quarantined: bool,
}

enum ReaderJob {
    QueryJson {
        view: Arc<ActiveReadView>,
        validated_sql: String,
        params: Vec<SqlParam>,
        consistency: ReadConsistency,
        reply: oneshot::Sender<Result<QueryResultSet, String>>,
    },
    QueryF1Binary {
        req_seq: u32,
        view: Arc<ActiveReadView>,
        validated_sql: String,
        params: Vec<SqlParam>,
        reply: oneshot::Sender<Vec<u8>>,
    },
    DropConnections {
        ack: oneshot::Sender<()>,
    },
    Shutdown,
}

/// Pinned warm OS reader threads (`Pillar A3.4`) — eliminates `tokio::task::spawn_blocking`
/// scheduling overhead and keeps each reader's `16 MiB` SQLite page cache & `prepare_cached`
/// bytecode warm on its dedicated connection.
struct ReaderWorkerPool {
    senders: Vec<mpsc::Sender<ReaderJob>>,
    rr: AtomicUsize,
}

const PINNED_READER_COUNT: usize = 4;

impl ReaderWorkerPool {
    fn spawn(group_id: &str) -> io::Result<Self> {
        let mut senders = Vec::with_capacity(PINNED_READER_COUNT);
        for idx in 0..PINNED_READER_COUNT {
            let (tx, rx) = mpsc::channel::<ReaderJob>();
            let name = format!("msql-r-{}-{}", &group_id[..group_id.len().min(8)], idx);
            std::thread::Builder::new()
                .name(name)
                .spawn(move || reader_worker_loop(rx))?;
            senders.push(tx);
        }
        Ok(Self {
            senders,
            rr: AtomicUsize::new(0),
        })
    }

    fn dispatch(&self, job: ReaderJob) -> Result<(), String> {
        let idx = self.rr.fetch_add(1, Ordering::Relaxed) % self.senders.len();
        self.senders[idx]
            .send(job)
            .map_err(|_| "[ReaderPoolClosed] Reader worker thread exited".to_string())
    }

    async fn drop_open_connections(&self) {
        let mut waiters = Vec::with_capacity(self.senders.len());
        for tx in &self.senders {
            let (ack_tx, ack_rx) = oneshot::channel();
            if tx.send(ReaderJob::DropConnections { ack: ack_tx }).is_ok() {
                waiters.push(ack_rx);
            }
        }
        for w in waiters {
            let _ = w.await;
        }
    }

    fn shutdown(&self) {
        for tx in &self.senders {
            let _ = tx.send(ReaderJob::Shutdown);
        }
    }
}

fn open_warm_reader_conn(db_path: &Path) -> Result<Connection, String> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = Connection::open_with_flags(db_path, flags)
        .map_err(|e| format!("[ReadOpenError] {}", e))?;
    c.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    // Bounded 16 MiB cache per pinned reader (4 * 16 MiB = 64 MiB max per group)
    let _ = c.execute_batch(
        "PRAGMA cache_size = -16384;
         PRAGMA temp_store = MEMORY;",
    );
    Ok(c)
}

fn reader_worker_loop(rx: mpsc::Receiver<ReaderJob>) {
    let mut cached: Option<(u64, u64, PathBuf, Connection)> = None;

    while let Ok(job) = rx.recv() {
        match job {
            ReaderJob::Shutdown => {
                drop(cached.take());
                break;
            }
            ReaderJob::DropConnections { ack } => {
                cached = None;
                let _ = ack.send(());
            }
            ReaderJob::QueryJson {
                view,
                validated_sql,
                params,
                consistency,
                reply,
            } => {
                let res = (|| -> Result<QueryResultSet, String> {
                    let need_reopen = match &cached {
                        Some((g, ep, p, _)) => {
                            *g != view.generation || *ep != view.schema_epoch || *p != view.db_path
                        }
                        None => true,
                    };
                    if need_reopen {
                        let c = open_warm_reader_conn(&view.db_path)?;
                        cached = Some((
                            view.generation,
                            view.schema_epoch,
                            view.db_path.clone(),
                            c,
                        ));
                    }
                    let conn = &cached.as_ref().unwrap().3;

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
                            let v: RusqliteValue = row
                                .get(idx)
                                .map_err(|e| format!("[CellDecodeError] {}", e))?;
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
                        last_applied_index: view.last_applied_index,
                        generation: view.generation,
                    })
                })();
                if res.is_err() {
                    cached = None;
                }
                let _ = reply.send(res);
            }
            ReaderJob::QueryF1Binary {
                req_seq,
                view,
                validated_sql,
                params,
                reply,
            } => {
                let frame = (|| -> Result<Vec<u8>, String> {
                    let need_reopen = match &cached {
                        Some((g, ep, p, _)) => {
                            *g != view.generation || *ep != view.schema_epoch || *p != view.db_path
                        }
                        None => true,
                    };
                    if need_reopen {
                        let c = open_warm_reader_conn(&view.db_path)?;
                        cached = Some((
                            view.generation,
                            view.schema_epoch,
                            view.db_path.clone(),
                            c,
                        ));
                    }
                    let conn = &cached.as_ref().unwrap().3;

                    let mut stmt = conn
                        .prepare_cached(&validated_sql)
                        .map_err(|e| format!("[QueryPrepareError] {}", e))?;
                    let col_count = stmt.column_count();

                    let mut out = Vec::with_capacity(256);
                    out.extend_from_slice(&0u32.to_le_bytes()); // frame_len placeholder
                    out.extend_from_slice(&req_seq.to_le_bytes());
                    out.push(STATUS_OK_QUERY);
                    out.extend_from_slice(&view.generation.to_le_bytes());
                    let applied_i64 = view.last_applied_index.map(|x| x as i64).unwrap_or(-1);
                    out.extend_from_slice(&applied_i64.to_le_bytes());
                    out.extend_from_slice(&(col_count as u16).to_le_bytes());
                    for cname in stmt.column_names() {
                        put_str16(&mut out, cname);
                    }
                    let row_count_pos = out.len();
                    out.extend_from_slice(&0u32.to_le_bytes()); // row_count placeholder

                    let bound: Vec<RusqliteValue> = params.iter().map(|p| p.to_rusqlite()).collect();
                    let mut rows_iter = stmt
                        .query(params_from_iter(bound.iter()))
                        .map_err(|e| format!("[QueryExecError] {}", e))?;

                    let mut row_count: u32 = 0;
                    while let Some(row) = rows_iter
                        .next()
                        .map_err(|e| format!("[RowFetchError] {}", e))?
                    {
                        for idx in 0..col_count {
                            let vref = row
                                .get_ref(idx)
                                .map_err(|e| format!("[CellDecodeError] {}", e))?;
                            put_sqlite_value_ref(&mut out, vref);
                        }
                        row_count = row_count.saturating_add(1);
                    }

                    out[row_count_pos..row_count_pos + 4].copy_from_slice(&row_count.to_le_bytes());
                    Ok(finalize_f1_frame(out))
                })();

                let bytes = match frame {
                    Ok(b) => b,
                    Err(e) => {
                        cached = None;
                        let code = extract_err_code(&e, "QueryError");
                        encode_f1_error(req_seq, &code, &e)
                    }
                };
                let _ = reply.send(bytes);
            }
        }
    }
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

/// Durable SQL State Machine with `PRAGMA synchronous = NORMAL` (backed by the `fdatasync`ed
/// `SegmentLogStore`), per-generation directories, `SuperBatch` applier, differential `64 KiB`
/// `BLAKE3` CAS snapshots, and quarantine self-healing.
pub struct SqlStateMachine {
    pub cluster_id: String,
    pub group_id: String,
    pub group_dir: PathBuf,
    pub cas_store: CasSnapshotStore,
    pub self_public_url: String,
    pub cluster_token: String,
    inner: AsyncMutex<ActiveDbState>,
    read_view: StdRwLock<Arc<ActiveReadView>>,
    readers: ReaderWorkerPool,
    peer_urls: Mutex<Vec<String>>,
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

        let initial_view = Arc::new(ActiveReadView {
            generation,
            schema_epoch,
            db_path: db_path.clone(),
            last_applied_index: last_applied.map(|l| l.index),
            quarantined: false,
        });
        let readers = ReaderWorkerPool::spawn(group_id)?;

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
            read_view: StdRwLock::new(initial_view),
            readers,
            peer_urls: Mutex::new(Vec::new()),
        }))
    }

    fn publish_read_view(&self, g: &ActiveDbState) {
        let next = Arc::new(ActiveReadView {
            generation: g.generation,
            schema_epoch: g.schema_epoch,
            db_path: g.db_path.clone(),
            last_applied_index: g.last_applied.map(|l| l.index),
            quarantined: g.conn.is_none(),
        });
        if let Ok(mut w) = self.read_view.write() {
            *w = next;
        }
    }

    fn load_read_view(&self) -> Result<Arc<ActiveReadView>, String> {
        let v = self
            .read_view
            .read()
            .map_err(|_| "[ReadViewPoisoned]".to_string())?
            .clone();
        if v.quarantined {
            return Err(
                "[ReplicaQuarantined] Active database generation is quarantined pending heal"
                    .to_string(),
            );
        }
        Ok(v)
    }

    /// Startup reconciliation (`Astra` + `Muse` `P <= S <= A <= C <= D`): replays committed
    /// Raft log entries `A + 1 ..= C` if `state.db` (`synchronous = NORMAL`) rolled back
    /// un-checkpointed page-cache frames across a physical power loss.
    pub fn reconcile_committed_suffix_sync(
        &self,
        log_store: &SegmentLogStore,
        bootstrap_solo: bool,
    ) -> io::Result<usize> {
        let mut g = self.inner.blocking_lock();
        let applied_idx = g.last_applied.map(|l| l.index).unwrap_or(0);
        let is_solo_membership = {
            let vcount = g.membership.voter_ids().count();
            let ncount = g.membership.nodes().count();
            (vcount == 0 && bootstrap_solo) || (vcount == 1 && ncount == 1)
        };

        let target_idx = if let Some(c) = log_store.read_committed_sync()? {
            c.index
        } else if is_solo_membership {
            log_store.max_durable_log_id().map(|l| l.index).unwrap_or(0)
        } else {
            0
        };

        if target_idx <= applied_idx {
            return Ok(0);
        }

        let suffix = log_store.read_entries_after(applied_idx, target_idx)?;
        if suffix.is_empty() {
            return Ok(0);
        }

        let generation = g.generation;
        let mut applied = g.last_applied;
        let mut membership = g.membership.clone();
        let mut schema_epoch = g.schema_epoch;
        let conn = g.conn.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "cannot reconcile quarantined DB")
        })?;

        apply_entries_to_conn(
            conn,
            &suffix,
            &mut applied,
            &mut membership,
            &mut schema_epoch,
            generation,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

        g.last_applied = applied;
        g.membership = membership;
        g.schema_epoch = schema_epoch;
        self.publish_read_view(&g);
        Ok(suffix.len())
    }

    pub fn shutdown_readers(&self) {
        self.readers.shutdown();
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

    pub fn active_generation_and_applied_fast(&self) -> (u64, Option<u64>) {
        if let Ok(v) = self.read_view.read() {
            return (v.generation, v.last_applied_index);
        }
        (1, None)
    }

    pub async fn latest_snapshot_manifest(&self) -> Option<SnapshotManifest> {
        let g = self.inner.lock().await;
        g.latest_snapshot.clone()
    }

    pub async fn execute_read_query(
        self: &Arc<Self>,
        sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Result<QueryResultSet, String> {
        let validated_sql = validate_read_only_sql(sql, dialect).map_err(|e| e.to_string())?;
        let view = self.load_read_view()?;
        let (tx, rx) = oneshot::channel();
        self.readers.dispatch(ReaderJob::QueryJson {
            view,
            validated_sql,
            params,
            consistency,
            reply: tx,
        })?;
        rx.await
            .map_err(|_| "[ReaderWorkerDropped] Reader dropped response channel".to_string())?
    }

    pub async fn execute_read_f1_binary(
        self: &Arc<Self>,
        req_seq: u32,
        sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
    ) -> Vec<u8> {
        let validated_sql = match validate_read_only_sql(sql, dialect) {
            Ok(s) => s,
            Err(e) => return encode_f1_error(req_seq, e.code, &e.message),
        };
        let view = match self.load_read_view() {
            Ok(v) => v,
            Err(e) => {
                let code = extract_err_code(&e, "ReplicaQuarantined");
                return encode_f1_error(req_seq, &code, &e);
            }
        };
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self.readers.dispatch(ReaderJob::QueryF1Binary {
            req_seq,
            view,
            validated_sql,
            params,
            reply: tx,
        }) {
            return encode_f1_error(req_seq, "ReaderPoolClosed", &e);
        }
        rx.await.unwrap_or_else(|_| {
            encode_f1_error(req_seq, "ReaderWorkerDropped", "Reader worker dropped")
        })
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
    /// from the latest `BLAKE3`-verified CAS snapshot + durable Raft log suffix, and swaps online!
    pub async fn verify_and_heal(
        self: &Arc<Self>,
        log_store: &SegmentLogStore,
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
                group_id: self.group_id.clone(),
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

        let peer_urls = self.known_peer_urls();
        let manifest = match cached_snap {
            Some(m) if m.verify_envelope().is_ok() => m,
            _ => fetch_peer_snapshot_manifest(&self.group_id, &peer_urls, &self.cluster_token)
                .await?,
        };

        let fetched_chunks = self
            .cas_store
            .hydrate_missing_chunks(&manifest, &peer_urls, &self.cluster_token)
            .await?;

        // Close pinned reader connections BEFORE moving the broken generation directory
        self.readers.drop_open_connections().await;

        let this = self.clone();
        let log_store = log_store.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = this.inner.blocking_lock();
            g.conn = None;
            this.publish_read_view(&g);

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
            let committed_opt = log_store
                .read_committed_sync()?
                .or_else(|| log_store.max_durable_log_id());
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
            this.publish_read_view(&g);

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
                    "Quarantined gen-{} and reconstructed verified gen-{} from CAS + {} Raft log entries",
                    prev_gen, new_gen, replayed_count
                ),
            })
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
    }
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
    let res: Result<String, _> = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0));
    matches!(res, Ok(s) if s.eq_ignore_ascii_case("ok"))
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

    for peer in peer_urls {
        let url = format!(
            "{}/v1/groups/{}/latest-snapshot",
            peer.trim_end_matches('/'),
            group_id
        );
        if let Ok(resp) = client
            .get(&url)
            .header("x-meshsql-token", cluster_token)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(manifest) = resp.json::<SnapshotManifest>().await {
                    if manifest.verify_envelope().is_ok() {
                        return Ok(manifest);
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
    // Pillar A1: `PRAGMA synchronous = NORMAL` in WAL mode never corrupts across power loss,
    // and any un-checkpointed tail frames lost on physical power pull are deterministically
    // replayed from the `fdatasync`ed `SegmentLogStore` at startup (`RPO = 0`).
    // `PRAGMA defer_foreign_keys = OFF` prevents cross-savepoint FK leakage inside `SuperBatch`.
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA defer_foreign_keys = OFF;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -32768;
         PRAGMA temp_store = MEMORY;
         PRAGMA wal_autocheckpoint = 4000;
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

/// Applies an ordered batch of committed Raft entries (each carrying a `RaftWriteBatch` of `1..N`
/// independent client transactions) inside ONE outer SQLite transaction.
fn apply_entries_to_conn(
    conn: &mut Connection,
    entries: &[Entry<SqlRaftTypes>],
    applied_out: &mut Option<LogId<u64>>,
    membership_out: &mut StoredMembership<u64, BasicNode>,
    schema_epoch_out: &mut u64,
    generation: u64,
) -> Result<Vec<Vec<TxApplyResult>>, StorageError<u64>> {
    let tx = conn.transaction().map_err(storage_err)?;
    let mut results = Vec::with_capacity(entries.len());

    for (batch_pos, entry) in entries.iter().enumerate() {
        let log_idx = entry.log_id.index;
        let entry_res: Vec<TxApplyResult> = match &entry.payload {
            EntryPayload::Blank => Vec::new(),
            EntryPayload::Membership(m) => {
                *membership_out = StoredMembership::new(Some(entry.log_id), m.clone());
                Vec::new()
            }
            EntryPayload::Normal(batch) => {
                let mut sub_results = Vec::with_capacity(batch.commands.len());
                for (sub_idx, cmd) in batch.commands.iter().enumerate() {
                    let cached: Option<String> = if !cmd.client_id.is_empty()
                        && !cmd.request_id.is_empty()
                    {
                        tx.prepare_cached(
                            "SELECT result_json FROM _meshsql_dedup WHERE client_id = ?1 AND request_id = ?2",
                        )
                        .and_then(|mut s| {
                            s.query_row(params![cmd.client_id, cmd.request_id], |r| r.get(0))
                                .optional()
                        })
                        .map_err(storage_err)?
                    } else {
                        None
                    };

                    let sub_outcome = if let Some(json) = cached {
                        let mut prev: TxApplyResult =
                            serde_json::from_str(&json).map_err(storage_err)?;
                        prev.deduplicated = true;
                        prev
                    } else {
                        let sp_name = format!("sp_{}_{}", batch_pos, sub_idx);
                        tx.execute_batch(&format!("SAVEPOINT {};", sp_name))
                            .map_err(storage_err)?;

                        let mut per_stmt = Vec::with_capacity(cmd.statements.len());
                        let mut total_rows = 0usize;
                        let mut bumped_schema = false;
                        let mut exec_err: Option<rusqlite::Error> = None;

                        for st in &cmd.statements {
                            let b = st.sql.trim_start().as_bytes();
                            let is_ddl = (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"CREATE "))
                                || (b.len() >= 6 && b[..6].eq_ignore_ascii_case(b"ALTER "))
                                || (b.len() >= 5 && b[..5].eq_ignore_ascii_case(b"DROP "));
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
                                return Err(storage_err(format!(
                                    "fatal SQLite storage error: {}",
                                    err
                                )));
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
                            tx.prepare_cached(
                                "INSERT INTO _meshsql_dedup(client_id, request_id, log_index, result_json)
                                 VALUES(?1, ?2, ?3, ?4)
                                 ON CONFLICT(client_id, request_id) DO UPDATE SET result_json = excluded.result_json",
                            )
                            .and_then(|mut s| {
                                s.execute(params![
                                    cmd.client_id,
                                    cmd.request_id,
                                    log_idx as i64,
                                    res_json
                                ])
                            })
                            .map_err(storage_err)?;
                        }
                        outcome
                    };
                    sub_results.push(sub_outcome);
                }
                sub_results
            }
        };

        *applied_out = Some(entry.log_id);
        results.push(entry_res);
    }

    let applied_json = serde_json::to_string(applied_out).map_err(storage_err)?;
    let memb_json = serde_json::to_string(membership_out).map_err(storage_err)?;
    for (k, v) in [
        ("last_applied", applied_json),
        ("membership", memb_json),
        ("schema_epoch", schema_epoch_out.to_string()),
        ("generation", generation.to_string()),
    ] {
        tx.prepare_cached(
            "INSERT INTO _meshsql_meta(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .and_then(|mut s| s.execute(params![k, v]))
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

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<Vec<TxApplyResult>>, StorageError<u64>>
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
            this.publish_read_view(&g);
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

        let peer_urls = self.known_peer_urls();
        self.cas_store
            .hydrate_missing_chunks(&manifest, &peer_urls, &self.cluster_token)
            .await
            .map_err(storage_err)?;

        self.readers.drop_open_connections().await;

        let this = self.clone();
        let meta_membership = meta.last_membership.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = this.inner.blocking_lock();
            g.conn = None;
            this.publish_read_view(&g);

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

            let applied_json =
                serde_json::to_string(&manifest.last_applied).map_err(storage_err)?;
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
            this.publish_read_view(&g);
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
    target: u64,
    node: BasicNode,
    group_id: String,
    cluster_token: String,
    client: reqwest::Client,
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

/// Pending write awaiting group-commit coalescing (`Pillar A2`).
struct PendingWrite {
    cmd: TransactionCommand,
    approx_bytes: usize,
    reply: oneshot::Sender<Result<TxApplyResult, RaftError<u64, openraft::error::ClientWriteError<u64, BasicNode>>>>,
}

/// Work-conserving Adaptive Group-Commit Write Coalescer (`Pillar A2`):
/// - Zero artificial delay (`0 µs` timer sleep) when queue depth is 1 (`W2` solo sequential fast-path).
/// - Sweeps up to `128` concurrent transactions arriving while the previous `fdatasync` is in flight
///   into ONE `RaftWriteBatch` (`1 fdatasync` + `1` outer SQLite WAL transaction).
struct WriteCoalescer {
    queue: Mutex<VecDeque<PendingWrite>>,
    notify: Notify,
}

const MAX_BATCH_COMMANDS: usize = 128;
const MAX_BATCH_BYTES: usize = 512 * 1024;
const MAX_COALESCER_QUEUE: usize = 4096;

impl WriteCoalescer {
    fn spawn(raft: SqlRaft) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        let this = Arc::new(Self {
            queue: Mutex::new(VecDeque::with_capacity(64)),
            notify: Notify::new(),
        });
        let worker_ref = this.clone();
        let handle = tokio::spawn(async move {
            loop {
                worker_ref.notify.notified().await;
                // Yield once to collect sibling tasks woken in the same Tokio poll cycle (`< 1 µs`)
                tokio::task::yield_now().await;

                loop {
                    let qlen = worker_ref.queue.lock().map(|q| q.len()).unwrap_or(0);
                    if qlen == 0 {
                        break;
                    }
                    // If concurrency is already present (`2..16`), briefly gather stragglers (`80 µs`);
                    // if `qlen == 1` (`W2` sequential), dispatch immediately with ZERO sleep!
                    if (2..16).contains(&qlen) {
                        tokio::time::sleep(Duration::from_micros(80)).await;
                    }

                    let (commands, waiters) = {
                        let mut q = match worker_ref.queue.lock() {
                            Ok(g) => g,
                            Err(_) => break,
                        };
                        let mut cmds = Vec::with_capacity(q.len().min(MAX_BATCH_COMMANDS));
                        let mut wtrs = Vec::with_capacity(q.len().min(MAX_BATCH_COMMANDS));
                        let mut bytes_acc = 0usize;

                        while let Some(front) = q.front() {
                            if !cmds.is_empty()
                                && (cmds.len() >= MAX_BATCH_COMMANDS
                                    || bytes_acc + front.approx_bytes > MAX_BATCH_BYTES)
                            {
                                break;
                            }
                            let item = q.pop_front().unwrap();
                            bytes_acc += item.approx_bytes;
                            cmds.push(item.cmd);
                            wtrs.push(item.reply);
                        }
                        (cmds, wtrs)
                    };

                    if commands.is_empty() {
                        break;
                    }

                    match raft.client_write(RaftWriteBatch { commands }).await {
                        Ok(resp) => {
                            let mut iter = resp.data.into_iter();
                            for w in waiters {
                                if let Some(r) = iter.next() {
                                    let _ = w.send(Ok(r));
                                }
                            }
                        }
                        Err(raft_err) => {
                            for w in waiters {
                                let _ = w.send(Err(raft_err.clone()));
                            }
                        }
                    }
                }
            }
        });
        (this, handle)
    }

    async fn submit(
        &self,
        cmd: TransactionCommand,
    ) -> Result<
        TxApplyResult,
        RaftError<u64, openraft::error::ClientWriteError<u64, BasicNode>>,
    > {
        let approx_bytes: usize = cmd.statements.iter().map(|s| s.sql.len() + 32).sum::<usize>() + 64;
        let (tx, rx) = oneshot::channel();
        {
            let mut q = self.queue.lock().unwrap();
            if q.len() >= MAX_COALESCER_QUEUE {
                return Err(RaftError::Fatal(openraft::error::Fatal::Stopped));
            }
            q.push_back(PendingWrite {
                cmd,
                approx_bytes,
                reply: tx,
            });
        }
        self.notify.notify_one();
        rx.await
            .unwrap_or(Err(RaftError::Fatal(openraft::error::Fatal::Stopped)))
    }
}

/// Complete autonomous Raft-replicated SQLite group (`1 Group = 1 Transactional Domain`).
pub struct SqlRaftGroup {
    pub cluster_id: String,
    pub group_id: String,
    pub node_id: u64,
    pub self_url: String,
    pub raft: SqlRaft,
    pub log_store: SegmentLogStore,
    pub state_machine: Arc<SqlStateMachine>,
    forward_client: reqwest::Client,
    coalescer: Arc<WriteCoalescer>,
    coalescer_handle: tokio::task::JoinHandle<()>,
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
        let log_store = SegmentLogStore::open(&group_dir.join("raft_log"))?;
        let state_machine = SqlStateMachine::open(
            cluster_id,
            group_id,
            group_dir,
            cas_store,
            self_url.to_string(),
            cluster_token.to_string(),
        )?;

        // Reconcile any committed Raft entries if `state.db` (`synchronous = NORMAL`) rolled back
        // un-checkpointed frames on physical power loss (`P <= S <= A <= C <= D`).
        {
            let sm_clone = state_machine.clone();
            let ls_clone = log_store.clone();
            tokio::task::spawn_blocking(move || {
                sm_clone.reconcile_committed_suffix_sync(&ls_clone, bootstrap_single)
            })
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))??;
        }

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
            client: http_client.clone(),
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

        let (coalescer, coalescer_handle) = WriteCoalescer::spawn(raft.clone());

        Ok(Arc::new(Self {
            cluster_id: cluster_id.to_string(),
            group_id: group_id.to_string(),
            node_id,
            self_url: self_url.to_string(),
            raft,
            log_store,
            state_machine,
            forward_client: http_client,
            coalescer,
            coalescer_handle,
        }))
    }

    pub async fn shutdown(&self) {
        self.coalescer_handle.abort();
        let _ = self.log_store.persist_committed_hint().await;
        self.state_machine.shutdown_readers();
        let _ = self.raft.shutdown().await;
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

    /// Pillar `A3.3` — Zero-RTT solo-voter linearizability check: when this node is the active
    /// leader of a stable single-voter group with zero learners and all committed entries are
    /// applied locally, no remote quorum exists that could have elected a newer leader.
    #[inline]
    fn is_stable_solo_leader(&self) -> bool {
        let rx = self.raft.metrics();
        let m = rx.borrow();
        if m.state != ServerState::Leader || m.current_leader != Some(self.node_id) {
            return false;
        }
        let vcount = m.membership_config.voter_ids().count();
        let ncount = m.membership_config.nodes().count();
        let applied_idx = m.last_applied.map(|l| l.index).unwrap_or(0);
        let log_idx = m.last_log_index.unwrap_or(0);
        vcount == 1 && ncount == 1 && applied_idx >= log_idx
    }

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

        match self.coalescer.submit(cmd.clone()).await {
            Ok(res) => Ok(res),
            Err(RaftError::APIError(openraft::error::ClientWriteError::ForwardToLeader(fwd))) => {
                if let Some(leader_node) = fwd.leader_node {
                    let url = format!(
                        "{}/v1/groups/{}/tx-internal",
                        leader_node.addr.trim_end_matches('/'),
                        self.group_id
                    );
                    let r = self
                        .forward_client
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
        self.coalescer
            .submit(cmd)
            .await
            .map_err(|e| format!("[RaftWriteError] {}", e))
    }

    pub async fn execute_query(
        &self,
        sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Result<QueryResultSet, String> {
        if consistency == ReadConsistency::Linearizable && !self.is_stable_solo_leader() {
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
                        let body = serde_json::json!({
                            "sql": sql,
                            "params": params,
                            "dialect": dialect,
                            "consistency": consistency,
                        });
                        let r = self
                            .forward_client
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
                    return Err(
                        "[NoActiveLeader] Linearizable read unavailable during election".to_string(),
                    );
                }
                Err(e) => return Err(format!("[LinearizableBarrierError] {}", e)),
            }
        }
        self.state_machine
            .execute_read_query(sql, params, dialect, consistency)
            .await
    }

    /// Pillar `A4` — Direct `MSF1` binary query execution (skips `serde_json::Value` tree).
    pub async fn execute_query_f1_binary(
        &self,
        req_seq: u32,
        sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Vec<u8> {
        if consistency == ReadConsistency::Linearizable && !self.is_stable_solo_leader() {
            match self.raft.ensure_linearizable().await {
                Ok(_) => {}
                Err(e) => {
                    return encode_f1_error(
                        req_seq,
                        "LinearizableBarrierError",
                        &e.to_string(),
                    );
                }
            }
        }
        self.state_machine
            .execute_read_f1_binary(req_seq, sql, params, dialect)
            .await
    }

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
            return Err(
                "[CannotRemoveLastNode] At least 1 node must remain in the group".to_string(),
            );
        }

        if policy == TopologyPolicy::ElasticAuto && remaining.len() == 2 {
            let sole_voter = metrics
                .current_leader
                .filter(|l| remaining.contains(l))
                .unwrap_or_else(|| *remaining.iter().next().unwrap());
            let mut target_voters = BTreeSet::new();
            target_voters.insert(sole_voter);

            self.raft
                .change_membership(target_voters.clone(), true)
                .await
                .map_err(|e| format!("[StepDownToTwoAutoError] {}", e))?;

            let mut drop_set = BTreeSet::new();
            drop_set.insert(remove_id);
            self.raft
                .change_membership(openraft::ChangeMembers::RemoveNodes(drop_set), false)
                .await
                .map_err(|e| format!("[DropRemovedLearnerError] {}", e))?;
        } else {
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

        let (gen, applied_idx) = self.state_machine.active_generation_and_applied_fast();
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
            last_applied_index: applied_idx,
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
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
