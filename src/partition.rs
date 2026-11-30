// SPDX-License-Identifier: AGPL-3.0-or-later
//! Multi-Raft Partition Catalog & Router (`RANGE` WORM Lifecycle & `HASH` Virtual Buckets).
//!
//! Enforces LAW 6 (`GEM-COUNCIL-003` Simplicity Boundary):
//! - `1 Partition = 1 Autonomous SQLite Database + 1 Raft Group` while `Writable`.
//! - Every write transaction targets **strictly 1 partition/group** (`CrossPartitionWriteForbidden`
//!   when multiple partitions are specified).
//! - `RANGE` time-window partitions transition `Writable -> Sealed -> Retired`:
//!   * `Sealed`: coherent `64 KiB` `BLAKE3` CAS snapshot sealed, OpenRaft runtime shut down (`0`
//!     active Raft workers), read-only SQLite file retained/materialized on demand for parallel
//!     multi-core scatter-gather `SELECT`s!
//!   * `Retired` (`drop_partition`): removed from visible catalog immediately (`O(1)` catalog update).

use crate::cas_snapshot::{CasSnapshotStore, SnapshotManifest};
use crate::raft_group::{
    atomic_write_json, ParameterizedStatement, QueryResultSet, ReadConsistency, SqlParam,
    SqlRaftGroup, TopologyStatus, TxApplyResult,
};
use crate::sql_guard::{validate_read_only_sql, SqlDialectProfile};
use rusqlite::types::Value as RusqliteValue;
use rusqlite::{params_from_iter, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use tokio::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionKind {
    Unpartitioned,
    Range {
        start_inclusive: String,
        end_exclusive: String,
    },
    Hash {
        table_family: String,
        bucket_index: u32,
        total_buckets: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionLifecycle {
    Writable,
    Sealed,
    Retired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionDescriptor {
    pub partition_id: String,
    pub kind: PartitionKind,
    pub lifecycle: PartitionLifecycle,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_manifest: Option<SnapshotManifest>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PartitionCatalogFile {
    pub partitions: BTreeMap<String, PartitionDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScatterGatherResult {
    pub partitions_queried: Vec<String>,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
}

pub struct MeshSqlNode {
    pub cluster_id: String,
    pub node_id: u64,
    pub self_url: String,
    pub state_dir: PathBuf,
    pub cas_store: CasSnapshotStore,
    pub cluster_token: String,
    pub bootstrap_single: bool,
    fast_groups: StdRwLock<BTreeMap<String, Arc<SqlRaftGroup>>>,
    active_groups: RwLock<BTreeMap<String, Arc<SqlRaftGroup>>>,
    catalog: RwLock<PartitionCatalogFile>,
}

impl MeshSqlNode {
    pub async fn start(
        cluster_id: &str,
        node_id: u64,
        self_url: &str,
        state_dir: impl AsRef<Path>,
        cas_dir: impl AsRef<Path>,
        cluster_token: &str,
        bootstrap_single: bool,
    ) -> io::Result<Arc<Self>> {
        let state_dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(state_dir.join("groups"))?;
        let cas_store = CasSnapshotStore::new(cas_dir)?;

        let catalog_path = state_dir.join("partition_catalog.json");
        let mut catalog: PartitionCatalogFile = if catalog_path.exists() {
            let raw = fs::read(&catalog_path)?;
            serde_json::from_slice(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            PartitionCatalogFile::default()
        };

        if !catalog.partitions.contains_key("main") {
            let now = chrono::Utc::now().to_rfc3339();
            catalog.partitions.insert(
                "main".to_string(),
                PartitionDescriptor {
                    partition_id: "main".to_string(),
                    kind: PartitionKind::Unpartitioned,
                    lifecycle: PartitionLifecycle::Writable,
                    created_at: now.clone(),
                    updated_at: now,
                    sealed_manifest: None,
                },
            );
            atomic_write_json(&catalog_path, &catalog)?;
        }

        let mut active_groups = BTreeMap::new();
        for (pid, desc) in &catalog.partitions {
            if desc.lifecycle == PartitionLifecycle::Writable {
                let gdir = state_dir.join("groups").join(pid);
                let grp = SqlRaftGroup::start(
                    cluster_id,
                    pid,
                    node_id,
                    self_url,
                    &gdir,
                    cas_store.clone(),
                    cluster_token,
                    bootstrap_single,
                )
                .await?;
                active_groups.insert(pid.clone(), grp);
            }
        }

        Ok(Arc::new(Self {
            cluster_id: cluster_id.to_string(),
            node_id,
            self_url: self_url.to_string(),
            state_dir,
            cas_store,
            cluster_token: cluster_token.to_string(),
            bootstrap_single,
            fast_groups: StdRwLock::new(active_groups.clone()),
            active_groups: RwLock::new(active_groups),
            catalog: RwLock::new(catalog),
        }))
    }

    pub async fn get_writable_group(&self, group_id: &str) -> Result<Arc<SqlRaftGroup>, String> {
        if let Ok(fg) = self.fast_groups.read() {
            if let Some(grp) = fg.get(group_id) {
                return Ok(grp.clone());
            }
        }
        {
            let cat = self.catalog.read().await;
            if let Some(desc) = cat.partitions.get(group_id) {
                match desc.lifecycle {
                    PartitionLifecycle::Sealed => {
                        return Err(format!(
                            "[PartitionSealedWorm] Partition '{}' is sealed immutable WORM; writes rejected",
                            group_id
                        ));
                    }
                    PartitionLifecycle::Retired => {
                        return Err(format!(
                            "[PartitionRetired] Partition '{}' has been dropped",
                            group_id
                        ));
                    }
                    PartitionLifecycle::Writable => {}
                }
            }
        }
        let groups = self.active_groups.read().await;
        groups
            .get(group_id)
            .cloned()
            .ok_or_else(|| format!("[UnknownPartition] Partition/group '{}' not found", group_id))
    }

    /// Computes deterministic virtual bucket ID for `PARTITION BY HASH(key)`.
    pub fn hash_partition_id(table_family: &str, routing_key: &str, total_buckets: u32) -> String {
        let digest = blake3::hash(routing_key.as_bytes());
        let bytes = digest.as_bytes();
        let num = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let bucket = num % total_buckets.max(1);
        format!("{}_h{:02}", table_family, bucket)
    }

    /// Enforces `1 Write Transaction = 1 Raft Group` (`CrossPartitionWriteForbidden` if `target_partitions.len() > 1`).
    pub async fn execute_routed_write(
        &self,
        target_partitions: &[String],
        client_id: String,
        request_id: String,
        statements: Vec<ParameterizedStatement>,
        dialect: SqlDialectProfile,
    ) -> Result<TxApplyResult, String> {
        if target_partitions.len() > 1 {
            return Err(
                "[CrossPartitionWriteForbidden] Multi-partition 2PC writes are forbidden by LAW 6; co-locate transactional tables in 1 partition"
                    .to_string(),
            );
        }
        let target = target_partitions
            .first()
            .map(|s| s.as_str())
            .unwrap_or("main");
        let grp = self.get_writable_group(target).await?;
        grp.execute_write_tx(client_id, request_id, statements, dialect)
            .await
    }

    /// Creates a new `RANGE` or `HASH` autonomous partition with its own Raft group.
    pub async fn create_partition(
        &self,
        partition_id: &str,
        kind: PartitionKind,
    ) -> Result<PartitionDescriptor, String> {
        if !is_safe_identifier(partition_id) {
            return Err(
                "[InvalidPartitionId] Use ASCII alphanumeric, '_', or '-' (max 64 chars)"
                    .to_string(),
            );
        }
        {
            let cat = self.catalog.read().await;
            if cat.partitions.contains_key(partition_id) {
                return Err(format!(
                    "[PartitionAlreadyExists] Partition '{}' already exists",
                    partition_id
                ));
            }
        }

        let gdir = self.state_dir.join("groups").join(partition_id);
        let grp = SqlRaftGroup::start(
            &self.cluster_id,
            partition_id,
            self.node_id,
            &self.self_url,
            &gdir,
            self.cas_store.clone(),
            &self.cluster_token,
            self.bootstrap_single,
        )
        .await
        .map_err(|e| format!("[PartitionStartError] {}", e))?;

        grp.wait_for_leader(std::time::Duration::from_secs(3)).await;

        let now = chrono::Utc::now().to_rfc3339();
        let desc = PartitionDescriptor {
            partition_id: partition_id.to_string(),
            kind,
            lifecycle: PartitionLifecycle::Writable,
            created_at: now.clone(),
            updated_at: now,
            sealed_manifest: None,
        };

        {
            let mut groups = self.active_groups.write().await;
            groups.insert(partition_id.to_string(), grp.clone());
            if let Ok(mut fg) = self.fast_groups.write() {
                fg.insert(partition_id.to_string(), grp);
            }
        }
        {
            let mut cat = self.catalog.write().await;
            cat.partitions.insert(partition_id.to_string(), desc.clone());
            atomic_write_json(&self.state_dir.join("partition_catalog.json"), &*cat)
                .map_err(|e| e.to_string())?;
        }
        Ok(desc)
    }

    /// Creates `total_buckets` virtual hash partitions (`<family>_h00` .. `<family>_h<N-1>`).
    pub async fn create_hash_family(
        &self,
        table_family: &str,
        total_buckets: u32,
    ) -> Result<Vec<PartitionDescriptor>, String> {
        if total_buckets == 0 || total_buckets > 64 {
            return Err("[InvalidBucketCount] Hash bucket count must be in 1..=64".to_string());
        }
        let mut out = Vec::with_capacity(total_buckets as usize);
        for b in 0..total_buckets {
            let pid = format!("{}_h{:02}", table_family, b);
            let desc = self
                .create_partition(
                    &pid,
                    PartitionKind::Hash {
                        table_family: table_family.to_string(),
                        bucket_index: b,
                        total_buckets,
                    },
                )
                .await?;
            out.push(desc);
        }
        Ok(out)
    }

    /// Transitions a `Writable` partition to `Sealed` WORM state:
    /// 1. Exports a coherent `64 KiB` `BLAKE3` CAS snapshot manifest.
    /// 2. Shuts down its active OpenRaft instance (`0` background timers/workers!).
    /// 3. Materializes an immutable read-only `.db` file under `sealed/<partition_id>/state.db`
    ///    for instant zero-overhead scatter-gather queries.
    pub async fn seal_partition(&self, partition_id: &str) -> Result<PartitionDescriptor, String> {
        if partition_id == "main" {
            return Err("[CannotSealMain] Default 'main' group cannot be sealed".to_string());
        }
        let grp = {
            if let Ok(mut fg) = self.fast_groups.write() {
                fg.remove(partition_id);
            }
            let mut groups = self.active_groups.write().await;
            groups.remove(partition_id).ok_or_else(|| {
                format!(
                    "[NotWritable] Partition '{}' is not an active writable group",
                    partition_id
                )
            })?
        };

        let manifest = grp
            .state_machine
            .seal_cas_snapshot()
            .await
            .map_err(|e| format!("[SealSnapshotError] {}", e))?;
        grp.shutdown().await;

        let sealed_dir = self.state_dir.join("sealed").join(partition_id);
        self.cas_store
            .materialize_generation(&manifest, &sealed_dir)
            .map_err(|e| format!("[SealMaterializeError] {}", e))?;

        let mut cat = self.catalog.write().await;
        let desc = cat
            .partitions
            .get_mut(partition_id)
            .ok_or_else(|| format!("[UnknownPartition] '{}'", partition_id))?;
        desc.lifecycle = PartitionLifecycle::Sealed;
        desc.updated_at = chrono::Utc::now().to_rfc3339();
        desc.sealed_manifest = Some(manifest);
        let updated = desc.clone();
        atomic_write_json(&self.state_dir.join("partition_catalog.json"), &*cat)
            .map_err(|e| e.to_string())?;
        Ok(updated)
    }

    /// Instant catalog `DROP PARTITION` (`Retired`) followed by local directory cleanup.
    pub async fn drop_partition(&self, partition_id: &str) -> Result<PartitionDescriptor, String> {
        if partition_id == "main" {
            return Err("[CannotDropMain] Default 'main' group cannot be dropped".to_string());
        }
        if let Ok(mut fg) = self.fast_groups.write() {
            fg.remove(partition_id);
        }
        if let Some(grp) = self.active_groups.write().await.remove(partition_id) {
            grp.shutdown().await;
        }
        let updated = {
            let mut cat = self.catalog.write().await;
            let desc = cat
                .partitions
                .get_mut(partition_id)
                .ok_or_else(|| format!("[UnknownPartition] '{}'", partition_id))?;
            desc.lifecycle = PartitionLifecycle::Retired;
            desc.updated_at = chrono::Utc::now().to_rfc3339();
            let cloned = desc.clone();
            atomic_write_json(&self.state_dir.join("partition_catalog.json"), &*cat)
                .map_err(|e| e.to_string())?;
            cloned
        };

        let _ = fs::remove_dir_all(self.state_dir.join("sealed").join(partition_id));
        let _ = fs::remove_dir_all(self.state_dir.join("groups").join(partition_id));
        Ok(updated)
    }

    /// Parallel multi-core scatter-gather `SELECT` across multiple Writable and/or Sealed WORM partitions!
    pub async fn scatter_gather_query(
        self: &Arc<Self>,
        partition_ids: Vec<String>,
        sql: String,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Result<ScatterGatherResult, String> {
        let validated_sql = validate_read_only_sql(&sql, dialect).map_err(|e| e.to_string())?;
        if partition_ids.is_empty() {
            return Err("[EmptyPartitionList] Specify at least 1 partition to query".to_string());
        }

        let mut handles = Vec::with_capacity(partition_ids.len());
        for pid in &partition_ids {
            let node = self.clone();
            let pid_owned = pid.clone();
            let q_owned = validated_sql.clone();
            let p_owned = params.clone();
            handles.push(tokio::spawn(async move {
                node.query_single_any_lifecycle(&pid_owned, &q_owned, p_owned, dialect, consistency)
                    .await
            }));
        }

        let mut merged_cols: Option<Vec<String>> = None;
        let mut merged_rows = Vec::new();
        for h in handles {
            let res = h.await.map_err(|e| e.to_string())??;
            if merged_cols.is_none() {
                merged_cols = Some(res.columns);
            }
            merged_rows.extend(res.rows);
        }

        Ok(ScatterGatherResult {
            partitions_queried: partition_ids,
            columns: merged_cols.unwrap_or_default(),
            rows: merged_rows,
        })
    }

    async fn query_single_any_lifecycle(
        &self,
        partition_id: &str,
        validated_sql: &str,
        params: Vec<SqlParam>,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
    ) -> Result<QueryResultSet, String> {
        let desc = {
            let cat = self.catalog.read().await;
            cat.partitions
                .get(partition_id)
                .cloned()
                .ok_or_else(|| format!("[UnknownPartition] '{}'", partition_id))?
        };

        match desc.lifecycle {
            PartitionLifecycle::Retired => {
                Err(format!("[PartitionRetired] Partition '{}' was dropped", partition_id))
            }
            PartitionLifecycle::Writable => {
                let grp = self.get_writable_group(partition_id).await?;
                grp.execute_query(validated_sql, params, dialect, consistency)
                    .await
            }
            PartitionLifecycle::Sealed => {
                let sealed_dir = self.state_dir.join("sealed").join(partition_id);
                let db_path = sealed_dir.join("state.db");
                if !db_path.exists() {
                    if let Some(ref manifest) = desc.sealed_manifest {
                        self.cas_store
                            .materialize_generation(manifest, &sealed_dir)
                            .map_err(|e| format!("[SealedRematerializeError] {}", e))?;
                    } else {
                        return Err(format!(
                            "[MissingSealedManifest] Sealed partition '{}' has no manifest",
                            partition_id
                        ));
                    }
                }
                let q = validated_sql.to_string();
                tokio::task::spawn_blocking(move || {
                    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
                    let conn = Connection::open_with_flags(&db_path, flags)
                        .map_err(|e| format!("[SealedOpenError] {}", e))?;
                    let mut stmt = conn
                        .prepare(&q)
                        .map_err(|e| format!("[SealedPrepareError] {}", e))?;
                    let cols: Vec<String> =
                        stmt.column_names().map(|s| s.to_string()).collect();
                    let col_count = cols.len();
                    let bound: Vec<RusqliteValue> = params.iter().map(|p| p.to_rusqlite()).collect();
                    let mut rows_iter = stmt
                        .query(params_from_iter(bound.iter()))
                        .map_err(|e| format!("[SealedExecError] {}", e))?;
                    let mut rows = Vec::new();
                    while let Some(r) = rows_iter.next().map_err(|e| e.to_string())? {
                        let mut rvec = Vec::with_capacity(col_count);
                        for i in 0..col_count {
                            let v: RusqliteValue = r.get(i).map_err(|e| e.to_string())?;
                            let jv = match v {
                                RusqliteValue::Null => serde_json::Value::Null,
                                RusqliteValue::Integer(n) => serde_json::json!(n),
                                RusqliteValue::Real(f) => serde_json::json!(f),
                                RusqliteValue::Text(s) => serde_json::Value::String(s),
                                RusqliteValue::Blob(b) => {
                                    serde_json::json!({ "$hex": hex::encode(b) })
                                }
                            };
                            rvec.push(jv);
                        }
                        rows.push(rvec);
                    }
                    Ok(QueryResultSet {
                        columns: cols,
                        rows,
                        consistency: ReadConsistency::Linearizable,
                        last_applied_index: desc
                            .sealed_manifest
                            .as_ref()
                            .and_then(|m| m.last_applied.map(|l| l.index)),
                        generation: desc
                            .sealed_manifest
                            .as_ref()
                            .map(|m| m.generation)
                            .unwrap_or(1),
                    })
                })
                .await
                .map_err(|e| e.to_string())?
            }
        }
    }

    pub async fn list_partitions(&self) -> Vec<PartitionDescriptor> {
        let cat = self.catalog.read().await;
        cat.partitions.values().cloned().collect()
    }

    pub async fn all_group_statuses(&self) -> Vec<TopologyStatus> {
        let groups: Vec<Arc<SqlRaftGroup>> = {
            let g = self.active_groups.read().await;
            g.values().cloned().collect()
        };
        let mut out = Vec::with_capacity(groups.len());
        for grp in groups {
            out.push(grp.topology_status().await);
        }
        out
    }

    pub async fn shutdown(&self) {
        if let Ok(mut fg) = self.fast_groups.write() {
            fg.clear();
        }
        let groups: Vec<Arc<SqlRaftGroup>> = {
            let mut g = self.active_groups.write().await;
            let vals = g.values().cloned().collect();
            g.clear();
            vals
        };
        for grp in groups {
            grp.shutdown().await;
        }
    }
}

pub fn is_safe_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
