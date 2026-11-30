// SPDX-License-Identifier: AGPL-3.0-or-later
//! Axum HTTP Peer/Client Router & `0600` Unix Domain Socket JSON IPC Server (`1 Organelle = 1 Socket`).

use crate::partition::{MeshSqlNode, PartitionKind};
use crate::raft_group::{
    ParameterizedStatement, ReadConsistency, SqlParam, SqlRaftTypes, TopologyPolicy,
    TransactionCommand,
};
use crate::sql_guard::SqlDialectProfile;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest};
use serde::Deserialize;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

fn check_token(headers: &HeaderMap, expected: &str) -> Result<(), Response> {
    let got = headers
        .get("x-meshsql-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
        })
        .unwrap_or("");
    if !constant_time_eq(got, expected) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "UnauthorizedClusterToken" })),
        )
            .into_response());
    }
    Ok(())
}

pub fn build_http_router(node: Arc<MeshSqlNode>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/v1/status", get(status_handler))
        .route("/v1/cas/chunk/:hash", get(cas_chunk_handler))
        .route(
            "/v1/groups/:group/latest-snapshot",
            get(latest_snapshot_handler),
        )
        .route("/v1/groups/:group/tx", post(tx_handler))
        .route("/v1/groups/:group/tx-internal", post(tx_internal_handler))
        .route("/v1/groups/:group/query", post(query_handler))
        .route("/v1/groups/:group/peers/add", post(peer_add_handler))
        .route("/v1/groups/:group/peers/remove", post(peer_remove_handler))
        .route("/v1/groups/:group/snapshot/seal", post(snapshot_seal_handler))
        .route("/v1/groups/:group/heal", post(heal_handler))
        .route("/v1/partitions", get(list_partitions_handler))
        .route("/v1/partitions/create", post(create_partition_handler))
        .route("/v1/partitions/seal", post(seal_partition_handler))
        .route("/v1/partitions/drop", post(drop_partition_handler))
        .route("/v1/partitions/query", post(scatter_query_handler))
        .route("/raft/:group/append", post(raft_append_handler))
        .route("/raft/:group/vote", post(raft_vote_handler))
        .route("/raft/:group/snapshot", post(raft_snapshot_handler))
        .with_state(node)
}

async fn healthz_handler(State(node): State<Arc<MeshSqlNode>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "podmesh-meshsql",
        "version": env!("CARGO_PKG_VERSION"),
        "sqlite_version": rusqlite::version(),
        "cluster_id": node.cluster_id,
        "node_id": node.node_id,
    }))
}

async fn status_handler(
    State(node): State<Arc<MeshSqlNode>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let groups = node.all_group_statuses().await;
    let partitions = node.list_partitions().await;
    Json(serde_json::json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "sqlite_version": rusqlite::version(),
        "cluster_id": node.cluster_id,
        "node_id": node.node_id,
        "self_url": node.self_url,
        "groups": groups,
        "partitions": partitions,
    }))
    .into_response()
}

async fn cas_chunk_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(hash): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    match node.cas_store.get_verified_chunk(&hash) {
        Ok(bytes) => (
            StatusCode::OK,
            [("content-type", "application/octet-stream")],
            Bytes::from(bytes),
        )
            .into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn latest_snapshot_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let Ok(grp) = node.get_writable_group(&group).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "UnknownGroup" })),
        )
            .into_response();
    };
    match grp.state_machine.latest_snapshot_manifest().await {
        Some(m) => Json(m).into_response(),
        None => match grp.state_machine.seal_cas_snapshot().await {
            Ok(m) => Json(m).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response(),
        },
    }
}

#[derive(Debug, Deserialize)]
pub struct ClientTxRequest {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub request_id: String,
    pub statements: Vec<ParameterizedStatement>,
    #[serde(default)]
    pub dialect: SqlDialectProfile,
}

async fn tx_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<ClientTxRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp
        .execute_write_tx(req.client_id, req.request_id, req.statements, req.dialect)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn tx_internal_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(cmd): Json<TransactionCommand>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp.execute_forwarded_cmd(cmd).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ClientQueryRequest {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlParam>,
    #[serde(default)]
    pub dialect: SqlDialectProfile,
    #[serde(default)]
    pub consistency: ReadConsistency,
}

async fn query_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<ClientQueryRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp
        .execute_query(&req.sql, req.params, req.dialect, req.consistency)
        .await
    {
        Ok(res) => Json(serde_json::json!({ "ok": true, "result": res })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct PeerAddRequest {
    pub peer_id: u64,
    pub peer_url: String,
    #[serde(default)]
    pub policy: TopologyPolicy,
}

async fn peer_add_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PeerAddRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp.add_peer(req.peer_id, req.peer_url, req.policy).await {
        Ok(st) => Json(serde_json::json!({ "ok": true, "topology": st })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct PeerRemoveRequest {
    pub peer_id: u64,
    #[serde(default)]
    pub policy: TopologyPolicy,
}

async fn peer_remove_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PeerRemoveRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp.remove_peer(req.peer_id, req.policy).await {
        Ok(st) => Json(serde_json::json!({ "ok": true, "topology": st })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn snapshot_seal_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp.state_machine.seal_cas_snapshot().await {
        Ok(m) => Json(serde_json::json!({ "ok": true, "manifest": m })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn heal_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match grp.state_machine.verify_and_heal(&grp.log_store).await {
        Ok(rep) => Json(serde_json::json!({ "ok": true, "heal": rep })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_partitions_handler(
    State(node): State<Arc<MeshSqlNode>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    Json(serde_json::json!({
        "ok": true,
        "partitions": node.list_partitions().await,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct CreatePartitionRequest {
    pub partition_id: String,
    pub kind: PartitionKind,
}

async fn create_partition_handler(
    State(node): State<Arc<MeshSqlNode>>,
    headers: HeaderMap,
    Json(req): Json<CreatePartitionRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    match node.create_partition(&req.partition_id, req.kind).await {
        Ok(desc) => Json(serde_json::json!({ "ok": true, "partition": desc })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct PartitionNameRequest {
    pub partition_id: String,
}

async fn seal_partition_handler(
    State(node): State<Arc<MeshSqlNode>>,
    headers: HeaderMap,
    Json(req): Json<PartitionNameRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    match node.seal_partition(&req.partition_id).await {
        Ok(desc) => Json(serde_json::json!({ "ok": true, "partition": desc })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn drop_partition_handler(
    State(node): State<Arc<MeshSqlNode>>,
    headers: HeaderMap,
    Json(req): Json<PartitionNameRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    match node.drop_partition(&req.partition_id).await {
        Ok(desc) => Json(serde_json::json!({ "ok": true, "partition": desc })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ScatterQueryRequest {
    pub partitions: Vec<String>,
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlParam>,
    #[serde(default)]
    pub dialect: SqlDialectProfile,
    #[serde(default)]
    pub consistency: ReadConsistency,
}

async fn scatter_query_handler(
    State(node): State<Arc<MeshSqlNode>>,
    headers: HeaderMap,
    Json(req): Json<ScatterQueryRequest>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    match node
        .scatter_gather_query(
            req.partitions,
            req.sql,
            req.params,
            req.dialect,
            req.consistency,
        )
        .await
    {
        Ok(res) => Json(serde_json::json!({ "ok": true, "result": res })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn raft_append_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(rpc): Json<AppendEntriesRequest<SqlRaftTypes>>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    let res = grp.raft.append_entries(rpc).await;
    Json(res).into_response()
}

async fn raft_vote_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(rpc): Json<VoteRequest<u64>>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    let res = grp.raft.vote(rpc).await;
    Json(res).into_response()
}

async fn raft_snapshot_handler(
    State(node): State<Arc<MeshSqlNode>>,
    AxumPath(group): AxumPath<String>,
    headers: HeaderMap,
    Json(rpc): Json<InstallSnapshotRequest<SqlRaftTypes>>,
) -> Response {
    if let Err(r) = check_token(&headers, &node.cluster_token) {
        return r;
    }
    let grp = match node.get_writable_group(&group).await {
        Ok(g) => g,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    let res = grp.raft.install_snapshot(rpc).await;
    Json(res).into_response()
}

/// Spawns the `0600` Unix Domain Socket JSON-line IPC listener (`1 Organelle = 1 Socket`).
#[cfg(unix)]
pub fn spawn_uds_listener(
    socket_path: &Path,
    node: Arc<MeshSqlNode>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;

    Ok(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let n = node.clone();
            tokio::spawn(async move {
                handle_uds_connection(stream, n).await;
            });
        }
    }))
}

#[cfg(unix)]
async fn handle_uds_connection(stream: UnixStream, node: Arc<MeshSqlNode>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let reply = dispatch_uds_command(trimmed, &node).await;
        let mut out = serde_json::to_string(&reply).unwrap_or_else(|_| "{\"ok\":false}".into());
        out.push('\n');
        if writer.write_all(out.as_bytes()).await.is_err() {
            break;
        }
    }
}

#[cfg(unix)]
async fn dispatch_uds_command(raw: &str, node: &Arc<MeshSqlNode>) -> serde_json::Value {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
        return serde_json::json!({ "ok": false, "error": "InvalidJson" });
    };
    let op = v.get("op").and_then(|x| x.as_str()).unwrap_or("");
    let group = v.get("group").and_then(|x| x.as_str()).unwrap_or("main");

    match op {
        "status" => serde_json::json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "sqlite_version": rusqlite::version(),
            "cluster_id": node.cluster_id,
            "node_id": node.node_id,
            "groups": node.all_group_statuses().await,
            "partitions": node.list_partitions().await,
        }),
        "tx" => {
            let Ok(req) = serde_json::from_value::<ClientTxRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidTxPayload" });
            };
            match node
                .execute_routed_write(
                    &[group.to_string()],
                    req.client_id,
                    req.request_id,
                    req.statements,
                    req.dialect,
                )
                .await
            {
                Ok(res) => serde_json::to_value(res).unwrap_or_default(),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "query" => {
            let Ok(req) = serde_json::from_value::<ClientQueryRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidQueryPayload" });
            };
            let Ok(grp) = node.get_writable_group(group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownOrSealedGroup" });
            };
            match grp
                .execute_query(&req.sql, req.params, req.dialect, req.consistency)
                .await
            {
                Ok(res) => serde_json::json!({ "ok": true, "result": res }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "peer_add" => {
            let Ok(req) = serde_json::from_value::<PeerAddRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidPeerAddPayload" });
            };
            let Ok(grp) = node.get_writable_group(group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.add_peer(req.peer_id, req.peer_url, req.policy).await {
                Ok(st) => serde_json::json!({ "ok": true, "topology": st }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "peer_remove" => {
            let Ok(req) = serde_json::from_value::<PeerRemoveRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidPeerRemovePayload" });
            };
            let Ok(grp) = node.get_writable_group(group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.remove_peer(req.peer_id, req.policy).await {
                Ok(st) => serde_json::json!({ "ok": true, "topology": st }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "heal" => {
            let Ok(grp) = node.get_writable_group(group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.state_machine.verify_and_heal(&grp.log_store).await {
                Ok(rep) => serde_json::json!({ "ok": true, "heal": rep }),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
            }
        }
        "snapshot_seal" => {
            let Ok(grp) = node.get_writable_group(group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.state_machine.seal_cas_snapshot().await {
                Ok(m) => serde_json::json!({ "ok": true, "manifest": m }),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
            }
        }
        "partition_create" => {
            let Ok(req) = serde_json::from_value::<CreatePartitionRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidPartitionCreatePayload" });
            };
            match node.create_partition(&req.partition_id, req.kind).await {
                Ok(desc) => serde_json::json!({ "ok": true, "partition": desc }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "partition_seal" => {
            let Ok(req) = serde_json::from_value::<PartitionNameRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidPartitionSealPayload" });
            };
            match node.seal_partition(&req.partition_id).await {
                Ok(desc) => serde_json::json!({ "ok": true, "partition": desc }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "partition_drop" => {
            let Ok(req) = serde_json::from_value::<PartitionNameRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidPartitionDropPayload" });
            };
            match node.drop_partition(&req.partition_id).await {
                Ok(desc) => serde_json::json!({ "ok": true, "partition": desc }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        "scatter_query" => {
            let Ok(req) = serde_json::from_value::<ScatterQueryRequest>(v.clone()) else {
                return serde_json::json!({ "ok": false, "error": "InvalidScatterQueryPayload" });
            };
            match node
                .scatter_gather_query(
                    req.partitions,
                    req.sql,
                    req.params,
                    req.dialect,
                    req.consistency,
                )
                .await
            {
                Ok(res) => serde_json::json!({ "ok": true, "result": res }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        _ => serde_json::json!({ "ok": false, "error": format!("UnknownOp: {}", op) }),
    }
}
