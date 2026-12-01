// SPDX-License-Identifier: AGPL-3.0-or-later
//! Axum HTTP Peer/Client Router & `0600` Unix Domain Socket JSON IPC Server (`1 Organelle = 1 Socket`).

use crate::f1_proto::{
    decode_f1_request, encode_f1_error, encode_f1_json_response, encode_f1_tx_response,
    extract_err_code, F1Request, MAX_F1_FRAME_BYTES, MSF1_AUTH_NO, MSF1_AUTH_OK, MSF1_MAGIC,
};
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
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperConnBuilder;
use hyper_util::service::TowerToHyperService;
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest};
use serde::Deserialize;
use std::future::Future;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc as tokio_mpsc, Semaphore};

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

/// Serves both `meshsql/f1` (`MSF1` binary multiplexed frames) and Axum HTTP/1.1 REST/Raft
/// on the **same** `TcpListener` (`1 Port = 1 Contract`) with `TCP_NODELAY` enabled.
pub async fn serve_multiplexed_tcp<F>(
    listener: TcpListener,
    node: Arc<MeshSqlNode>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = build_http_router(node.clone());
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let _ = stream.set_nodelay(true);
                let n = node.clone();
                let router = app.clone();
                tokio::spawn(async move {
                    let mut peek_buf = [0u8; 4];
                    let is_f1 = match stream.peek(&mut peek_buf).await {
                        Ok(4) => &peek_buf == MSF1_MAGIC,
                        _ => false,
                    };
                    if is_f1 {
                        let (mut reader, writer) = stream.into_split();
                        let mut magic = [0u8; 4];
                        if reader.read_exact(&mut magic).await.is_ok() {
                            handle_f1_stream(reader, writer, n, true).await;
                        }
                    } else {
                        let io = TokioIo::new(stream);
                        let svc = TowerToHyperService::new(router);
                        let _ = HyperConnBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        }
    }
    Ok(())
}

/// Spawns the `0600` Unix Domain Socket listener (`1 Organelle = 1 Socket`),
/// auto-detecting `meshsql/f1` binary multiplexed sessions (`MSF1`) vs JSON-line CLI sessions!
#[cfg(unix)]
pub fn spawn_uds_listener(
    socket_path: &Path,
    node: Arc<MeshSqlNode>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        let mode = fs::metadata(parent)?.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing UDS bind: parent directory {} has non-private mode {:o} (expected 0700)",
                    parent.display(),
                    mode
                ),
            ));
        }
    }
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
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
    let (mut reader, mut writer) = stream.into_split();
    let mut prefix = [0u8; 4];
    let mut read_n = 0usize;
    while read_n < 4 {
        match reader.read(&mut prefix[read_n..]).await {
            Ok(0) => break,
            Ok(k) => {
                read_n += k;
                if prefix[0] != MSF1_MAGIC[0] {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    if read_n == 0 {
        return;
    }

    if read_n == 4 && &prefix == MSF1_MAGIC {
        handle_f1_stream(reader, writer, node, false).await;
        return;
    }

    let chained = AsyncReadExt::chain(Cursor::new(prefix[..read_n].to_vec()), reader);
    let mut lines = BufReader::new(chained).lines();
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

const MAX_INFLIGHT_PER_CONN: usize = 256;

/// Handles a persistent multiplexed `meshsql/f1` (`MSF1`) connection over TCP or UDS.
async fn handle_f1_stream<R, W>(
    mut reader: R,
    mut writer: W,
    node: Arc<MeshSqlNode>,
    require_token: bool,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // 1. Read u16 token handshake
    let mut tlen_buf = [0u8; 2];
    if reader.read_exact(&mut tlen_buf).await.is_err() {
        return;
    }
    let tlen = u16::from_le_bytes(tlen_buf) as usize;
    if tlen > 4096 {
        let _ = writer.write_all(MSF1_AUTH_NO).await;
        return;
    }
    let mut tok_bytes = vec![0u8; tlen];
    if tlen > 0 && reader.read_exact(&mut tok_bytes).await.is_err() {
        return;
    }
    if require_token {
        let provided = std::str::from_utf8(&tok_bytes).unwrap_or("");
        if !constant_time_eq(provided, &node.cluster_token) {
            let _ = writer.write_all(MSF1_AUTH_NO).await;
            return;
        }
    }
    if writer.write_all(MSF1_AUTH_OK).await.is_err() {
        return;
    }

    // 2. Spawn dedicated socket writer task so concurrent requests flush responses out-of-order!
    let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(MAX_INFLIGHT_PER_CONN * 2);
    let writer_handle = tokio::spawn(async move {
        while let Some(first_frame) = out_rx.recv().await {
            if writer.write_all(&first_frame).await.is_err() {
                break;
            }
            while let Ok(more) = out_rx.try_recv() {
                if writer.write_all(&more).await.is_err() {
                    return;
                }
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONN));
    let mut len_buf = [0u8; 4];

    while reader.read_exact(&mut len_buf).await.is_ok() {
        let frame_len = u32::from_le_bytes(len_buf) as usize;
        if frame_len < 5 || frame_len > MAX_F1_FRAME_BYTES {
            break;
        }
        let mut body = vec![0u8; frame_len];
        if reader.read_exact(&mut body).await.is_err() {
            break;
        }

        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let n = node.clone();
        let tx_out = out_tx.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let resp_frame = match decode_f1_request(&body) {
                Ok((req_seq, F1Request::Query { group, dialect, consistency, sql, params })) => {
                    match n.get_writable_group(&group).await {
                        Ok(grp) => {
                            grp.execute_query_f1_binary(req_seq, &sql, params, dialect, consistency)
                                .await
                        }
                        Err(e) => {
                            let code = extract_err_code(&e, "UnknownOrSealedGroup");
                            encode_f1_error(req_seq, &code, &e)
                        }
                    }
                }
                Ok((req_seq, F1Request::Tx { group, dialect, client_id, request_id, statements })) => {
                    match n
                        .execute_routed_write(&[group], client_id, request_id, statements, dialect)
                        .await
                    {
                        Ok(res) => encode_f1_tx_response(req_seq, &res),
                        Err(e) => {
                            let code = extract_err_code(&e, "TxExecutionError");
                            encode_f1_error(req_seq, &code, &e)
                        }
                    }
                }
                Ok((req_seq, F1Request::JsonControl { raw_json })) => {
                    let val = dispatch_uds_command(&raw_json, &n).await;
                    let json_str =
                        serde_json::to_string(&val).unwrap_or_else(|_| "{\"ok\":false}".into());
                    encode_f1_json_response(req_seq, &json_str)
                }
                Err(decode_err) => {
                    let req_seq = if body.len() >= 4 {
                        u32::from_le_bytes([body[0], body[1], body[2], body[3]])
                    } else {
                        0
                    };
                    encode_f1_error(req_seq, decode_err, decode_err)
                }
            };
            let _ = tx_out.send(resp_frame).await;
        });
    }

    drop(out_tx);
    let _ = writer_handle.await;
}

fn default_main_group() -> String {
    "main".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum SinglePassUdsCommand {
    Status,
    Tx {
        #[serde(default = "default_main_group")]
        group: String,
        client_id: String,
        request_id: String,
        statements: Vec<ParameterizedStatement>,
        #[serde(default)]
        dialect: SqlDialectProfile,
    },
    Query {
        #[serde(default = "default_main_group")]
        group: String,
        sql: String,
        #[serde(default)]
        params: Vec<SqlParam>,
        #[serde(default)]
        dialect: SqlDialectProfile,
        #[serde(default)]
        consistency: ReadConsistency,
    },
    PeerAdd {
        #[serde(default = "default_main_group")]
        group: String,
        peer_id: u64,
        peer_url: String,
        #[serde(default)]
        policy: TopologyPolicy,
    },
    PeerRemove {
        #[serde(default = "default_main_group")]
        group: String,
        peer_id: u64,
        #[serde(default)]
        policy: TopologyPolicy,
    },
    Heal {
        #[serde(default = "default_main_group")]
        group: String,
    },
    SnapshotSeal {
        #[serde(default = "default_main_group")]
        group: String,
    },
    PartitionCreate {
        partition_id: String,
        kind: PartitionKind,
    },
    PartitionSeal {
        partition_id: String,
    },
    PartitionDrop {
        partition_id: String,
    },
    ScatterQuery {
        partitions: Vec<String>,
        sql: String,
        #[serde(default)]
        params: Vec<SqlParam>,
        #[serde(default)]
        dialect: SqlDialectProfile,
        #[serde(default)]
        consistency: ReadConsistency,
    },
}

pub async fn dispatch_uds_command(raw: &str, node: &Arc<MeshSqlNode>) -> serde_json::Value {
    let parsed = match serde_json::from_str::<SinglePassUdsCommand>(raw) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("InvalidCommand: {}", e) }),
    };

    match parsed {
        SinglePassUdsCommand::Status => serde_json::json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "sqlite_version": rusqlite::version(),
            "cluster_id": node.cluster_id,
            "node_id": node.node_id,
            "groups": node.all_group_statuses().await,
            "partitions": node.list_partitions().await,
        }),
        SinglePassUdsCommand::Tx {
            group,
            client_id,
            request_id,
            statements,
            dialect,
        } => match node
            .execute_routed_write(&[group], client_id, request_id, statements, dialect)
            .await
        {
            Ok(res) => serde_json::to_value(res).unwrap_or_default(),
            Err(e) => serde_json::json!({ "ok": false, "error": e }),
        },
        SinglePassUdsCommand::Query {
            group,
            sql,
            params,
            dialect,
            consistency,
        } => {
            let Ok(grp) = node.get_writable_group(&group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownOrSealedGroup" });
            };
            match grp.execute_query(&sql, params, dialect, consistency).await {
                Ok(res) => serde_json::json!({ "ok": true, "result": res }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        SinglePassUdsCommand::PeerAdd {
            group,
            peer_id,
            peer_url,
            policy,
        } => {
            let Ok(grp) = node.get_writable_group(&group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.add_peer(peer_id, peer_url, policy).await {
                Ok(st) => serde_json::json!({ "ok": true, "topology": st }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        SinglePassUdsCommand::PeerRemove {
            group,
            peer_id,
            policy,
        } => {
            let Ok(grp) = node.get_writable_group(&group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.remove_peer(peer_id, policy).await {
                Ok(st) => serde_json::json!({ "ok": true, "topology": st }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        SinglePassUdsCommand::Heal { group } => {
            let Ok(grp) = node.get_writable_group(&group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.state_machine.verify_and_heal(&grp.log_store).await {
                Ok(rep) => serde_json::json!({ "ok": true, "heal": rep }),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
            }
        }
        SinglePassUdsCommand::SnapshotSeal { group } => {
            let Ok(grp) = node.get_writable_group(&group).await else {
                return serde_json::json!({ "ok": false, "error": "UnknownGroup" });
            };
            match grp.state_machine.seal_cas_snapshot().await {
                Ok(m) => serde_json::json!({ "ok": true, "manifest": m }),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
            }
        }
        SinglePassUdsCommand::PartitionCreate { partition_id, kind } => {
            match node.create_partition(&partition_id, kind).await {
                Ok(desc) => serde_json::json!({ "ok": true, "partition": desc }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        SinglePassUdsCommand::PartitionSeal { partition_id } => {
            match node.seal_partition(&partition_id).await {
                Ok(desc) => serde_json::json!({ "ok": true, "partition": desc }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        SinglePassUdsCommand::PartitionDrop { partition_id } => {
            match node.drop_partition(&partition_id).await {
                Ok(desc) => serde_json::json!({ "ok": true, "partition": desc }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            }
        }
        SinglePassUdsCommand::ScatterQuery {
            partitions,
            sql,
            params,
            dialect,
            consistency,
        } => match node
            .scatter_gather_query(partitions, sql, params, dialect, consistency)
            .await
        {
            Ok(res) => serde_json::json!({ "ok": true, "result": res }),
            Err(e) => serde_json::json!({ "ok": false, "error": e }),
        },
    }
}
