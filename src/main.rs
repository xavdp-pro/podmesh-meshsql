// SPDX-License-Identifier: AGPL-3.0-or-later
//! `meshsql` CLI & Headless AI-First Daemon (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use podmesh_meshsql::partition::{MeshSqlNode, PartitionKind};
use podmesh_meshsql::raft_group::{
    assert_safe_sqlite_version, ParameterizedStatement, ReadConsistency, TopologyPolicy,
};
use podmesh_meshsql::server::serve_multiplexed_tcp;
use podmesh_meshsql::sql_guard::SqlDialectProfile;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Parser, Debug)]
#[command(
    name = "meshsql",
    version = env!("CARGO_PKG_VERSION"),
    author = "Xavier de Poorter <xavier@xavdp.pro>",
    about = "Sovereign 1-to-N P2P Distributed SQL Engine (OpenRaft + SQLite WAL + MeshFS BLAKE3 CAS)"
)]
struct Cli {
    /// Local Unix Domain Socket path (`1 Organelle = 1 Socket`)
    #[arg(
        long,
        default_value = "/run/meshsql/meshsql.sock",
        env = "MESHSQL_SOCKET",
        global = true
    )]
    socket: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the MeshSQL Raft + UDS + HTTP daemon
    Daemon {
        #[arg(long, default_value = "meshsql-default", env = "MESHSQL_CLUSTER_ID")]
        cluster_id: String,

        #[arg(long, default_value_t = 1, env = "MESHSQL_NODE_ID")]
        node_id: u64,

        /// HTTP listen address for Raft peer RPCs and CAS chunk serving
        #[arg(long, default_value = "127.0.0.1:7445", env = "MESHSQL_BIND")]
        bind: String,

        /// Disable TCP listener completely for standalone single-cell UDS-only isolation (`1 Organelle = 1 Socket`)
        #[arg(long, default_value_t = false, env = "MESHSQL_NO_TCP")]
        no_tcp: bool,

        /// Advertised peer base URL (defaults to `http://<bind>`)
        #[arg(long, env = "MESHSQL_ADVERTISE_URL")]
        advertise_url: Option<String>,

        /// Local NVMe/disk state directory for active SQLite & Raft logs
        #[arg(long, default_value = "/var/lib/meshsql", env = "MESHSQL_STATE_DIR")]
        state_dir: PathBuf,

        /// Shared MeshFS BLAKE3 CAS directory for differential snapshots & WORM seals
        #[arg(long, default_value = "/var/lib/meshfs", env = "MESHSQL_CAS_DIR")]
        cas_dir: PathBuf,

        /// Cluster shared secret token (>= 16 chars)
        #[arg(long, env = "MESHSQL_CLUSTER_TOKEN")]
        cluster_token: String,

        /// Bootstrap a 1-node solo Raft voter if uninitialized (set false on joining peers)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set, env = "MESHSQL_BOOTSTRAP")]
        bootstrap: bool,

        /// Optional kernel SO_PEERCRED UID ACL map on UDS (e.g. "1101:admin,1100:app,1190:reader")
        #[arg(long, env = "MESHSQL_UID_ACL")]
        uid_acl: Option<String>,

        /// Octal permissions for the Unix Domain Socket (default "0600"; use "0660" with --uid-acl)
        #[arg(long, default_value = "0600", env = "MESHSQL_SOCKET_MODE")]
        socket_mode: String,
    },

    /// Query daemon cluster, quorum, and partition status over UDS
    Status,

    /// Execute a deterministic write SQL statement over UDS
    Exec {
        #[arg(long, default_value = "main")]
        group: String,
        #[arg(long, default_value = "cli")]
        client_id: String,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long, default_value = "standard")]
        dialect: String,
        sql: String,
    },

    /// Execute a read-only SELECT / EXPLAIN query over UDS
    Query {
        #[arg(long, default_value = "main")]
        group: String,
        #[arg(long, default_value = "linearizable")]
        consistency: String,
        sql: String,
    },

    /// Elastic peer management (`add` / `remove`)
    Peer {
        #[command(subcommand)]
        action: PeerCommands,
    },

    /// Verify active generation integrity and auto-heal from CAS + Raft log if corrupted
    Heal {
        #[arg(long, default_value = "main")]
        group: String,
    },

    /// Partition lifecycle management (`create-range`, `seal`, `drop`)
    Partition {
        #[command(subcommand)]
        action: PartitionCommands,
    },
}

#[derive(Subcommand, Debug)]
enum PeerCommands {
    /// Add a peer node (`1 -> 2` Hot Learner by default, `2 -> 3+` Full Raft Voters)
    Add {
        peer_id: u64,
        peer_url: String,
        #[arg(long, default_value = "main")]
        group: String,
        #[arg(long, default_value_t = false)]
        strict_quorum: bool,
    },
    /// Remove a peer node safely via OpenRaft membership transition
    Remove {
        peer_id: u64,
        #[arg(long, default_value = "main")]
        group: String,
        #[arg(long, default_value_t = false)]
        strict_quorum: bool,
    },
}

#[derive(Subcommand, Debug)]
enum PartitionCommands {
    /// Create a time-window RANGE partition
    CreateRange {
        partition_id: String,
        start_inclusive: String,
        end_exclusive: String,
    },
    /// Seal a cold partition into an immutable WORM CAS snapshot (`0` active Raft workers)
    Seal { partition_id: String },
    /// Drop a partition from the catalog (`Retired`)
    Drop { partition_id: String },
}

#[cfg(unix)]
async fn uds_call(socket: &PathBuf, req: serde_json::Value) -> anyhow_less_result<String> {
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| format!("Failed to connect to {}: {}", socket.display(), e))?;
    let (reader, mut writer) = stream.into_split();
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = String::new();
    BufReader::new(reader)
        .read_line(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    Ok(resp)
}

#[allow(non_camel_case_types)]
type anyhow_less_result<T> = Result<T, String>;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if let Err(e) = assert_safe_sqlite_version() {
        eprintln!("FATAL: {}", e);
        std::process::exit(1);
    }

    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(()) => {}
        Err(e) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "error": e,
                })
            );
            std::process::exit(1);
        }
    }
}

async fn run_cli(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Daemon {
            cluster_id,
            node_id,
            bind,
            no_tcp,
            advertise_url,
            state_dir,
            cas_dir,
            cluster_token,
            bootstrap,
            uid_acl,
            socket_mode,
        } => {
            let uds_security =
                podmesh_meshsql::server::UdsSecurityConfig::from_cli(uid_acl.as_deref(), &socket_mode)?;
            let self_url = advertise_url.unwrap_or_else(|| {
                if no_tcp || bind == "none" {
                    format!("unix://{}", cli.socket.display())
                } else {
                    format!("http://{}", bind)
                }
            });
            let node = MeshSqlNode::start(
                &cluster_id,
                node_id,
                &self_url,
                &state_dir,
                &cas_dir,
                &cluster_token,
                bootstrap,
            )
            .await
            .map_err(|e| e.to_string())?;

            #[cfg(unix)]
            let _uds_handle = podmesh_meshsql::server::spawn_uds_listener_with_security(
                &cli.socket,
                node.clone(),
                uds_security,
            )
            .map_err(|e| format!("UDS bind failed on {}: {}", cli.socket.display(), e))?;

            let wait_shutdown = async {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut sigterm = signal(SignalKind::terminate()).ok();
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {},
                        _ = async {
                            if let Some(ref mut s) = sigterm {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {},
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = tokio::signal::ctrl_c().await;
                }
            };

            if no_tcp || bind == "none" {
                tracing::info!(
                    "MeshSQL v{} (SQLite {}) listening on UDS-only {} (TCP disabled)",
                    env!("CARGO_PKG_VERSION"),
                    rusqlite::version(),
                    cli.socket.display()
                );
                wait_shutdown.await;
            } else {
                let listener = tokio::net::TcpListener::bind(&bind)
                    .await
                    .map_err(|e| format!("TCP bind failed on {}: {}", bind, e))?;

                tracing::info!(
                    "MeshSQL v{} (SQLite {}) listening on http://{} + UDS {}",
                    env!("CARGO_PKG_VERSION"),
                    rusqlite::version(),
                    bind,
                    cli.socket.display()
                );

                serve_multiplexed_tcp(listener, node.clone(), wait_shutdown)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            node.shutdown().await;
            Ok(())
        }

        Commands::Status => {
            #[cfg(unix)]
            {
                let out = uds_call(&cli.socket, serde_json::json!({ "op": "status" })).await?;
                println!("{}", out.trim());
                Ok(())
            }
            #[cfg(not(unix))]
            Err("UDS status requires Unix platform".into())
        }

        Commands::Exec {
            group,
            client_id,
            request_id,
            dialect,
            sql,
        } => {
            let dial = match dialect.to_ascii_lowercase().as_str() {
                "standard" | "sqlite" => SqlDialectProfile::Standard,
                "mysql" | "mysql-compat" | "mysql_compat" => SqlDialectProfile::MysqlCompat,
                other => {
                    return Err(format!(
                        "Unsupported --dialect '{}'; expected 'standard' or 'mysql-compat'",
                        other
                    ));
                }
            };
            let req_id = request_id.unwrap_or_else(|| {
                format!(
                    "req-{}",
                    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
                )
            });
            #[cfg(unix)]
            {
                let out = uds_call(
                    &cli.socket,
                    serde_json::json!({
                        "op": "tx",
                        "group": group,
                        "client_id": client_id,
                        "request_id": req_id,
                        "dialect": dial,
                        "statements": [ParameterizedStatement { sql, params: vec![] }],
                    }),
                )
                .await?;
                println!("{}", out.trim());
                Ok(())
            }
            #[cfg(not(unix))]
            Err("UDS exec requires Unix platform".into())
        }

        Commands::Query {
            group,
            consistency,
            sql,
        } => {
            let cons = match consistency.to_ascii_lowercase().as_str() {
                "linearizable" => ReadConsistency::Linearizable,
                "local" | "stale" | "local-stale" | "local_stale" => ReadConsistency::LocalStale,
                other => {
                    return Err(format!(
                        "Unsupported --consistency '{}'; expected 'linearizable' or 'local-stale'",
                        other
                    ));
                }
            };
            #[cfg(unix)]
            {
                let out = uds_call(
                    &cli.socket,
                    serde_json::json!({
                        "op": "query",
                        "group": group,
                        "sql": sql,
                        "params": [],
                        "consistency": cons,
                    }),
                )
                .await?;
                println!("{}", out.trim());
                Ok(())
            }
            #[cfg(not(unix))]
            Err("UDS query requires Unix platform".into())
        }

        Commands::Peer { action } => match action {
            PeerCommands::Add {
                peer_id,
                peer_url,
                group,
                strict_quorum,
            } => {
                let policy = if strict_quorum {
                    TopologyPolicy::StrictQuorum
                } else {
                    TopologyPolicy::ElasticAuto
                };
                #[cfg(unix)]
                {
                    let out = uds_call(
                        &cli.socket,
                        serde_json::json!({
                            "op": "peer_add",
                            "group": group,
                            "peer_id": peer_id,
                            "peer_url": peer_url,
                            "policy": policy,
                        }),
                    )
                    .await?;
                    println!("{}", out.trim());
                    Ok(())
                }
                #[cfg(not(unix))]
                Err("UDS peer add requires Unix platform".into())
            }
            PeerCommands::Remove {
                peer_id,
                group,
                strict_quorum,
            } => {
                let policy = if strict_quorum {
                    TopologyPolicy::StrictQuorum
                } else {
                    TopologyPolicy::ElasticAuto
                };
                #[cfg(unix)]
                {
                    let out = uds_call(
                        &cli.socket,
                        serde_json::json!({
                            "op": "peer_remove",
                            "group": group,
                            "peer_id": peer_id,
                            "policy": policy,
                        }),
                    )
                    .await?;
                    println!("{}", out.trim());
                    Ok(())
                }
                #[cfg(not(unix))]
                Err("UDS peer remove requires Unix platform".into())
            }
        },

        Commands::Heal { group } => {
            #[cfg(unix)]
            {
                let out = uds_call(
                    &cli.socket,
                    serde_json::json!({
                        "op": "heal",
                        "group": group,
                    }),
                )
                .await?;
                println!("{}", out.trim());
                Ok(())
            }
            #[cfg(not(unix))]
            Err("UDS heal requires Unix platform".into())
        }

        Commands::Partition { action } => match action {
            PartitionCommands::CreateRange {
                partition_id,
                start_inclusive,
                end_exclusive,
            } => {
                let kind = PartitionKind::Range {
                    start_inclusive,
                    end_exclusive,
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "hint": "POST /v1/partitions/create",
                        "partition_id": partition_id,
                        "kind": kind,
                    })
                );
                Ok(())
            }
            PartitionCommands::Seal { partition_id } => {
                println!(
                    "{}",
                    serde_json::json!({
                        "hint": "POST /v1/partitions/seal",
                        "partition_id": partition_id,
                    })
                );
                Ok(())
            }
            PartitionCommands::Drop { partition_id } => {
                println!(
                    "{}",
                    serde_json::json!({
                        "hint": "POST /v1/partitions/drop",
                        "partition_id": partition_id,
                    })
                );
                Ok(())
            }
        },
    }
}
