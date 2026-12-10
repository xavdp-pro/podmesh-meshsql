// SPDX-License-Identifier: AGPL-3.0-or-later
//! `podmesh-meshsql` — Sovereign 1-to-N P2P Distributed SQL Engine (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod cas_snapshot;
pub mod f1_proto;
pub mod partition;
pub mod raft_group;
pub mod segment_log;
pub mod server;
pub mod sql_guard;

#[cfg(test)]
mod tests {
    use crate::partition::{MeshSqlNode, PartitionKind, PartitionLifecycle};
    use crate::raft_group::{
        assert_safe_sqlite_version, ParameterizedStatement, ReadConsistency, SqlParam,
        TopologyPolicy,
    };
    use crate::server::{serve_multiplexed_tcp, spawn_uds_listener};
    use crate::sql_guard::{
        validate_and_normalize_write_sql, validate_read_only_sql, SqlDialectProfile,
    };
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    const TEST_TOKEN: &str = "meshsql_test_cluster_token_32bytes_ok";

    async fn spawn_test_node(
        cluster_id: &str,
        node_id: u64,
        state_dir: &std::path::Path,
        cas_dir: &std::path::Path,
        bootstrap: bool,
    ) -> (Arc<MeshSqlNode>, String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://127.0.0.1:{}", addr.port());

        let node = MeshSqlNode::start(
            cluster_id,
            node_id,
            &url,
            state_dir,
            cas_dir,
            TEST_TOKEN,
            bootstrap,
        )
        .await
        .unwrap();

        let n_srv = node.clone();
        let handle = tokio::spawn(async move {
            let _ = serve_multiplexed_tcp(listener, n_srv, std::future::pending::<()>()).await;
        });

        (node, url, handle)
    }

    #[test]
    fn test_1_sqlite_version_gate_and_deterministic_sql_guard() {
        let ver = assert_safe_sqlite_version().expect("SQLite >= 3.51.3 required");
        assert!(!ver.is_empty());

        // Reject non-deterministic RANDOM() in writes
        let err = validate_and_normalize_write_sql(
            "INSERT INTO t(id, r) VALUES(1, RANDOM())",
            SqlDialectProfile::Standard,
            "2026-11-30T19:00:00Z",
        )
        .unwrap_err();
        assert_eq!(err.code, "NonDeterministicFunctionForbidden");

        // Reject ATTACH DATABASE (breaks WAL crash atomicity)
        let err2 = validate_and_normalize_write_sql(
            "ATTACH DATABASE '/tmp/other.db' AS other",
            SqlDialectProfile::Standard,
            "2026-11-30T19:00:00Z",
        )
        .unwrap_err();
        assert_eq!(err2.code, "AttachForbidden");

        // Reject InnoDB locking read `FOR UPDATE` fail-closed instead of silently dropping lock!
        let err3 = validate_read_only_sql(
            "SELECT balance FROM accounts WHERE id = 1 FOR UPDATE",
            SqlDialectProfile::MysqlCompat,
        )
        .unwrap_err();
        assert_eq!(err3.code, "LockingReadUnsupported");

        // Rewrite MySQL ON DUPLICATE KEY UPDATE + materialize leader NOW()
        let rewritten = validate_and_normalize_write_sql(
            "INSERT INTO kv(k, v, updated_at) VALUES('a', 'b', NOW()) ON DUPLICATE KEY UPDATE v = VALUES(v)",
            SqlDialectProfile::MysqlCompat,
            "2026-11-30T19:00:00Z",
        )
        .unwrap();
        assert!(rewritten.contains("'2026-11-30T19:00:00Z'"));
        assert!(rewritten.contains("ON CONFLICT DO UPDATE SET v = excluded.v"));
    }

    #[tokio::test]
    async fn test_2_single_node_group_commit_and_idempotent_dedup() {
        let tmp = TempDir::new().unwrap();
        let (node, _url, handle) = spawn_test_node(
            "c-solo",
            1,
            &tmp.path().join("n1"),
            &tmp.path().join("cas1"),
            true,
        )
        .await;

        let grp = node.get_writable_group("main").await.unwrap();
        assert_eq!(grp.wait_for_leader(Duration::from_secs(3)).await, Some(1));

        // Create STRICT table
        let r1 = grp
            .execute_write_tx(
                "client-a".into(),
                "req-001".into(),
                vec![ParameterizedStatement {
                    sql: "CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT NOT NULL, balance INTEGER NOT NULL) STRICT".into(),
                    params: vec![],
                }],
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap();
        assert!(r1.ok);
        assert!(!r1.deduplicated);

        // Insert row with request_id = req-002
        let insert_stmt = vec![ParameterizedStatement {
            sql: "INSERT INTO accounts(id, name, balance) VALUES(?1, ?2, ?3)".into(),
            params: vec![
                SqlParam::Int(1),
                SqlParam::Text("Alpine VOX".into()),
                SqlParam::Int(500),
            ],
        }];
        let r2 = grp
            .execute_write_tx(
                "client-a".into(),
                "req-002".into(),
                insert_stmt.clone(),
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap();
        assert!(r2.ok);
        assert!(!r2.deduplicated);
        assert_eq!(r2.total_rows_affected, 1);

        // Replay exact same (client_id, request_id) -> MUST deduplicate without UNIQUE error or double side-effect!
        let r2_retry = grp
            .execute_write_tx(
                "client-a".into(),
                "req-002".into(),
                insert_stmt,
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap();
        assert!(r2_retry.ok);
        assert!(r2_retry.deduplicated);

        let q = grp
            .execute_query(
                "SELECT id, name, balance FROM accounts WHERE id = ?1",
                vec![SqlParam::Int(1)],
                SqlDialectProfile::Standard,
                ReadConsistency::Linearizable,
            )
            .await
            .unwrap();
        assert_eq!(q.rows.len(), 1);
        assert_eq!(q.rows[0][1], serde_json::json!("Alpine VOX"));
        assert_eq!(q.rows[0][2], serde_json::json!(500));

        node.shutdown().await;
        handle.abort();
    }

    #[tokio::test]
    async fn test_3_elastic_1_to_2_to_3_and_remove_mesh_replication() {
        let tmp = TempDir::new().unwrap();
        let (n1, _u1, h1) = spawn_test_node(
            "c-mesh",
            1,
            &tmp.path().join("n1"),
            &tmp.path().join("cas1"),
            true,
        )
        .await;
        let (n2, u2, h2) = spawn_test_node(
            "c-mesh",
            2,
            &tmp.path().join("n2"),
            &tmp.path().join("cas2"),
            false,
        )
        .await;
        let (n3, u3, h3) = spawn_test_node(
            "c-mesh",
            3,
            &tmp.path().join("n3"),
            &tmp.path().join("cas3"),
            false,
        )
        .await;

        let g1 = n1.get_writable_group("main").await.unwrap();
        assert_eq!(g1.wait_for_leader(Duration::from_secs(3)).await, Some(1));

        // Seed initial data on 1-node solo cluster + seal CAS snapshot
        g1.execute_write_tx(
            "cli".into(),
            "init-schema".into(),
            vec![
                ParameterizedStatement {
                    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT"
                        .into(),
                    params: vec![],
                },
                ParameterizedStatement {
                    sql: "INSERT INTO items(id, label) VALUES(1, 'seeded-on-node1')".into(),
                    params: vec![],
                },
            ],
            SqlDialectProfile::Standard,
        )
        .await
        .unwrap();
        g1.state_machine.seal_cas_snapshot().await.unwrap();

        // 1 -> 2 (`peer add 2` under ElasticAuto -> 1 Primary Voter + 1 Caught-Up Hot Learner!)
        let st_two = g1
            .add_peer(2, u2.clone(), TopologyPolicy::ElasticAuto)
            .await
            .unwrap();
        assert_eq!(st_two.voters, vec![1]);
        assert_eq!(st_two.learners, vec![2]);

        // Verify Node 2 serves local zero-RTT reads of the replicated row!
        let g2 = n2.get_writable_group("main").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let q2 = g2
            .execute_query(
                "SELECT label FROM items WHERE id = 1",
                vec![],
                SqlDialectProfile::Standard,
                ReadConsistency::LocalStale,
            )
            .await
            .unwrap();
        assert_eq!(q2.rows[0][0], serde_json::json!("seeded-on-node1"));

        // 2 -> 3 (`peer add 3` under ElasticAuto -> automatically promotes {1, 2, 3} to 3 Full Voters, quorum 2/3!)
        let st_three = g1
            .add_peer(3, u3.clone(), TopologyPolicy::ElasticAuto)
            .await
            .unwrap();
        assert_eq!(st_three.voters, vec![1, 2, 3]);
        assert_eq!(st_three.write_quorum_required, 2);
        assert_eq!(st_three.write_node_failures_tolerated, 1);

        // Write a new transaction across the 3-voter Raft quorum (even forwarded via Follower Node 3!)
        let g3 = n3.get_writable_group("main").await.unwrap();
        let fw_res = g3
            .execute_write_tx(
                "cli".into(),
                "tx-from-n3".into(),
                vec![ParameterizedStatement {
                    sql: "INSERT INTO items(id, label) VALUES(2, 'quorum-committed-via-n3')"
                        .into(),
                    params: vec![],
                }],
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap();
        assert!(fw_res.ok);

        // 3 -> 2 (`peer remove 3` under ElasticAuto -> steps down cleanly to 1 Voter + 1 Hot Learner!)
        let st_down = g1
            .remove_peer(3, TopologyPolicy::ElasticAuto)
            .await
            .unwrap();
        assert_eq!(st_down.voters.len(), 1);
        assert_eq!(st_down.learners.len(), 1);

        n1.shutdown().await;
        n2.shutdown().await;
        n3.shutdown().await;
        h1.abort();
        h2.abort();
        h3.abort();
    }

    #[tokio::test]
    async fn test_4_quarantine_and_automatic_cas_log_self_healing_on_disk_corruption() {
        let tmp = TempDir::new().unwrap();
        let (node, _url, handle) = spawn_test_node(
            "c-heal",
            1,
            &tmp.path().join("n1"),
            &tmp.path().join("cas1"),
            true,
        )
        .await;

        let grp = node.get_writable_group("main").await.unwrap();
        grp.wait_for_leader(Duration::from_secs(3)).await.unwrap();

        // 1. Create table + insert batch #1, then seal CAS snapshot at this checkpoint
        grp.execute_write_tx(
            "c".into(),
            "r1".into(),
            vec![
                ParameterizedStatement {
                    sql: "CREATE TABLE ledger (id INTEGER PRIMARY KEY, note TEXT NOT NULL) STRICT"
                        .into(),
                    params: vec![],
                },
                ParameterizedStatement {
                    sql: "INSERT INTO ledger(id, note) VALUES(1, 'before-snapshot')".into(),
                    params: vec![],
                },
            ],
            SqlDialectProfile::Standard,
        )
        .await
        .unwrap();

        let snap = grp.state_machine.seal_cas_snapshot().await.unwrap();
        assert!(snap.total_bytes > 0);

        // 2. Commit post-snapshot transactions into Raft log (must survive via log suffix replay!)
        grp.execute_write_tx(
            "c".into(),
            "r2".into(),
            vec![ParameterizedStatement {
                sql: "INSERT INTO ledger(id, note) VALUES(2, 'after-snapshot-in-raft-log')".into(),
                params: vec![],
            }],
            SqlDialectProfile::Standard,
        )
        .await
        .unwrap();

        // 3. Inject brutal physical disk corruption directly onto gen-1/state.db header & pages!
        let db_file = tmp
            .path()
            .join("n1/groups/main/generations/gen-1/state.db");
        {
            let mut f = OpenOptions::new().write(true).open(&db_file).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x42, 0x99])
                .unwrap();
            f.sync_all().unwrap();
        }
        // Also remove WAL/SHM to simulate catastrophic corrupt active DB file
        let _ = std::fs::remove_file(db_file.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_file.with_extension("db-shm"));

        // 4. Trigger `verify_and_heal()` -> detects corruption, quarantines gen-1, materializes gen-2
        //    from verified 64 KiB BLAKE3 CAS chunks, and replays post-snapshot Raft log entry `r2`!
        let heal = grp
            .state_machine
            .verify_and_heal(&grp.log_store)
            .await
            .unwrap();
        assert!(!heal.healthy_before);
        assert!(heal.healed);
        assert_eq!(heal.old_generation, 1);
        assert_eq!(heal.active_generation, 2);
        assert!(heal.raft_entries_replayed >= 1);
        assert!(heal.quarantined_path.is_some());

        // 5. Verify 100% of rows (both pre-snapshot AND post-snapshot!) are intact in gen-2!
        let q = grp
            .execute_query(
                "SELECT id, note FROM ledger ORDER BY id ASC",
                vec![],
                SqlDialectProfile::Standard,
                ReadConsistency::Linearizable,
            )
            .await
            .unwrap();
        assert_eq!(q.generation, 2);
        assert_eq!(q.rows.len(), 2);
        assert_eq!(q.rows[0][1], serde_json::json!("before-snapshot"));
        assert_eq!(
            q.rows[1][1],
            serde_json::json!("after-snapshot-in-raft-log")
        );

        node.shutdown().await;
        handle.abort();
    }

    #[tokio::test]
    async fn test_5_range_worm_partitions_scatter_gather_and_cross_partition_guard() {
        let tmp = TempDir::new().unwrap();
        let (node, _url, handle) = spawn_test_node(
            "c-part",
            1,
            &tmp.path().join("n1"),
            &tmp.path().join("cas1"),
            true,
        )
        .await;

        // Create two monthly RANGE partitions (`cdr_2026_10` and `cdr_2026_11`)
        node.create_partition(
            "cdr_2026_10",
            PartitionKind::Range {
                start_inclusive: "2026-10-01".into(),
                end_exclusive: "2026-11-01".into(),
            },
        )
        .await
        .unwrap();
        node.create_partition(
            "cdr_2026_11",
            PartitionKind::Range {
                start_inclusive: "2026-11-01".into(),
                end_exclusive: "2026-12-01".into(),
            },
        )
        .await
        .unwrap();

        for (pid, call_id, dur) in [
            ("cdr_2026_10", "oct-call-1", 120),
            ("cdr_2026_11", "nov-call-1", 240),
        ] {
            node.execute_routed_write(
                &[pid.to_string()],
                "vox".into(),
                format!("seed-{}", pid),
                vec![
                    ParameterizedStatement {
                        sql: "CREATE TABLE cdr (call_id TEXT PRIMARY KEY, duration_sec INTEGER NOT NULL) STRICT".into(),
                        params: vec![],
                    },
                    ParameterizedStatement {
                        sql: "INSERT INTO cdr(call_id, duration_sec) VALUES(?1, ?2)".into(),
                        params: vec![SqlParam::Text(call_id.into()), SqlParam::Int(dur)],
                    },
                ],
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap();
        }

        // Reject cross-partition 2PC writes fail-closed (`LAW 6`)
        let cross_err = node
            .execute_routed_write(
                &["cdr_2026_10".into(), "cdr_2026_11".into()],
                "vox".into(),
                "bad-2pc".into(),
                vec![ParameterizedStatement {
                    sql: "DELETE FROM cdr".into(),
                    params: vec![],
                }],
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap_err();
        assert!(cross_err.contains("CrossPartitionWriteForbidden"));

        // Seal October partition into immutable WORM CAS (`0` active Raft workers!)
        let sealed_desc = node.seal_partition("cdr_2026_10").await.unwrap();
        assert_eq!(sealed_desc.lifecycle, PartitionLifecycle::Sealed);

        // Writes to a sealed WORM partition MUST be rejected!
        let write_sealed_err = node
            .execute_routed_write(
                &["cdr_2026_10".into()],
                "vox".into(),
                "mutate-worm".into(),
                vec![ParameterizedStatement {
                    sql: "DELETE FROM cdr".into(),
                    params: vec![],
                }],
                SqlDialectProfile::Standard,
            )
            .await
            .unwrap_err();
        assert!(write_sealed_err.contains("PartitionSealedWorm"));

        // Parallel scatter-gather SELECT across Sealed October + Active Writable November!
        let sg = node
            .scatter_gather_query(
                vec!["cdr_2026_10".into(), "cdr_2026_11".into()],
                "SELECT call_id, duration_sec FROM cdr".into(),
                vec![],
                SqlDialectProfile::Standard,
                ReadConsistency::Linearizable,
            )
            .await
            .unwrap();
        assert_eq!(sg.rows.len(), 2);

        // Instant O(1) catalog DROP PARTITION
        let dropped = node.drop_partition("cdr_2026_10").await.unwrap();
        assert_eq!(dropped.lifecycle, PartitionLifecycle::Retired);

        node.shutdown().await;
        handle.abort();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_6_unix_domain_socket_0600_and_http_token_guard() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        let dir = TempDir::new().unwrap();
        let cas = dir.path().join("cas");
        let (node, url, handle) = spawn_test_node(
            "cluster-uds",
            1,
            &dir.path().join("n1"),
            &cas,
            true,
        )
        .await;

        let sock_path = dir.path().join("sock").join("meshsql.sock");
        let uds_handle = spawn_uds_listener(&sock_path, node.clone()).unwrap();

        // Verify strict 0600 socket mode (`1 Organelle = 1 Socket`)
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Verify HTTP rejects missing or invalid token (`401 Unauthorized`)
        let http = reqwest::Client::new();
        let unauth = http
            .get(format!("{}/v1/status", url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Connect over Unix Domain Socket and run status -> tx -> query -> heal
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();

        writer
            .write_all(b"{\"op\":\"status\"}\n")
            .await
            .unwrap();
        let st_line = lines.next_line().await.unwrap().unwrap();
        let st_json: serde_json::Value = serde_json::from_str(&st_line).unwrap();
        assert_eq!(st_json["ok"], true);
        assert_eq!(st_json["node_id"], 1);

        let create_cmd = serde_json::json!({
            "op": "tx",
            "group": "main",
            "client_id": "uds-test",
            "request_id": "uds-1",
            "statements": [
                { "sql": "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)", "params": [] },
                { "sql": "INSERT INTO kv (k, v) VALUES (?, ?)", "params": ["organelle", "vox-quota"] }
            ]
        });
        writer
            .write_all(format!("{}\n", create_cmd).as_bytes())
            .await
            .unwrap();
        let tx_line = lines.next_line().await.unwrap().unwrap();
        let tx_json: serde_json::Value = serde_json::from_str(&tx_line).unwrap();
        assert_eq!(tx_json["ok"], true, "tx_json={}", tx_json);

        let query_cmd = serde_json::json!({
            "op": "query",
            "group": "main",
            "sql": "SELECT v FROM kv WHERE k = ?",
            "params": ["organelle"]
        });
        writer
            .write_all(format!("{}\n", query_cmd).as_bytes())
            .await
            .unwrap();
        let q_line = lines.next_line().await.unwrap().unwrap();
        let q_json: serde_json::Value = serde_json::from_str(&q_line).unwrap();
        assert_eq!(q_json["ok"], true);
        assert_eq!(q_json["result"]["rows"][0][0], "vox-quota");

        writer
            .write_all(b"{\"op\":\"heal\",\"group\":\"main\"}\n")
            .await
            .unwrap();
        let h_line = lines.next_line().await.unwrap().unwrap();
        let h_json: serde_json::Value = serde_json::from_str(&h_line).unwrap();
        assert_eq!(h_json["ok"], true);
        assert_eq!(h_json["heal"]["healthy_before"], true);
        assert_eq!(h_json["heal"]["healed"], false);

        node.shutdown().await;
        uds_handle.abort();
        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_7_f1_binary_tcp_coalescer_and_power_loss_replay() {
        use crate::f1_proto::{
            put_str16, put_str32, MSF1_AUTH_OK, MSF1_MAGIC, OP_QUERY, OP_TX, STATUS_OK_QUERY,
            STATUS_OK_TX, TAG_INT64, TAG_TEXT,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("n1");
        let cas = dir.path().join("cas");

        let (node, url, handle) = spawn_test_node("cluster-f1", 1, &state_dir, &cas, true).await;
        let grp = node.get_writable_group("main").await.unwrap();
        grp.wait_for_leader(Duration::from_secs(3)).await.unwrap();

        // 1. Connect via MSF1 binary TCP on the SAME port as HTTP!
        let host_port = url.strip_prefix("http://").unwrap();
        let mut tcp = TcpStream::connect(host_port).await.unwrap();
        tcp.set_nodelay(true).unwrap();

        // Handshake
        let mut hs = Vec::new();
        hs.extend_from_slice(MSF1_MAGIC);
        hs.extend_from_slice(&(TEST_TOKEN.len() as u16).to_le_bytes());
        hs.extend_from_slice(TEST_TOKEN.as_bytes());
        tcp.write_all(&hs).await.unwrap();
        let mut ok_buf = [0u8; 4];
        tcp.read_exact(&mut ok_buf).await.unwrap();
        assert_eq!(&ok_buf, MSF1_AUTH_OK);

        // Create table via node API, then fire 16 concurrent writes through WriteCoalescer!
        node.execute_routed_write(
            &["main".into()],
            "c0".into(),
            "ddl-1".into(),
            vec![ParameterizedStatement {
                sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT"
                    .into(),
                params: vec![],
            }],
            SqlDialectProfile::Standard,
        )
        .await
        .unwrap();

        let mut futs = Vec::new();
        for i in 1..=16i64 {
            let n = node.clone();
            futs.push(tokio::spawn(async move {
                n.execute_routed_write(
                    &["main".into()],
                    format!("w-{}", i),
                    format!("req-{}", i),
                    vec![ParameterizedStatement {
                        sql: "INSERT INTO items (id, label) VALUES (?, ?)".into(),
                        params: vec![SqlParam::Int(i), SqlParam::Text(format!("item-{}", i))],
                    }],
                    SqlDialectProfile::Standard,
                )
                .await
                .unwrap()
            }));
        }
        for f in futs {
            assert!(f.await.unwrap().ok);
        }

        // Send a binary MSF1 OP_TX + OP_QUERY over the TCP stream
        let mut tx_body = Vec::new();
        tx_body.extend_from_slice(&42u32.to_le_bytes()); // req_seq = 42
        tx_body.push(OP_TX);
        put_str16(&mut tx_body, "main");
        tx_body.push(0); // Standard dialect
        put_str16(&mut tx_body, "f1-cli");
        put_str16(&mut tx_body, "f1-tx-17");
        tx_body.extend_from_slice(&1u32.to_le_bytes()); // 1 stmt
        put_str32(&mut tx_body, "INSERT INTO items (id, label) VALUES (?, ?)");
        tx_body.extend_from_slice(&2u16.to_le_bytes());
        tx_body.push(TAG_INT64);
        tx_body.extend_from_slice(&17i64.to_le_bytes());
        tx_body.push(TAG_TEXT);
        put_str32(&mut tx_body, "item-17");

        tcp.write_all(&(tx_body.len() as u32).to_le_bytes())
            .await
            .unwrap();
        tcp.write_all(&tx_body).await.unwrap();

        let mut flen = [0u8; 4];
        tcp.read_exact(&mut flen).await.unwrap();
        let mut fresp = vec![0u8; u32::from_le_bytes(flen) as usize];
        tcp.read_exact(&mut fresp).await.unwrap();
        assert_eq!(u32::from_le_bytes([fresp[0], fresp[1], fresp[2], fresp[3]]), 42);
        assert_eq!(fresp[4], STATUS_OK_TX);

        let mut q_body = Vec::new();
        q_body.extend_from_slice(&43u32.to_le_bytes());
        q_body.push(OP_QUERY);
        put_str16(&mut q_body, "main");
        q_body.push(0); // Standard
        q_body.push(0); // Linearizable
        put_str32(&mut q_body, "SELECT COUNT(*) FROM items");
        q_body.extend_from_slice(&0u16.to_le_bytes());
        tcp.write_all(&(q_body.len() as u32).to_le_bytes())
            .await
            .unwrap();
        tcp.write_all(&q_body).await.unwrap();

        tcp.read_exact(&mut flen).await.unwrap();
        let mut qresp = vec![0u8; u32::from_le_bytes(flen) as usize];
        tcp.read_exact(&mut qresp).await.unwrap();
        assert_eq!(qresp[4], STATUS_OK_QUERY);

        drop(tcp);
        node.shutdown().await;
        handle.abort();

        // 2. Simulate physical power loss:
        //    (a) Append torn partial bytes to `seg.bin`
        //    (b) Roll back `state.db` by deleting rows `10..=17` and rewinding `last_applied`
        let seg_path = state_dir.join("groups/main/raft_log/seg.bin");
        {
            let mut sf = OpenOptions::new().append(true).open(&seg_path).unwrap();
            sf.write_all(b"MSLG_TORN_TRAILING_RECORD").unwrap();
        }
        let db_path = state_dir.join("groups/main/generations/gen-1/state.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute("DELETE FROM items WHERE id >= 10", []).unwrap();
            conn.execute("DELETE FROM _meshsql_dedup", []).unwrap();
            conn.execute("DELETE FROM _meshsql_meta WHERE k = 'last_applied'", [])
                .unwrap();
        }

        // Restart node -> torn tail MUST be truncated and all 17 committed items replayed (`RPO = 0`!)
        let (node2, _url2, handle2) =
            spawn_test_node("cluster-f1", 1, &state_dir, &cas, true).await;
        let grp2 = node2.get_writable_group("main").await.unwrap();
        grp2.wait_for_leader(Duration::from_secs(3)).await.unwrap();

        let check = grp2
            .execute_query(
                "SELECT COUNT(*) FROM items",
                vec![],
                SqlDialectProfile::Standard,
                ReadConsistency::Linearizable,
            )
            .await
            .unwrap();
        assert_eq!(check.rows[0][0], serde_json::json!(17));

        node2.shutdown().await;
        handle2.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_10_uid_acl_so_peercred_least_privilege_enforcement() {
        use crate::f1_proto::{MSF1_AUTH_NO, MSF1_MAGIC};
        use crate::server::{spawn_uds_listener_with_security, UdsSecurityConfig};
        use crate::sql_guard::{validate_statement_for_uid_role, UidSqlRole};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        // 1. Refuse non-private socket mode without explicit --uid-acl
        assert!(UdsSecurityConfig::from_cli(None, "0660").is_err());

        // 2. AST role matrix: Admin vs AppDml vs AppendOnly vs Reader
        assert!(validate_statement_for_uid_role(
            "CREATE TABLE t(id INTEGER PRIMARY KEY)",
            SqlDialectProfile::Standard,
            UidSqlRole::Admin
        )
        .is_ok());

        for allowed_dml in [
            "INSERT INTO t(id, v) VALUES(1, 'a')",
            "UPDATE t SET v = 'b' WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
        ] {
            assert!(validate_statement_for_uid_role(
                allowed_dml,
                SqlDialectProfile::Standard,
                UidSqlRole::AppDml
            )
            .is_ok());
        }

        for forbidden_ddl in [
            "CREATE TABLE evil(id INT)",
            "ALTER TABLE t ADD COLUMN c TEXT",
            "DROP TABLE t",
            "TRUNCATE TABLE t",
            "PRAGMA writable_schema = ON",
            "VACUUM",
        ] {
            let err = validate_statement_for_uid_role(
                forbidden_ddl,
                SqlDialectProfile::Standard,
                UidSqlRole::AppDml,
            )
            .unwrap_err();
            assert_eq!(err.code, "ErrDdlForbiddenForAppRole");
        }

        // AppendOnly allows pure INSERT, blocks UPDATE/DELETE/REPLACE/DO UPDATE
        assert!(validate_statement_for_uid_role(
            "INSERT INTO audit_log(id, msg) VALUES(1, 'boot')",
            SqlDialectProfile::Standard,
            UidSqlRole::AppendOnly
        )
        .is_ok());
        for forbidden_append in [
            "DELETE FROM audit_log WHERE id = 1",
            "UPDATE audit_log SET msg = 'tampered' WHERE id = 1",
            "INSERT OR REPLACE INTO audit_log(id, msg) VALUES(1, 'tampered')",
            "INSERT INTO audit_log(id, msg) VALUES(1, 'tampered') ON CONFLICT(id) DO UPDATE SET msg = 'tampered'",
        ] {
            let err = validate_statement_for_uid_role(
                forbidden_append,
                SqlDialectProfile::Standard,
                UidSqlRole::AppendOnly,
            )
            .unwrap_err();
            assert_eq!(err.code, "ErrMutationForbiddenForAppendRole");
        }

        // Reader blocks all writes
        let r_err = validate_statement_for_uid_role(
            "INSERT INTO t(id) VALUES(1)",
            SqlDialectProfile::Standard,
            UidSqlRole::Reader,
        )
        .unwrap_err();
        assert_eq!(r_err.code, "ErrWriteForbiddenForReaderRole");

        // 3. Live UDS SO_PEERCRED test: map current effective UID to `app` (DML-only)
        let tmp = TempDir::new().unwrap();
        let (node, _url, tcp_handle) = spawn_test_node(
            "c-uid-acl",
            1,
            &tmp.path().join("state"),
            &tmp.path().join("cas"),
            true,
        )
        .await;
        let grp = node.get_writable_group("main").await.unwrap();
        grp.wait_for_leader(Duration::from_secs(3)).await.unwrap();

        // Admin schema bootstrap (as DB owner / migration phase)
        node.execute_routed_write(
            &["main".to_string()],
            "db-migrator".to_string(),
            "mig-1".to_string(),
            vec![ParameterizedStatement {
                sql: "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT".to_string(),
                params: vec![],
            }],
            SqlDialectProfile::Standard,
        )
        .await
        .unwrap();

        // Discover our own kernel UID via a quick local UDS pair
        let probe_sock = tmp.path().join("probe.sock");
        let probe_listener = tokio::net::UnixListener::bind(&probe_sock).unwrap();
        let connect_fut = UnixStream::connect(&probe_sock);
        let accept_fut = probe_listener.accept();
        let (_c, accept_res) = tokio::join!(connect_fut, accept_fut);
        let (s, _) = accept_res.unwrap();
        let my_uid = s.peer_cred().unwrap().uid();
        drop(probe_listener);

        let app_sock = tmp.path().join("sock_app/meshsql.sock");
        let app_cfg =
            UdsSecurityConfig::from_cli(Some(&format!("{}:app", my_uid)), "0660").unwrap();
        let app_handle =
            spawn_uds_listener_with_security(&app_sock, node.clone(), app_cfg).unwrap();

        let uds_req = |sock: std::path::PathBuf, payload: serde_json::Value| async move {
            let stream = UnixStream::connect(&sock).await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut line = serde_json::to_string(&payload).unwrap();
            line.push('\n');
            w.write_all(line.as_bytes()).await.unwrap();
            let mut out = String::new();
            BufReader::new(r).read_line(&mut out).await.unwrap();
            serde_json::from_str::<serde_json::Value>(&out).unwrap()
        };

        // App UID can INSERT & SELECT
        let ins_res = uds_req(
            app_sock.clone(),
            serde_json::json!({
                "op": "tx",
                "client_id": "helm-engine",
                "request_id": "req-ins-1",
                "statements": [{ "sql": "INSERT INTO items(id, name) VALUES(1, 'capsule-alpha')", "params": [] }]
            }),
        )
        .await;
        assert_eq!(ins_res["ok"], serde_json::json!(true), "ins_res={}", ins_res);

        // App UID attempting DROP TABLE fails closed with ErrDdlForbiddenForAppRole!
        let drop_res = uds_req(
            app_sock.clone(),
            serde_json::json!({
                "op": "tx",
                "client_id": "helm-engine",
                "request_id": "req-drop-1",
                "statements": [{ "sql": "DROP TABLE items", "params": [] }]
            }),
        )
        .await;
        assert_eq!(drop_res["ok"], serde_json::json!(false));
        assert_eq!(drop_res["code"], serde_json::json!("ErrDdlForbiddenForAppRole"));

        // App UID attempting administrative partition_drop fails closed with ErrAdminRoleRequired!
        let adm_res = uds_req(
            app_sock.clone(),
            serde_json::json!({
                "op": "partition_drop",
                "partition_id": "main"
            }),
        )
        .await;
        assert_eq!(adm_res["ok"], serde_json::json!(false));
        assert_eq!(adm_res["code"], serde_json::json!("ErrAdminRoleRequired"));

        // 4. Unlisted foreign UID on UDS is rejected closed on both JSON-line and MSF1 binary!
        let foreign_uid = if my_uid == 65432 { 65431 } else { 65432 };
        let locked_sock = tmp.path().join("sock_locked/meshsql.sock");
        let locked_cfg =
            UdsSecurityConfig::from_cli(Some(&format!("{}:admin", foreign_uid)), "0660").unwrap();
        let locked_handle =
            spawn_uds_listener_with_security(&locked_sock, node.clone(), locked_cfg).unwrap();

        let unauth_json = uds_req(
            locked_sock.clone(),
            serde_json::json!({ "op": "status" }),
        )
        .await;
        assert_eq!(unauth_json["ok"], serde_json::json!(false));
        assert_eq!(unauth_json["code"], serde_json::json!("ErrUnauthorizedUid"));

        let mut f1_stream = UnixStream::connect(&locked_sock).await.unwrap();
        f1_stream.write_all(MSF1_MAGIC).await.unwrap();
        f1_stream.write_all(&0u16.to_le_bytes()).await.unwrap();
        let mut auth_reply = [0u8; 4];
        f1_stream.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(&auth_reply, MSF1_AUTH_NO);

        app_handle.abort();
        locked_handle.abort();
        node.shutdown().await;
        tcp_handle.abort();
    }
}
