# PodMesh MeshSQL (`podmesh-meshsql` v2.6.0)

[**AI-First Install & Config**](AI_INSTALL_AND_CONFIG.md) · [Intent](INTENT.md) · [Law](LAW.md) · [Lineage](LINEAGE.md) · [Agents](AGENTS.md) · [Dedication](DEDICATION.md)

> **Sovereign 1-to-N P2P Distributed SQL Engine · `#![forbid(unsafe_code)]` Rust Core · `OpenRaft 0.9.21` + Single-`fdatasync` Segment Log + Bundled SQLite WAL (`>= 3.51.3`) · Adaptive `SuperBatch` Group-Commit Coalescer · `meshsql/f1` Multiplexed Binary Wire Protocol · Differential `64 KiB` `BLAKE3` MeshFS CAS Snapshots · Automatic Generation Self-Healing · `RANGE` WORM & `HASH` Multi-Raft Partitioning**

`podmesh-meshsql` (`meshsql`) brings the zero-ceremony **`1 -> 2 -> 3+` peer-to-peer elasticity and `BLAKE3` Content-Addressable Storage deduplication of [`podmesh-meshfs`](https://github.com/xavdp-pro/podmesh-meshfs)** to relational SQL databases.

Designed for isolated SHAPER functional units, SaaS tenant cells, and multi-site sovereign clusters, a single `meshsql` daemon starts on **1 node** with zero external coordinators (`0` etcd / ZooKeeper / Consul), scales dynamically via `meshsql peer add` and `meshsql peer remove`, hydrates joining peers using **differential `64 KiB` `BLAKE3` chunks** in `/var/lib/meshfs/chunks/`, heals active disk corruption automatically by reconstructing verified generations, and scales time-series or multi-tenant datasets via autonomous Multi-Raft partitions.

---

## Key Capabilities

1. **Elastic `1 -> 2 -> 3+` Peer Topology Without Quorum Traps**:
   - **1 Node (`Solo`)**: `1 Voter` (`quorum 1/1`, zero network RTT, group-committed WAL `synchronous=FULL`).
   - **2 Nodes (`Bi-Site`)**: Defaults to **`1 Primary Voter + 1 Caught-Up Hot Learner`** (`ElasticAuto` — primary never freezes if the secondary reboots; secondary serves `0 ms` local reads; explicit `--strict-quorum` `2/2` mode also supported).
   - **3+ Nodes (`Mesh Quorum`)**: Automatically promotes all peers via `OpenRaft` Joint Consensus (`quorum = floor(N/2) + 1`, **`RPO = 0`** automatic failover).
2. **Differential `64 KiB` `BLAKE3` CAS Snapshot Hydration**:
   - Consistent SQLite Online Backup snapshots are sliced into `64 KiB` (`16 x 4 KiB` pages) `BLAKE3` CAS chunks inside `/var/lib/meshfs/chunks/` — avoiding `1024x` `4 MiB` write amplification while sharing zero-transit deduplication with `MeshFS` and `PMBS`.
   - Joining or lagging peers download **only missing or corrupted `64 KiB` chunks**.
3. **Quarantine & Automatic Generation Self-Healing**:
   - Active mutable files (`raft.sqlite`, `state.db`, `state.db-wal`) stay on local NVMe/disk (never stacked inside a second Raft filesystem).
   - If `PRAGMA integrity_check` detects physical corruption or bit-rot on an active `.db` file, `meshsql` quarantines `gen-N` (`gen-N.quarantined-<ts>`), materializes `gen-(N+1)` from the latest `BLAKE3`-verified CAS snapshot, replays the durable Raft log suffix, verifies `integrity_check == "ok"`, and swaps online with **zero data loss** (avoiding unsafe raw page-copy across logically replicated B-trees).
4. **Deterministic Transaction Envelopes & Controlled `MySqlDialect` Profile**:
   - Atomic single-transaction commit of `{SQL mutations + last_applied LogId + (client_id, request_id) deduplication cache}` with per-statement `SAVEPOINT` isolation.
   - Rejects `ATTACH DATABASE`, `PRAGMA synchronous = OFF`, `RANDOM()`, and unemulated `SELECT ... FOR UPDATE` fail-closed; supports leader-materialized `NOW()` and `ON DUPLICATE KEY UPDATE` translation under `dialect = "mysql_compat"`.
5. **Autonomous Multi-Raft Partitioning (`RANGE` WORM & `HASH` Virtual Shards)**:
   - Enforces `1 Write Transaction = 1 Raft Group` (`CrossPartitionWriteForbidden` on multi-partition 2PC writes).
   - Cold `RANGE` partitions (`cdr_2026_10`, etc.) seal into immutable WORM CAS manifests with `0` active Raft workers, parallel multi-core scatter-gather `SELECT`s across hot + sealed partitions, and instant catalog `DROP PARTITION`.

---

## Quick Start

```bash
# Build release binary and run full 6-suite integration & corruption-healing tests
cargo test
cargo build --release

# Start Node 1 (solo voter, UDS + peer HTTP)
export MESHSQL_CLUSTER_TOKEN="change-me-to-32-byte-csprng-secret-token"
./target/release/meshsql --socket /tmp/meshsql-1.sock daemon \
  --cluster-id demo --node-id 1 --bind 127.0.0.1:7445 \
  --state-dir /tmp/meshsql-n1 --cas-dir /tmp/meshfs-cas

# Execute a STRICT DDL + parameterized transaction and linearizable query over UDS
./target/release/meshsql --socket /tmp/meshsql-1.sock exec \
  "CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT"
./target/release/meshsql --socket /tmp/meshsql-1.sock exec \
  "INSERT INTO tenants(id, name) VALUES(1, 'Alpine VOX')"
./target/release/meshsql --socket /tmp/meshsql-1.sock query \
  "SELECT id, name FROM tenants"
```

---

## HTTP & Unix Socket API Summary

| Method / UDS `op` | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `status` | `/v1/status` | Cluster, quorum, active generation, and partition catalog status |
| `POST` / `tx` | `/v1/groups/:group/tx` | Deterministic transactional write (`client_id`, `request_id`, `statements`) |
| `POST` / `query` | `/v1/groups/:group/query` | `Linearizable` (`ensure_linearizable`) or `LocalStale` (`0 ms`) `SELECT` |
| `POST` / `peer_add` | `/v1/groups/:group/peers/add` | Elastic `1 -> 2 -> 3+` learner admission, CAS hydration & voter promotion |
| `POST` / `peer_remove` | `/v1/groups/:group/peers/remove` | Safe `OpenRaft` membership step-down |
| `POST` | `/v1/groups/:group/snapshot/seal` | Seal a coherent `64 KiB` `BLAKE3` CAS snapshot manifest |
| `POST` / `heal` | `/v1/groups/:group/heal` | Verify active SQLite integrity and auto-heal into `gen-(N+1)` if corrupt |
| `POST` | `/v1/partitions/{create,seal,drop,query}` | `RANGE` WORM lifecycle, `HASH` shards & parallel scatter-gather `SELECT` |

---

## License

Licensed under the GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [`LICENSE`](LICENSE) for details.

## Work with Xavier de Poorter

I design and build infrastructure, custom applications and SaaS products. If you’re starting a project or need help with an existing system, email me directly at [xavier@xavdp.pro](mailto:xavier@xavdp.pro). A few lines about what you want to build or improve are enough. [Explore my work](https://xavdp.pro/).

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
