# INTENT — `podmesh-meshsql` (v2.5.6)

## Why `podmesh-meshsql` Exists

`podmesh-meshsql` (`meshsql`) is the **Sovereign 1-to-N Peer-to-Peer Distributed SQL Engine** of the PodMesh and MeshFS ecosystem.

Traditional relational databases force an uncomfortable choice on sovereign SaaS and functional-unit architectures:
- Heavy standalone daemons (`mariadbd`, `postgres`) consume `150–250 MiB` of idle RAM per isolated tenant cell and require external orchestration, manual replication topologies, and external fencing controllers to scale from 1 server to 2 or 3 servers.
- Raw single-file embedded engines (`SQLite`) start small on 1 node, but lack zero-ceremony `1 -> 2 -> 3+` peer replication, differential CAS snapshot hydration, automatic corruption self-healing, and native `RANGE` / `HASH` partitioning across terabyte-scale histories.

`podmesh-meshsql` brings the exact operational philosophy of **`podmesh-meshfs`** to relational SQL persistence:

1. **Elastic `1 -> 2 -> 3+` Peer Scaling (`peer add` / `peer remove`)**:
   Starts effortlessly on **1 node** (zero external etcd/ZooKeeper/Consul), adds a **2nd node** as a real-time Hot Learner (`0` write outage during peer reboots, explicit quorum & fault-tolerance contract), promotes automatically to **3+ full Raft Voters (`quorum 2/3`, `RPO = 0`)** when a 3rd peer joins, and steps down cleanly on `peer remove`.
2. **Differential `64 KiB` `BLAKE3` CAS Snapshot Hydration**:
   Coherent SQLite Online Backup snapshots are chunked into `64 KiB` `BLAKE3` content-addressed blocks inside `/var/lib/meshfs/chunks/`. Joining or lagging peers pull **only missing `BLAKE3` chunks**, sharing zero-duplication deduplication with `MeshFS` and `PMBS` backups.
3. **Quarantine & Automatic Generation Self-Healing**:
   Active mutable database files live on fast local storage (avoiding double-Raft amplification). If local disk bit-rot or corruption is detected, `meshsql` quarantines the damaged generation, reconstructs a fresh generation from the latest `BLAKE3`-verified CAS snapshot, replays the durable Raft log suffix, verifies `PRAGMA integrity_check`, and swaps the healed database online automatically.
4. **Autonomous Multi-Raft Partitioning (`RANGE` WORM Lifecycle & `HASH` Shards)**:
   Enforces `1 Write Transaction = 1 Raft Group` (`1 Partition = 1 Autonomous SQLite File + 1 Raft Group`): time-series `RANGE` partitions seal cold months into immutable WORM CAS manifests with `0` active Raft workers and instant catalog `DROP PARTITION`, while virtual `HASH` buckets scale write throughput horizontally across nodes.
