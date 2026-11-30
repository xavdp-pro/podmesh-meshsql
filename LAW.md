# LAW — Architectural & Mathematical Invariants of `podmesh-meshsql` (v2.5.6)

1. **Bundled SQLite Safety Gate (`>= 3.51.3`) & `STRICT` WAL Discipline**:
   - Every `meshsql` process asserts `rusqlite::version_number() >= 3_051_003` at startup (incorporating the upstream SQLite `WAL-reset` corruption fix) and enforces `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, and `PRAGMA foreign_keys = ON`.
   - First-party Rust crates enforce `#![forbid(unsafe_code)]`; unsafe C FFI is strictly confined to the audited bundled `rusqlite` dependency.
2. **Atomic Deterministic State-Machine Apply**:
   - Every Raft write entry is a bounded, versioned `TransactionCommand` envelope with typed parameters and leader-materialized timestamps/UUIDs. Non-deterministic functions (`RANDOM()`, unparameterized `NOW()` inside raw writes), `ATTACH DATABASE`, and `PRAGMA synchronous = OFF` are rejected fail-closed before Raft append.
   - Within each applied batch, SQL row mutations, `_meshsql_meta(last_applied_term, last_applied_index)`, and `_meshsql_dedup(client_id, request_id)` commit inside **one atomic SQLite transaction** (with per-command `SAVEPOINT` isolation for deterministic SQL errors), making double-application after `kill -9` or client retry impossible.
3. **Zero Double-Raft Storage Separation**:
   - Active mutable files (`raft.sqlite`, `state.db`, `state.db-wal`) reside on local node storage (`/var/lib/meshsql/`).
   - Immutable `64 KiB` `BLAKE3` chunks and `SnapshotManifest` descriptors reside in `/var/lib/meshfs/chunks/` and `snapshots/`, ensuring every chunk read verifies `BLAKE3(bytes) == expected_hash` before installation.
4. **Safe Generation Self-Healing (Never Raw Logical Page-Copy)**:
   - Because two logically replicated SQLite B-trees with identical rows may allocate physical page numbers differently, `meshsql` NEVER overwrites individual active pages from a peer's live `.db` file.
   - Upon detecting active database corruption, `meshsql` quarantines the broken generation directory, materializes a fresh generation `gen-(g+1)` from a `BLAKE3`-verified `SnapshotManifest` (fetching any missing/corrupt `64 KiB` CAS chunks from peers), replays the durable Raft log suffix `(snapshot_index ..= committed_index]`, passes `PRAGMA integrity_check`, and atomically promotes `gen-(g+1)`.
5. **Honest Elastic Quorum Contract (`1 -> 2 -> 3+`)**:
   - `N = 1`: `1 Voter` (`quorum = 1/1`, `tolerated_node_failures = 0`).
   - `N = 2` (default `ElasticAuto`): `1 Voter + 1 Hot Learner` (`quorum = 1/1`, primary survives learner reboot; learner never auto-promotes without explicit fenced recovery), or opt-in `StrictTwoVoters` (`quorum = 2/2`, `tolerated_node_failures = 0`). Hash-only witnesses that discard uncompacted log payloads are forbidden.
   - `N >= 3`: `2n+1` or `N` Voters via `OpenRaft` Joint Consensus (`quorum = floor(N/2) + 1`, `RPO = 0` automatic failover).
6. **Single-Group Write Boundary for Partitions (`GEM-COUNCIL-003`)**:
   - `1 Partition = 1 Autonomous SQLite Database + 1 Raft Group`.
   - Every write transaction MUST target exactly **one** partition/group (co-locating related tables by tenant or time window). Multi-partition distributed `2PC` writes are rejected fail-closed (`CrossPartitionWriteForbidden`); reads may scatter-gather across hot and sealed `RANGE`/`HASH` partitions.
