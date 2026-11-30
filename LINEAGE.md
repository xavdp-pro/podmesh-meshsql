# LINEAGE — `podmesh-meshsql`

- **Ecosystem**: [PodMesh](https://github.com/xavdp-pro/podmesh) & [MeshFS](https://github.com/xavdp-pro/podmesh-meshfs) (`SHAPER PHOENIX`)
- **Architectural Heritage**: Extends the `openraft 0.9.21` (`storage-v2`) + `BLAKE3` CAS state-machine pattern proven in `podmesh-meshfs` into a dedicated, general-purpose relational SQL engine (`meshsql`) hardened under multi-model Council counter-review (`GPT-6 Astra`, `GPT-6.1 Sol`, `Meta Muse Spark 1.3`).
- **Companion Qualification Lab**: `xavdp-pro/podmesh-meshsql-lab` (private).
- **`v2.5.6`**: Initial release (`OpenRaft 0.9.21` + `SQLite 3.54.1` + `64 KiB` `BLAKE3` CAS + `RANGE`/`HASH` Multi-Raft partitioning).
- **`v2.6.0`**: Single-`fdatasync` binary segment Raft log (`SegmentLogStore`), work-conserving `SuperBatch` write coalescer, sharded SQL template cache + pinned warm reader threads, and `meshsql/f1` (`MSF1`) multiplexed binary wire protocol over TCP (`TCP_NODELAY`) and `0600` UDS.
