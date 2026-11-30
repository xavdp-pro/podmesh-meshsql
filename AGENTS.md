# AGENTS — Human–AI Tandem Operating Contract for `podmesh-meshsql` (v2.5.6)

## 1. AI-First Installation & Configuration
Read **[`AI_INSTALL_AND_CONFIG.md`](AI_INSTALL_AND_CONFIG.md)** for headless bootstrap, `1 -> 2 -> 3+` peer scaling, Unix Domain Socket JSON contracts, `MySqlDialect` compatibility rules, and `RANGE`/`HASH` partitioning.

## 2. Canonical Paths on Debian 13 (Trixie)
- **Binary**: `/usr/bin/meshsql`
- **Systemd Unit**: `/usr/lib/systemd/system/meshsql.service`
- **Credentials & Env (`0600`)**: `/etc/meshsql/meshsql.env` (`MESHSQL_CLUSTER_TOKEN`)
- **Local State Root (`0700`)**: `/var/lib/meshsql/`
- **Control & Client Unix Socket (`0600`)**: `/run/meshsql/meshsql.sock`
- **Shared CAS Pool (`0700`)**: `/var/lib/meshfs/chunks/`

## 3. Core Invariants
- Never place active `/var/lib/meshsql/groups/*` SQLite WAL files inside a Raft-replicated MeshFS mount (avoid double-Raft); only immutable `64 KiB` `BLAKE3` snapshot chunks live in `/var/lib/meshfs/chunks/`.
- All code in this repository enforces `#![forbid(unsafe_code)]`.
- Companion lab: **`xavdp-pro/podmesh-meshsql-lab`**.
