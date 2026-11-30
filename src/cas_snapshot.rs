// SPDX-License-Identifier: AGPL-3.0-or-later
//! Differential `64 KiB` `BLAKE3` CAS Snapshot & Atomic Generation Materializer.
//!
//! Implements the Council-validated CAS snapshot architecture:
//! - Captures coherent SQLite snapshots via SQLite's Online Backup API (`rusqlite::backup::Backup`)
//!   so WAL frames and active readers never produce torn `.db` copies.
//! - Chunks snapshots into `64 KiB` (`65,536` bytes) immutable `BLAKE3` blocks stored in
//!   `<cas_dir>/chunks/<2-hex>/<64-hex>` (100% compatible with MeshFS CAS while avoiding `1024x`
//!   write amplification on `4 KiB` SQLite B-tree page edits).
//! - Transfers compact `SnapshotManifest` JSON over OpenRaft `InstallSnapshot`, enabling joining
//!   learners and self-healing nodes to download **only missing or corrupted `64 KiB` chunks**.

use openraft::{BasicNode, LogId, StoredMembership};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 64 KiB chunk size aligned with SQLite 4 KiB pages (16 pages per CAS block).
pub const SQL_CAS_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasChunkRef {
    pub blake3: String,
    pub offset: u64,
    pub len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub schema: String,
    pub cluster_id: String,
    pub group_id: String,
    pub snapshot_id: String,
    pub generation: u64,
    pub schema_epoch: u64,
    pub last_applied: Option<LogId<u64>>,
    pub membership: StoredMembership<u64, BasicNode>,
    pub total_bytes: u64,
    pub sqlite_file_blake3: String,
    pub chunks: Vec<CasChunkRef>,
    /// Peer base URLs advertising `/v1/cas/chunk/:hash` for missing-chunk hydration
    pub source_cas_urls: Vec<String>,
    pub created_at: String,
    pub manifest_blake3: String,
}

impl SnapshotManifest {
    pub fn compute_digest(&self) -> io::Result<String> {
        let mut copy = self.clone();
        copy.manifest_blake3.clear();
        let canonical = serde_json::to_vec(&copy)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(blake3::hash(&canonical).to_hex().to_string())
    }

    pub fn seal(&mut self) -> io::Result<()> {
        self.manifest_blake3 = self.compute_digest()?;
        Ok(())
    }

    pub fn verify_envelope(&self) -> io::Result<()> {
        let expected = self.compute_digest()?;
        if expected != self.manifest_blake3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "snapshot manifest BLAKE3 mismatch: expected {}, got {}",
                    self.manifest_blake3, expected
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct CasSnapshotStore {
    pub cas_root: PathBuf,
}

impl CasSnapshotStore {
    pub fn new(cas_root: impl AsRef<Path>) -> io::Result<Self> {
        let cas_root = cas_root.as_ref().to_path_buf();
        fs::create_dir_all(cas_root.join("chunks"))?;
        Ok(Self { cas_root })
    }

    pub fn chunk_path(&self, hex_digest: &str) -> io::Result<PathBuf> {
        if hex_digest.len() != 64 || !hex_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid 64-hex BLAKE3 digest",
            ));
        }
        let lower = hex_digest.to_ascii_lowercase();
        let prefix = &lower[..2];
        Ok(self.cas_root.join("chunks").join(prefix).join(lower))
    }

    /// Writes a chunk atomically (`tmp -> fsync -> rename -> dir fsync`) if not already intact.
    pub fn put_chunk(&self, bytes: &[u8]) -> io::Result<String> {
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk exceeds 4 MiB CAS ceiling",
            ));
        }
        let digest = blake3::hash(bytes).to_hex().to_string();
        let target = self.chunk_path(&digest)?;
        if self.has_verified_chunk(&digest) {
            return Ok(digest);
        }
        let parent = target.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "chunk path missing parent directory")
        })?;
        fs::create_dir_all(parent)?;

        let tmp = parent.join(format!(
            ".{}.tmp.{}.{}",
            digest,
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &target)?;
        if let Ok(dir_f) = File::open(parent) {
            let _ = dir_f.sync_all();
        }
        Ok(digest)
    }

    /// Reads a chunk and enforces mandatory `BLAKE3` verification before returning bytes.
    pub fn get_verified_chunk(&self, hex_digest: &str) -> io::Result<Vec<u8>> {
        let path = self.chunk_path(hex_digest)?;
        let bytes = fs::read(&path)?;
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if !actual.eq_ignore_ascii_case(hex_digest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "CAS chunk bit-rot detected on {}: expected {}, got {}",
                    path.display(),
                    hex_digest,
                    actual
                ),
            ));
        }
        Ok(bytes)
    }

    pub fn has_verified_chunk(&self, hex_digest: &str) -> bool {
        self.get_verified_chunk(hex_digest).is_ok()
    }

    /// Returns the list of unique `BLAKE3` digests in `manifest` that are missing or corrupted locally.
    pub fn missing_chunks(&self, manifest: &SnapshotManifest) -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut missing = Vec::new();
        for c in &manifest.chunks {
            if seen.insert(c.blake3.clone()) && !self.has_verified_chunk(&c.blake3) {
                missing.push(c.blake3.clone());
            }
        }
        missing
    }

    /// Captures a consistent snapshot of `src_db_path` via SQLite's Online Backup API,
    /// chunks it into `64 KiB` `BLAKE3` CAS blocks, and seals a `SnapshotManifest`.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_sqlite_snapshot(
        &self,
        src_db_path: &Path,
        staging_dir: &Path,
        cluster_id: &str,
        group_id: &str,
        generation: u64,
        schema_epoch: u64,
        last_applied: Option<LogId<u64>>,
        membership: StoredMembership<u64, BasicNode>,
        source_cas_urls: Vec<String>,
    ) -> io::Result<SnapshotManifest> {
        fs::create_dir_all(staging_dir)?;
        let snap_id = format!(
            "{}-gen{}-idx{}",
            group_id,
            generation,
            last_applied.map(|l| l.index).unwrap_or(0)
        );
        let backup_tmp = staging_dir.join(format!(
            ".backup-{}-{}.db",
            snap_id,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));

        // 1. Consistent Online Backup into an isolated, unjournaled snapshot file
        {
            let src_conn = Connection::open(src_db_path)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let mut dst_conn = Connection::open(&backup_tmp)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            {
                let backup = rusqlite::backup::Backup::new(&src_conn, &mut dst_conn)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                backup
                    .run_to_completion(256, Duration::from_millis(2), None)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            }
        }

        // 2. Chunk the consistent backup file into 64 KiB BLAKE3 CAS blocks
        let mut f = File::open(&backup_tmp)?;
        let mut file_hasher = blake3::Hasher::new();
        let mut chunks = Vec::new();
        let mut offset = 0u64;
        let mut buf = vec![0u8; SQL_CAS_CHUNK_BYTES];

        loop {
            let mut read_len = 0usize;
            while read_len < SQL_CAS_CHUNK_BYTES {
                let n = f.read(&mut buf[read_len..])?;
                if n == 0 {
                    break;
                }
                read_len += n;
            }
            if read_len == 0 {
                break;
            }
            let slice = &buf[..read_len];
            file_hasher.update(slice);
            let digest = self.put_chunk(slice)?;
            chunks.push(CasChunkRef {
                blake3: digest,
                offset,
                len: read_len,
            });
            offset += read_len as u64;
        }
        drop(f);
        let _ = fs::remove_file(&backup_tmp);

        let mut manifest = SnapshotManifest {
            schema: "meshsql-cas-snapshot/1".to_string(),
            cluster_id: cluster_id.to_string(),
            group_id: group_id.to_string(),
            snapshot_id: snap_id,
            generation,
            schema_epoch,
            last_applied,
            membership,
            total_bytes: offset,
            sqlite_file_blake3: file_hasher.finalize().to_hex().to_string(),
            chunks,
            source_cas_urls,
            created_at: chrono::Utc::now().to_rfc3339(),
            manifest_blake3: String::new(),
        };
        manifest.seal()?;
        Ok(manifest)
    }

    /// Fetches any missing or corrupted CAS chunks from `peer_urls` (+ `manifest.source_cas_urls`)
    /// using bounded HTTP GETs with mandatory `BLAKE3` verification before saving locally.
    pub async fn hydrate_missing_chunks(
        &self,
        manifest: &SnapshotManifest,
        extra_peer_urls: &[String],
        cluster_token: &str,
    ) -> io::Result<usize> {
        manifest.verify_envelope()?;
        let missing = self.missing_chunks(manifest);
        if missing.is_empty() {
            return Ok(0);
        }

        let mut sources = Vec::new();
        for u in extra_peer_urls.iter().chain(manifest.source_cas_urls.iter()) {
            let clean = u.trim_end_matches('/').to_string();
            if !clean.is_empty() && !sources.contains(&clean) {
                sources.push(clean);
            }
        }
        if sources.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{} CAS chunks missing locally and zero peer URLs available",
                    missing.len()
                ),
            ));
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        let mut fetched = 0usize;
        for hash in missing {
            let mut ok = false;
            let mut last_err = String::new();
            for base in &sources {
                let url = format!("{}/v1/cas/chunk/{}", base, hash);
                match client
                    .get(&url)
                    .header("x-meshsql-token", cluster_token)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                        Ok(bytes) => {
                            let got = blake3::hash(&bytes).to_hex().to_string();
                            if got.eq_ignore_ascii_case(&hash) {
                                self.put_chunk(&bytes)?;
                                fetched += 1;
                                ok = true;
                                break;
                            } else {
                                last_err = format!("peer {} returned corrupt chunk {}", base, hash);
                            }
                        }
                        Err(e) => last_err = e.to_string(),
                    },
                    Ok(resp) => {
                        last_err = format!("peer {} HTTP {}", base, resp.status());
                    }
                    Err(e) => {
                        last_err = e.to_string();
                    }
                }
            }
            if !ok {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("failed to hydrate missing chunk {}: {}", hash, last_err),
                ));
            }
        }
        Ok(fetched)
    }

    /// Reconstructs a brand-new SQLite generation directory (`target_gen_dir/state.db`),
    /// verifies full-file `BLAKE3` AND `PRAGMA integrity_check == "ok"`, and `fsync`s cleanly.
    pub fn materialize_generation(
        &self,
        manifest: &SnapshotManifest,
        target_gen_dir: &Path,
    ) -> io::Result<PathBuf> {
        manifest.verify_envelope()?;
        if target_gen_dir.exists() {
            fs::remove_dir_all(target_gen_dir)?;
        }
        fs::create_dir_all(target_gen_dir)?;

        let db_path = target_gen_dir.join("state.db");
        let tmp_path = target_gen_dir.join(".state.db.assembling");
        let mut out = File::create(&tmp_path)?;
        let mut whole_hasher = blake3::Hasher::new();
        let mut written = 0u64;

        for c in &manifest.chunks {
            if c.offset != written {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-contiguous chunk offset in SnapshotManifest",
                ));
            }
            let bytes = self.get_verified_chunk(&c.blake3)?;
            if bytes.len() != c.len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk length mismatch in SnapshotManifest",
                ));
            }
            whole_hasher.update(&bytes);
            out.write_all(&bytes)?;
            written += bytes.len() as u64;
        }
        if written != manifest.total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reconstructed byte length differs from SnapshotManifest.total_bytes",
            ));
        }
        let whole_hex = whole_hasher.finalize().to_hex().to_string();
        if whole_hex != manifest.sqlite_file_blake3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reconstructed SQLite whole-file BLAKE3 mismatch",
            ));
        }
        out.sync_all()?;
        drop(out);

        fs::rename(&tmp_path, &db_path)?;

        // Verify SQLite structural B-tree integrity before promoting generation
        {
            let conn = Connection::open(&db_path)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let check: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !check.eq_ignore_ascii_case("ok") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("materialized SQLite failed integrity_check: {}", check),
                ));
            }
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }

        if let Ok(df) = File::open(target_gen_dir) {
            let _ = df.sync_all();
        }
        Ok(db_path)
    }
}
