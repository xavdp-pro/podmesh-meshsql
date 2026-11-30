// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pillar `A1` — Single-`fdatasync` Binary Segment Raft Log Store (`#![forbid(unsafe_code)]`).
//!
//! Replaces the 2-`fsync` SQLite `raft.sqlite` store (`append` + `save_committed`) with:
//! 1. Append-only binary segment file (`raft_log/seg.bin`) with 64-bit `BLAKE3` per-record
//!    integrity tags and automatic torn-tail truncation on power-loss recovery.
//! 2. Dedicated ordered OS I/O writer thread (`meshsql-wal-io`) that coalesces queued appends
//!    into a single `write_all` + `sync_data()` (`fdatasync`) before firing `LogFlushed` callbacks.
//! 3. In-memory `BTreeMap` entry cache (zero disk seeks on `try_get_log_entries` / startup replay)
//!    and lock-free/in-memory `save_committed` (lazy hint persisted on `save_vote` / `purge` / shutdown).

use crate::raft_group::{atomic_write_json, SqlRaftTypes};
use openraft::storage::{LogFlushed, RaftLogStorage};
use openraft::{
    Entry, ErrorSubject, ErrorVerb, LogId, LogState, RaftLogReader, StorageError, StorageIOError,
    Vote,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::{Bound, RangeBounds};
use std::path::Path;
use std::sync::{mpsc, Arc, RwLock};
use tokio::sync::oneshot;

const RECORD_MAGIC: u32 = 0x4D53_4C47; // "MSLG"
const RECORD_HEADER_LEN: usize = 24; // magic(4) + idx(8) + payload_len(4) + blake3_tag(8)

fn storage_err(msg: impl std::fmt::Display) -> StorageError<u64> {
    StorageIOError::new(
        ErrorSubject::Store,
        ErrorVerb::Write,
        openraft::AnyError::error(msg.to_string()),
    )
    .into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedRaftMeta {
    pub vote: Option<Vote<u64>>,
    pub purged: Option<LogId<u64>>,
    pub committed_hint: Option<LogId<u64>>,
}

struct LogMemoryState {
    vote: Option<Vote<u64>>,
    purged: Option<LogId<u64>>,
    committed: Option<LogId<u64>>,
    entries: BTreeMap<u64, Entry<SqlRaftTypes>>,
}

enum WalIoCommand {
    Append {
        framed_bytes: Vec<u8>,
        record_offsets_rel: Vec<(u64, usize)>,
        callback: LogFlushed<SqlRaftTypes>,
    },
    Truncate {
        from_idx_inclusive: u64,
        done: oneshot::Sender<io::Result<()>>,
    },
    Purge {
        retained_framed: Vec<u8>,
        retained_offsets: BTreeMap<u64, u64>,
        meta: PersistedRaftMeta,
        done: oneshot::Sender<io::Result<()>>,
    },
    SaveMeta {
        meta: PersistedRaftMeta,
        done: oneshot::Sender<io::Result<()>>,
    },
}

fn compute_record_tag(idx: u64, payload: &[u8]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&idx.to_le_bytes());
    hasher.update(payload);
    let hash = hasher.finalize();
    let b = hash.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn encode_entry_record(entry: &Entry<SqlRaftTypes>, out: &mut Vec<u8>) -> io::Result<usize> {
    let start_len = out.len();
    let payload =
        serde_json::to_vec(entry).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let idx = entry.log_id.index;
    let tag = compute_record_tag(idx, &payload);

    out.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
    out.extend_from_slice(&idx.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(start_len)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let df = File::open(dir)?;
    df.sync_all()
}

/// Scans `seg.bin` from offset 0, truncating any torn trailing record left by power loss
/// prior to `fdatasync` completion (`Lemma 1` torn-tail safety).
fn recover_segment_file(
    seg_path: &Path,
) -> io::Result<(File, BTreeMap<u64, Entry<SqlRaftTypes>>, BTreeMap<u64, u64>, u64)> {
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(seg_path)?;
    let file_len = file.metadata()?.len();
    let mut raw = Vec::with_capacity(file_len as usize);
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut raw)?;

    let mut entries = BTreeMap::new();
    let mut offsets = BTreeMap::new();
    let mut pos: usize = 0;

    while pos < raw.len() {
        if pos + RECORD_HEADER_LEN > raw.len() {
            // Torn header at tail -> truncate cleanly at `pos`
            break;
        }
        let magic = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        if magic != RECORD_MAGIC {
            // If interior corruption vs zeroed tail, truncate at last valid boundary
            break;
        }
        let idx = u64::from_le_bytes([
            raw[pos + 4],
            raw[pos + 5],
            raw[pos + 6],
            raw[pos + 7],
            raw[pos + 8],
            raw[pos + 9],
            raw[pos + 10],
            raw[pos + 11],
        ]);
        let plen = u32::from_le_bytes([
            raw[pos + 12],
            raw[pos + 13],
            raw[pos + 14],
            raw[pos + 15],
        ]) as usize;
        let expected_tag = u64::from_le_bytes([
            raw[pos + 16],
            raw[pos + 17],
            raw[pos + 18],
            raw[pos + 19],
            raw[pos + 20],
            raw[pos + 21],
            raw[pos + 22],
            raw[pos + 23],
        ]);

        let end_pos = pos.saturating_add(RECORD_HEADER_LEN).saturating_add(plen);
        if end_pos > raw.len() {
            // Torn payload at tail -> truncate at `pos`
            break;
        }
        let payload = &raw[pos + RECORD_HEADER_LEN..end_pos];
        if compute_record_tag(idx, payload) != expected_tag {
            // Torn/corrupted trailing bytes before fdatasync completed -> truncate at `pos`
            break;
        }
        let entry: Entry<SqlRaftTypes> = serde_json::from_slice(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        offsets.insert(idx, pos as u64);
        entries.insert(idx, entry);
        pos = end_pos;
    }

    let valid_len = pos as u64;
    if valid_len < file_len {
        file.set_len(valid_len)?;
        file.sync_all()?;
        if let Some(parent) = seg_path.parent() {
            sync_dir(parent)?;
        }
    }
    file.seek(SeekFrom::Start(valid_len))?;

    Ok((file, entries, offsets, valid_len))
}

#[derive(Clone)]
pub struct SegmentLogStore {
    mem: Arc<RwLock<LogMemoryState>>,
    io_tx: mpsc::Sender<WalIoCommand>,
}

impl SegmentLogStore {
    pub fn open(log_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(log_dir)?;
        let meta_path = log_dir.join("raft_meta.json");
        let meta: PersistedRaftMeta = if meta_path.exists() {
            let b = fs::read(&meta_path)?;
            serde_json::from_slice(&b)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            PersistedRaftMeta::default()
        };

        let seg_path = log_dir.join("seg.bin");
        let (mut seg_file, entries, mut disk_offsets, mut tail_offset) =
            recover_segment_file(&seg_path)?;

        // Clamp committed_hint so it never exceeds recovered durable tail `D` (`C <= D`)
        let max_durable_log_id = entries.values().next_back().map(|e| e.log_id).or(meta.purged);
        let safe_committed = match (meta.committed_hint, max_durable_log_id) {
            (Some(c), Some(d)) if c.index <= d.index => Some(c),
            (Some(_), Some(d)) => Some(d),
            _ => None,
        };

        let mem = Arc::new(RwLock::new(LogMemoryState {
            vote: meta.vote,
            purged: meta.purged,
            committed: safe_committed,
            entries,
        }));

        let (io_tx, io_rx) = mpsc::channel::<WalIoCommand>();
        let dir_owned = log_dir.to_path_buf();

        std::thread::Builder::new()
            .name("meshsql-wal-io".to_string())
            .spawn(move || {
                let seg_path_worker = dir_owned.join("seg.bin");
                let meta_path_worker = dir_owned.join("raft_meta.json");

                while let Ok(first_cmd) = io_rx.recv() {
                    match first_cmd {
                        WalIoCommand::Append {
                            framed_bytes,
                            record_offsets_rel,
                            callback,
                        } => {
                            // Coalesce any additional Append commands already queued!
                            let mut combined = framed_bytes;
                            let mut callbacks = vec![callback];
                            let base_offset = tail_offset;
                            for (idx, rel) in record_offsets_rel {
                                disk_offsets.insert(idx, base_offset + rel as u64);
                            }

                            let mut pending_other: Option<WalIoCommand> = None;
                            while let Ok(next_cmd) = io_rx.try_recv() {
                                match next_cmd {
                                    WalIoCommand::Append {
                                        framed_bytes: more_bytes,
                                        record_offsets_rel: more_offs,
                                        callback: cb2,
                                    } => {
                                        let cur_base = base_offset + combined.len() as u64;
                                        for (idx, rel) in more_offs {
                                            disk_offsets.insert(idx, cur_base + rel as u64);
                                        }
                                        combined.extend_from_slice(&more_bytes);
                                        callbacks.push(cb2);
                                    }
                                    other => {
                                        pending_other = Some(other);
                                        break;
                                    }
                                }
                            }

                            let io_res = (|| -> io::Result<()> {
                                seg_file.write_all(&combined)?;
                                seg_file.sync_data()?;
                                tail_offset += combined.len() as u64;
                                Ok(())
                            })();

                            match io_res {
                                Ok(()) => {
                                    for cb in callbacks {
                                        cb.log_io_completed(Ok(()));
                                    }
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    for cb in callbacks {
                                        cb.log_io_completed(Err(io::Error::new(
                                            io::ErrorKind::Other,
                                            msg.clone(),
                                        )));
                                    }
                                }
                            }

                            if let Some(other) = pending_other {
                                handle_non_append(
                                    other,
                                    &dir_owned,
                                    &seg_path_worker,
                                    &meta_path_worker,
                                    &mut seg_file,
                                    &mut disk_offsets,
                                    &mut tail_offset,
                                );
                            }
                        }
                        other => {
                            handle_non_append(
                                other,
                                &dir_owned,
                                &seg_path_worker,
                                &meta_path_worker,
                                &mut seg_file,
                                &mut disk_offsets,
                                &mut tail_offset,
                            );
                        }
                    }
                }
            })?;

        Ok(Self { mem, io_tx })
    }

    pub fn read_entries_after(
        &self,
        after_idx_exclusive: u64,
        up_to_inclusive: u64,
    ) -> io::Result<Vec<Entry<SqlRaftTypes>>> {
        if after_idx_exclusive >= up_to_inclusive {
            return Ok(Vec::new());
        }
        let g = self
            .mem
            .read()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "log lock poisoned"))?;
        Ok(g.entries
            .range((
                Bound::Excluded(after_idx_exclusive),
                Bound::Included(up_to_inclusive),
            ))
            .map(|(_, e)| e.clone())
            .collect())
    }

    pub fn read_committed_sync(&self) -> io::Result<Option<LogId<u64>>> {
        let g = self
            .mem
            .read()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "log lock poisoned"))?;
        Ok(g.committed)
    }

    pub fn max_durable_log_id(&self) -> Option<LogId<u64>> {
        let g = self.mem.read().ok()?;
        g.entries.values().next_back().map(|e| e.log_id).or(g.purged)
    }

    pub async fn persist_committed_hint(&self) -> io::Result<()> {
        let meta = {
            let g = self
                .mem
                .read()
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "log lock poisoned"))?;
            PersistedRaftMeta {
                vote: g.vote.clone(),
                purged: g.purged,
                committed_hint: g.committed,
            }
        };
        let (tx, rx) = oneshot::channel();
        self.io_tx
            .send(WalIoCommand::SaveMeta { meta, done: tx })
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        rx.await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?
    }
}

fn handle_non_append(
    cmd: WalIoCommand,
    dir: &Path,
    seg_path: &Path,
    meta_path: &Path,
    seg_file: &mut File,
    disk_offsets: &mut BTreeMap<u64, u64>,
    tail_offset: &mut u64,
) {
    match cmd {
        WalIoCommand::Append { .. } => unreachable!(),
        WalIoCommand::Truncate {
            from_idx_inclusive,
            done,
        } => {
            let res = (|| -> io::Result<()> {
                let cut_off = disk_offsets
                    .range(from_idx_inclusive..)
                    .next()
                    .map(|(_, &off)| off);
                disk_offsets.split_off(&from_idx_inclusive);
                if let Some(off) = cut_off {
                    seg_file.set_len(off)?;
                    seg_file.sync_data()?;
                    seg_file.seek(SeekFrom::Start(off))?;
                    *tail_offset = off;
                }
                Ok(())
            })();
            let _ = done.send(res);
        }
        WalIoCommand::Purge {
            retained_framed,
            retained_offsets,
            meta,
            done,
        } => {
            let res = (|| -> io::Result<()> {
                let tmp_seg = dir.join("seg.bin.compact.tmp");
                {
                    let mut tf = File::create(&tmp_seg)?;
                    if !retained_framed.is_empty() {
                        tf.write_all(&retained_framed)?;
                    }
                    tf.sync_all()?;
                }
                fs::rename(&tmp_seg, seg_path)?;
                atomic_write_json(meta_path, &meta)?;
                sync_dir(dir)?;

                *seg_file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .open(seg_path)?;
                *tail_offset = retained_framed.len() as u64;
                seg_file.seek(SeekFrom::Start(*tail_offset))?;
                *disk_offsets = retained_offsets;
                Ok(())
            })();
            let _ = done.send(res);
        }
        WalIoCommand::SaveMeta { meta, done } => {
            let res = (|| -> io::Result<()> {
                atomic_write_json(meta_path, &meta)?;
                sync_dir(dir)?;
                Ok(())
            })();
            let _ = done.send(res);
        }
    }
}

impl RaftLogReader<SqlRaftTypes> for SegmentLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<SqlRaftTypes>>, StorageError<u64>> {
        let g = self
            .mem
            .read()
            .map_err(|_| storage_err("log lock poisoned"))?;
        Ok(g.entries.range(range).map(|(_, e)| e.clone()).collect())
    }
}

impl RaftLogStorage<SqlRaftTypes> for SegmentLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<SqlRaftTypes>, StorageError<u64>> {
        let g = self
            .mem
            .read()
            .map_err(|_| storage_err("log lock poisoned"))?;
        let last_log_id = g.entries.values().next_back().map(|e| e.log_id).or(g.purged);
        Ok(LogState {
            last_purged_log_id: g.purged,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let meta = {
            let mut g = self
                .mem
                .write()
                .map_err(|_| storage_err("log lock poisoned"))?;
            g.vote = Some(vote.clone());
            PersistedRaftMeta {
                vote: g.vote.clone(),
                purged: g.purged,
                committed_hint: g.committed,
            }
        };
        let (tx, rx) = oneshot::channel();
        self.io_tx
            .send(WalIoCommand::SaveMeta { meta, done: tx })
            .map_err(storage_err)?;
        rx.await.map_err(storage_err)?.map_err(storage_err)
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let g = self
            .mem
            .read()
            .map_err(|_| storage_err("log lock poisoned"))?;
        Ok(g.vote.clone())
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        // Pure in-memory store (`0` fsync on hot write path!); persisted lazily on purge/vote/shutdown.
        let mut g = self
            .mem
            .write()
            .map_err(|_| storage_err("log lock poisoned"))?;
        g.committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let g = self
            .mem
            .read()
            .map_err(|_| storage_err("log lock poisoned"))?;
        Ok(g.committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<SqlRaftTypes>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<SqlRaftTypes>> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<Entry<SqlRaftTypes>> = entries.into_iter().collect();
        if batch.is_empty() {
            callback.log_io_completed(Ok(()));
            return Ok(());
        }

        let mut framed_bytes = Vec::with_capacity(batch.len() * 256);
        let mut record_offsets_rel = Vec::with_capacity(batch.len());

        for e in &batch {
            let rel = encode_entry_record(e, &mut framed_bytes).map_err(storage_err)?;
            record_offsets_rel.push((e.log_id.index, rel));
        }

        {
            let mut g = self
                .mem
                .write()
                .map_err(|_| storage_err("log lock poisoned"))?;
            for e in batch {
                g.entries.insert(e.log_id.index, e);
            }
        }

        // Non-blocking enqueue to the ordered `meshsql-wal-io` thread (`storage-v2` pipelined flush!)
        self.io_tx
            .send(WalIoCommand::Append {
                framed_bytes,
                record_offsets_rel,
                callback,
            })
            .map_err(storage_err)?;

        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        {
            let mut g = self
                .mem
                .write()
                .map_err(|_| storage_err("log lock poisoned"))?;
            g.entries.split_off(&log_id.index);
        }
        let (tx, rx) = oneshot::channel();
        self.io_tx
            .send(WalIoCommand::Truncate {
                from_idx_inclusive: log_id.index,
                done: tx,
            })
            .map_err(storage_err)?;
        rx.await.map_err(storage_err)?.map_err(storage_err)
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let (retained_framed, retained_offsets, meta) = {
            let mut g = self
                .mem
                .write()
                .map_err(|_| storage_err("log lock poisoned"))?;
            let retained = g.entries.split_off(&(log_id.index.saturating_add(1)));
            g.entries = retained;
            g.purged = Some(log_id);

            let mut buf = Vec::with_capacity(g.entries.len() * 256);
            let mut offs = BTreeMap::new();
            for (&idx, e) in &g.entries {
                let off = encode_entry_record(e, &mut buf).map_err(storage_err)?;
                offs.insert(idx, off as u64);
            }
            let meta = PersistedRaftMeta {
                vote: g.vote.clone(),
                purged: g.purged,
                committed_hint: g.committed,
            };
            (buf, offs, meta)
        };

        let (tx, rx) = oneshot::channel();
        self.io_tx
            .send(WalIoCommand::Purge {
                retained_framed,
                retained_offsets,
                meta,
                done: tx,
            })
            .map_err(storage_err)?;
        rx.await.map_err(storage_err)?.map_err(storage_err)
    }
}
