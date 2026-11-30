// SPDX-License-Identifier: AGPL-3.0-or-later
//! `meshsql/f1` (`MSF1`) Multiplexed Binary Wire Protocol Codec (`#![forbid(unsafe_code)]`).
//!
//! Eliminates HTTP/1.1 + JSON framing overhead on both Unix Domain Sockets and `TCP_NODELAY`
//! connections while supporting up to 256 concurrent multiplexed in-flight requests per socket.
//!
//! Handshake (once per connection):
//! - Client -> Server: `b"MSF1"` (4 bytes) + `token_len: u16 LE` + `token_bytes`
//! - Server -> Client: `b"MSOK"` (4 bytes) if authorized, or `b"MSNO"` (4 bytes) if rejected.
//!
//! Request Frame (`Client -> Server`):
//! - `frame_len: u32 LE` (byte count following these 4 bytes, max `16 MiB`)
//! - `req_seq: u32 LE` (correlation ID echoed in response)
//! - `op: u8`:
//!   * `1` (`OP_QUERY`): `group: str16`, `dialect: u8`, `consistency: u8`, `sql: str32`, `param_count: u16`, `params...`
//!   * `2` (`OP_TX`): `group: str16`, `dialect: u8`, `client_id: str16`, `request_id: str16`, `stmt_count: u32`,
//!                    `[sql: str32, param_count: u16, params...]...`
//!   * `3` (`OP_JSON_CTRL`): `json_str32` (control/admin commands routed through `dispatch_uds_command`)
//!
//! Response Frame (`Server -> Client`):
//! - `frame_len: u32 LE`
//! - `req_seq: u32 LE`
//! - `status: u8`:
//!   * `0` (`STATUS_OK_QUERY`): `generation: u64 LE`, `last_applied: i64 LE` (`-1` if None),
//!                              `col_count: u16 LE`, `[col_name: str16]...`, `row_count: u32 LE`, `cells...`
//!   * `1` (`STATUS_OK_TX`): `deduplicated: u8`, `total_rows_affected: u64 LE`, `last_insert_rowid: i64 LE`,
//!                           `applied_log_index: u64 LE`, `stmt_count: u32 LE`, `[rows_affected: u32 LE]...`
//!   * `2` (`STATUS_OK_JSON`): `json_str32`
//!   * `255` (`STATUS_ERR`): `code: str16`, `message: str32`

use crate::raft_group::{ParameterizedStatement, ReadConsistency, SqlParam, TxApplyResult};
use crate::sql_guard::SqlDialectProfile;
use rusqlite::types::ValueRef;

pub const MSF1_MAGIC: &[u8; 4] = b"MSF1";
pub const MSF1_AUTH_OK: &[u8; 4] = b"MSOK";
pub const MSF1_AUTH_NO: &[u8; 4] = b"MSNO";
pub const MAX_F1_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub const OP_QUERY: u8 = 1;
pub const OP_TX: u8 = 2;
pub const OP_JSON_CTRL: u8 = 3;

pub const STATUS_OK_QUERY: u8 = 0;
pub const STATUS_OK_TX: u8 = 1;
pub const STATUS_OK_JSON: u8 = 2;
pub const STATUS_ERR: u8 = 255;

pub const TAG_NULL: u8 = 0;
pub const TAG_BOOL_FALSE: u8 = 1;
pub const TAG_BOOL_TRUE: u8 = 2;
pub const TAG_INT64: u8 = 3;
pub const TAG_FLOAT64: u8 = 4;
pub const TAG_TEXT: u8 = 5;
pub const TAG_BLOB: u8 = 6;

#[derive(Debug)]
pub enum F1Request {
    Query {
        group: String,
        dialect: SqlDialectProfile,
        consistency: ReadConsistency,
        sql: String,
        params: Vec<SqlParam>,
    },
    Tx {
        group: String,
        dialect: SqlDialectProfile,
        client_id: String,
        request_id: String,
        statements: Vec<ParameterizedStatement>,
    },
    JsonControl {
        raw_json: String,
    },
}

struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.pos.saturating_add(n) > self.buf.len() {
            return Err("TruncatedF1Frame");
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i64(&mut self) -> Result<i64, &'static str> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64, &'static str> {
        let b = self.take(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str16(&mut self) -> Result<String, &'static str> {
        let len = self.read_u16()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b)
            .map(|s| s.to_string())
            .map_err(|_| "InvalidUtf8InF1Frame")
    }

    fn read_str32(&mut self) -> Result<String, &'static str> {
        let len = self.read_u32()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b)
            .map(|s| s.to_string())
            .map_err(|_| "InvalidUtf8InF1Frame")
    }

    fn read_param(&mut self) -> Result<SqlParam, &'static str> {
        match self.read_u8()? {
            TAG_NULL => Ok(SqlParam::Null),
            TAG_BOOL_FALSE => Ok(SqlParam::Bool(false)),
            TAG_BOOL_TRUE => Ok(SqlParam::Bool(true)),
            TAG_INT64 => Ok(SqlParam::Int(self.read_i64()?)),
            TAG_FLOAT64 => Ok(SqlParam::Float(self.read_f64()?)),
            TAG_TEXT => Ok(SqlParam::Text(self.read_str32()?)),
            TAG_BLOB => {
                let len = self.read_u32()? as usize;
                let b = self.take(len)?;
                Ok(SqlParam::Blob(b.to_vec()))
            }
            _ => Err("InvalidF1ParamTag"),
        }
    }
}

fn decode_dialect(v: u8) -> Result<SqlDialectProfile, &'static str> {
    match v {
        0 => Ok(SqlDialectProfile::Standard),
        1 => Ok(SqlDialectProfile::MysqlCompat),
        _ => Err("InvalidF1Dialect"),
    }
}

fn decode_consistency(v: u8) -> Result<ReadConsistency, &'static str> {
    match v {
        0 => Ok(ReadConsistency::Linearizable),
        1 => Ok(ReadConsistency::LocalStale),
        _ => Err("InvalidF1Consistency"),
    }
}

/// Decodes a request frame body (after the outer `frame_len: u32` has been read).
pub fn decode_f1_request(body: &[u8]) -> Result<(u32, F1Request), &'static str> {
    let mut r = SliceReader::new(body);
    let req_seq = r.read_u32()?;
    let op = r.read_u8()?;
    let parsed = match op {
        OP_QUERY => {
            let group = r.read_str16()?;
            let dialect = decode_dialect(r.read_u8()?)?;
            let consistency = decode_consistency(r.read_u8()?)?;
            let sql = r.read_str32()?;
            let pcount = r.read_u16()? as usize;
            let mut params = Vec::with_capacity(pcount);
            for _ in 0..pcount {
                params.push(r.read_param()?);
            }
            F1Request::Query {
                group,
                dialect,
                consistency,
                sql,
                params,
            }
        }
        OP_TX => {
            let group = r.read_str16()?;
            let dialect = decode_dialect(r.read_u8()?)?;
            let client_id = r.read_str16()?;
            let request_id = r.read_str16()?;
            let scount = r.read_u32()? as usize;
            if scount > 16_384 {
                return Err("TooManyStatementsInF1Tx");
            }
            let mut statements = Vec::with_capacity(scount);
            for _ in 0..scount {
                let sql = r.read_str32()?;
                let pcount = r.read_u16()? as usize;
                let mut params = Vec::with_capacity(pcount);
                for _ in 0..pcount {
                    params.push(r.read_param()?);
                }
                statements.push(ParameterizedStatement { sql, params });
            }
            F1Request::Tx {
                group,
                dialect,
                client_id,
                request_id,
                statements,
            }
        }
        OP_JSON_CTRL => {
            let raw_json = r.read_str32()?;
            F1Request::JsonControl { raw_json }
        }
        _ => return Err("UnknownF1Op"),
    };
    Ok((req_seq, parsed))
}

#[inline]
pub fn put_str16(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = b.len().min(u16::MAX as usize);
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&b[..len]);
}

#[inline]
pub fn put_str32(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

#[inline]
pub fn put_sqlite_value_ref(out: &mut Vec<u8>, v: ValueRef<'_>) {
    match v {
        ValueRef::Null => out.push(TAG_NULL),
        ValueRef::Integer(i) => {
            out.push(TAG_INT64);
            out.extend_from_slice(&i.to_le_bytes());
        }
        ValueRef::Real(f) => {
            out.push(TAG_FLOAT64);
            out.extend_from_slice(&f.to_le_bytes());
        }
        ValueRef::Text(t) => {
            out.push(TAG_TEXT);
            out.extend_from_slice(&(t.len() as u32).to_le_bytes());
            out.extend_from_slice(t);
        }
        ValueRef::Blob(b) => {
            out.push(TAG_BLOB);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
    }
}

/// Wraps a payload beginning with `[req_seq: u32][status: u8]...` by writing `frame_len` at bytes `0..4`.
pub fn finalize_f1_frame(mut frame: Vec<u8>) -> Vec<u8> {
    let body_len = (frame.len() - 4) as u32;
    frame[0..4].copy_from_slice(&body_len.to_le_bytes());
    frame
}

pub fn encode_f1_tx_response(req_seq: u32, res: &TxApplyResult) -> Vec<u8> {
    if !res.ok {
        let code = res
            .error_code
            .as_deref()
            .unwrap_or("SqlConstraintOrExecutionError");
        let msg = res
            .error_message
            .as_deref()
            .unwrap_or("SQL execution failed");
        return encode_f1_error(req_seq, code, msg);
    }
    let mut out = Vec::with_capacity(64 + res.rows_affected_per_stmt.len() * 4);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&req_seq.to_le_bytes());
    out.push(STATUS_OK_TX);
    out.push(u8::from(res.deduplicated));
    out.extend_from_slice(&(res.total_rows_affected as u64).to_le_bytes());
    out.extend_from_slice(&res.last_insert_rowid.to_le_bytes());
    out.extend_from_slice(&res.applied_log_index.to_le_bytes());
    out.extend_from_slice(&(res.rows_affected_per_stmt.len() as u32).to_le_bytes());
    for &n in &res.rows_affected_per_stmt {
        out.extend_from_slice(&(n as u32).to_le_bytes());
    }
    finalize_f1_frame(out)
}

pub fn encode_f1_json_response(req_seq: u32, json_str: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + json_str.len());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&req_seq.to_le_bytes());
    out.push(STATUS_OK_JSON);
    put_str32(&mut out, json_str);
    finalize_f1_frame(out)
}

pub fn encode_f1_error(req_seq: u32, code: &str, message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + code.len() + message.len());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&req_seq.to_le_bytes());
    out.push(STATUS_ERR);
    put_str16(&mut out, code);
    put_str32(&mut out, message);
    finalize_f1_frame(out)
}

pub fn extract_err_code(err: &str, default_code: &str) -> String {
    let trimmed = err.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    default_code.to_string()
}
