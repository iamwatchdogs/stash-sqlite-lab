use crate::{LIST, Result, search};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    time::{Duration, Instant},
};

pub const APP_ID: i64 = 1_398_030_664;
pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 500;
pub const PROBE_BUSY_TIMEOUT_MS: u64 = 50;
pub const DEFAULT_STMT_CACHE_CAPACITY: usize = 16;
pub const PREPARED_STMT_CACHE_CAPACITY: usize = 64;
pub const MAPPED_CACHE_SIZE_KIB: i64 = -65_536;
pub const MAPPED_MMAP_SIZE_BYTES: i64 = 268_435_456;
pub const ORDINARY_CANARY: &str = "zephyrcanarytoken";

pub const COVERING_INDEX_SQL: &str = "CREATE INDEX IF NOT EXISTS items_live_covering ON items(updated DESC, id ASC, title) WHERE deleted IS NULL";

pub const LIST_SEEK_FIRST: &str =
    "SELECT id,title FROM items WHERE deleted IS NULL ORDER BY updated DESC,id LIMIT 50";

pub const LIST_SEEK_AFTER: &str = "SELECT id,title FROM items WHERE deleted IS NULL AND updated<=?1 AND (updated<?1 OR id>?2) ORDER BY updated DESC,id LIMIT 50";

const CURSOR_AT_OFFSET: &str =
    "SELECT updated,id FROM items WHERE deleted IS NULL ORDER BY updated DESC,id LIMIT 1 OFFSET ?1";

const UPDATE_ITEM: &str =
    "UPDATE items SET body=?1, updated=?2 WHERE id=?3 AND deleted IS NULL AND body<>?1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Baseline,
    Covering,
    Seek,
    Prepared,
    Mapped,
    Metadata,
    Normal,
    Checkpoint,
    Rollback,
    Secure,
    Prefix,
    Bounded,
    Incremental,
}

impl Variant {
    pub const ALL: &[Self] = &[
        Self::Baseline,
        Self::Covering,
        Self::Seek,
        Self::Prepared,
        Self::Mapped,
        Self::Metadata,
        Self::Normal,
        Self::Checkpoint,
        Self::Rollback,
        Self::Secure,
        Self::Prefix,
        Self::Bounded,
        Self::Incremental,
    ];

    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "baseline" => Ok(Self::Baseline),
            "covering" => Ok(Self::Covering),
            "seek" => Ok(Self::Seek),
            "prepared" => Ok(Self::Prepared),
            "mapped" => Ok(Self::Mapped),
            "metadata" => Ok(Self::Metadata),
            "normal" => Ok(Self::Normal),
            "checkpoint" => Ok(Self::Checkpoint),
            "rollback" => Ok(Self::Rollback),
            "secure" => Ok(Self::Secure),
            "prefix" => Ok(Self::Prefix),
            "bounded" => Ok(Self::Bounded),
            "incremental" => Ok(Self::Incremental),
            _ => Err(format!("unknown variant: {name}").into()),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Covering => "covering",
            Self::Seek => "seek",
            Self::Prepared => "prepared",
            Self::Mapped => "mapped",
            Self::Metadata => "metadata",
            Self::Normal => "normal",
            Self::Checkpoint => "checkpoint",
            Self::Rollback => "rollback",
            Self::Secure => "secure",
            Self::Prefix => "prefix",
            Self::Bounded => "bounded",
            Self::Incremental => "incremental",
        }
    }

    pub const fn uses_covering_index(self) -> bool {
        matches!(self, Self::Covering | Self::Seek)
    }

    pub const fn is_wal(self) -> bool {
        !matches!(self, Self::Rollback)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListCursor {
    pub updated: i64,
    pub id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheStamp {
    data_version: i64,
    schema_version: i64,
    total_changes: u64,
}

#[derive(Debug, Default)]
pub struct MetadataCache {
    stamp: Option<CacheStamp>,
    pages: HashMap<i64, Vec<(i64, String)>>,
    pub hits: u64,
    pub misses: u64,
    pub invalidations: u64,
}

impl MetadataCache {
    fn current_stamp(c: &Connection) -> Result<CacheStamp> {
        let data_version: i64 = c.query_one("PRAGMA data_version", [], |r| r.get(0))?;
        let schema_version: i64 = c.query_one("PRAGMA schema_version", [], |r| r.get(0))?;
        Ok(CacheStamp {
            data_version,
            schema_version,
            total_changes: c.total_changes(),
        })
    }

    pub fn invalidate(&mut self) {
        if self.stamp.is_some() || !self.pages.is_empty() {
            self.invalidations += 1;
        }
        self.stamp = None;
        self.pages.clear();
    }

    pub fn list(&mut self, c: &Connection, offset: i64) -> Result<Vec<(i64, String)>> {
        let now = Self::current_stamp(c)?;
        if self.stamp != Some(now) {
            if self.stamp.is_some() {
                self.invalidations += 1;
            }
            self.pages.clear();
            self.stamp = Some(now);
        }
        if let Some(page) = self.pages.get(&offset) {
            self.hits += 1;
            return Ok(page.clone());
        }
        self.misses += 1;
        let rows = list_plain(c, offset)?;
        self.pages.insert(offset, rows.clone());
        Ok(rows)
    }

    pub fn stats_json(&self) -> Value {
        json!({
            "hits": self.hits,
            "misses": self.misses,
            "invalidations": self.invalidations,
            "cached_pages": self.pages.len(),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CheckpointResult {
    pub busy: i64,
    pub log: i64,
    pub checkpointed: i64,
    pub elapsed_us: f64,
}

impl CheckpointResult {
    pub fn to_json(self) -> Value {
        json!({
            "busy": self.busy,
            "log": self.log,
            "checkpointed": self.checkpointed,
            "elapsed_us": self.elapsed_us,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CheckpointTotals {
    pub count: u64,
    pub busy_count: u64,
    pub total_us: f64,
    pub total_checkpointed: i64,
}

impl CheckpointTotals {
    pub fn record(&mut self, res: CheckpointResult) {
        self.count += 1;
        if res.busy != 0 {
            self.busy_count += 1;
        }
        self.total_us += res.elapsed_us;
        if res.checkpointed > 0 {
            self.total_checkpointed += res.checkpointed;
        }
    }

    pub fn to_json(self) -> Value {
        json!({
            "count": self.count,
            "busy_count": self.busy_count,
            "total_us": self.total_us,
            "total_checkpointed": self.total_checkpointed,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MarkerHits {
    pub db_hits: u64,
    pub wal_hits: u64,
    pub shm_hits: u64,
    pub journal_hits: u64,
}

impl MarkerHits {
    pub const fn total(self) -> u64 {
        self.db_hits + self.wal_hits + self.shm_hits + self.journal_hits
    }

    pub fn to_json(self) -> Value {
        json!({
            "db_hits": self.db_hits,
            "wal_hits": self.wal_hits,
            "shm_hits": self.shm_hits,
            "journal_hits": self.journal_hits,
            "total_hits": self.total(),
        })
    }
}

fn validate_and_init_rollback(path: &Path) -> Result<Connection> {
    let mut c = Connection::open(path)?;
    if rusqlite::version_number() < 3051003 {
        return Err("SQLite WAL fix required".into());
    }
    c.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
    let v: i64 = c.query_one("PRAGMA user_version", [], |r| r.get(0))?;
    let app: i64 = c.query_one("PRAGMA application_id", [], |r| r.get(0))?;
    if v > 1
        || (v == 1 && app != APP_ID)
        || (v == 0
            && (app != 0
                || c.query_one("SELECT count(*) FROM sqlite_schema", [], |r| {
                    r.get::<_, i64>(0)
                })? != 0))
    {
        return Err("unsupported database".into());
    }
    c.execute_batch(
        "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;",
    )?;
    if v == 0 {
        let tx = c.transaction()?;
        for sql in [
            include_str!("../sql/schema.sql"),
            include_str!("../sql/search.sql"),
            include_str!("../sql/vault.sql"),
        ] {
            tx.execute_batch(sql)?;
        }
        tx.commit()?;
    }
    Ok(c)
}

pub fn open_variant(path: &Path, variant: Variant) -> Result<Connection> {
    let c = if variant == Variant::Rollback {
        validate_and_init_rollback(path)?
    } else {
        crate::open(path)?
    };
    match variant {
        Variant::Covering | Variant::Seek => {
            apply_schema(&c, variant)?;
        }
        Variant::Prepared => {
            c.set_prepared_statement_cache_capacity(PREPARED_STMT_CACHE_CAPACITY);
        }
        Variant::Mapped => {
            c.execute_batch(&format!(
                "PRAGMA cache_size={MAPPED_CACHE_SIZE_KIB}; PRAGMA mmap_size={MAPPED_MMAP_SIZE_BYTES};"
            ))?;
        }
        Variant::Normal => {
            c.execute_batch("PRAGMA synchronous=NORMAL;")?;
        }
        Variant::Secure => {
            c.execute_batch("PRAGMA secure_delete=ON;")?;
        }
        Variant::Baseline
        | Variant::Metadata
        | Variant::Checkpoint
        | Variant::Rollback
        | Variant::Prefix
        | Variant::Bounded
        | Variant::Incremental => {}
    }
    Ok(c)
}

/// Apply schema additions required by a variant. Call on both main and dest connections.
pub fn apply_schema(c: &Connection, variant: Variant) -> Result<()> {
    if variant.uses_covering_index() {
        c.execute_batch(COVERING_INDEX_SQL)?;
    }
    Ok(())
}

/// Prepare a newly opened destination connection so its schema and settings match `variant`.
pub fn configure_dest(c: &Connection, variant: Variant) -> Result<()> {
    apply_schema(c, variant)?;
    if variant == Variant::Prefix {
        search::configure(c, variant.as_str())?;
    }
    Ok(())
}

pub fn list_plain(c: &Connection, offset: i64) -> Result<Vec<(i64, String)>> {
    Ok(c.prepare(LIST)?
        .query_map([offset], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn list_prepared(c: &Connection, offset: i64) -> Result<Vec<(i64, String)>> {
    Ok(c.prepare_cached(LIST)?
        .query_map([offset], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn cursor_at(c: &Connection, offset: i64) -> Result<Option<ListCursor>> {
    if offset <= 0 {
        return Ok(None);
    }
    let mut stmt = c.prepare(CURSOR_AT_OFFSET)?;
    let mut rows = stmt.query([offset - 1])?;
    if let Some(row) = rows.next()? {
        Ok(Some(ListCursor {
            updated: row.get(0)?,
            id: row.get(1)?,
        }))
    } else {
        Ok(None)
    }
}

pub fn list_seek_after(c: &Connection, cursor: Option<ListCursor>) -> Result<Vec<(i64, String)>> {
    match cursor {
        None => Ok(c
            .prepare(LIST_SEEK_FIRST)?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?),
        Some(cur) => Ok(c
            .prepare(LIST_SEEK_AFTER)?
            .query_map(params![cur.updated, cur.id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?),
    }
}

pub fn list_seek_offset(c: &Connection, offset: i64) -> Result<Vec<(i64, String)>> {
    if offset <= 0 {
        return list_seek_after(c, None);
    }
    match cursor_at(c, offset)? {
        Some(cur) => list_seek_after(c, Some(cur)),
        None => Ok(Vec::new()),
    }
}

pub fn list_for_variant(
    c: &Connection,
    offset: i64,
    variant: Variant,
    cursor: Option<ListCursor>,
    cache: &mut MetadataCache,
) -> Result<Vec<(i64, String)>> {
    match variant {
        Variant::Seek => list_seek_after(c, cursor),
        Variant::Prepared => list_prepared(c, offset),
        Variant::Metadata => cache.list(c, offset),
        _ => list_plain(c, offset),
    }
}

pub fn list_plan(c: &Connection, variant: Variant, has_cursor: bool) -> Result<Vec<String>> {
    if variant == Variant::Seek && has_cursor {
        Ok(c.prepare(&format!("EXPLAIN QUERY PLAN {LIST_SEEK_AFTER}"))?
            .query_map(params![0_i64, 0_i64], |r| r.get::<_, String>(3))?
            .collect::<rusqlite::Result<_>>()?)
    } else if variant == Variant::Seek {
        Ok(c.prepare(&format!("EXPLAIN QUERY PLAN {LIST_SEEK_FIRST}"))?
            .query_map([], |r| r.get::<_, String>(3))?
            .collect::<rusqlite::Result<_>>()?)
    } else {
        Ok(c.prepare(&format!("EXPLAIN QUERY PLAN {LIST}"))?
            .query_map([0], |r| r.get::<_, String>(3))?
            .collect::<rusqlite::Result<_>>()?)
    }
}

pub fn open_body(c: &Connection, id: i64, variant: Variant) -> Result<String> {
    if variant == Variant::Prepared {
        let mut stmt = c.prepare_cached("SELECT body FROM items WHERE id=?1")?;
        Ok(stmt.query_row([id], |r| r.get(0))?)
    } else {
        Ok(c.query_one("SELECT body FROM items WHERE id=?1", [id], |r| r.get(0))?)
    }
}

pub fn save_variant(
    c: &mut Connection,
    id: i64,
    body: &str,
    now: i64,
    variant: Variant,
    checkpoints: &mut CheckpointTotals,
) -> Result<usize> {
    let changed = if variant == Variant::Prepared {
        let tx = c.transaction()?;
        let changed = {
            let mut stmt = tx.prepare_cached(UPDATE_ITEM)?;
            stmt.execute(params![body, now, id])?
        };
        if changed > 0 {
            search::index(&tx, id)?;
        }
        tx.commit()?;
        changed
    } else {
        crate::save(c, id, body, now)?
    };
    if variant == Variant::Checkpoint {
        let res = wal_checkpoint_truncate(c)?;
        checkpoints.record(res);
    }
    Ok(changed)
}

pub fn find_variant(c: &Connection, q: &str, variant: Variant) -> Result<Vec<i64>> {
    if variant == Variant::Bounded {
        search::bounded(c, q)
    } else {
        search::find(c, q)
    }
}

pub fn backup_variant(c: &Connection, path: &Path, variant: Variant) -> Result<()> {
    if variant == Variant::Incremental {
        crate::transfer::incremental(c, path)
    } else {
        crate::transfer::backup(c, path)
    }
}

pub fn wal_checkpoint_truncate(c: &Connection) -> Result<CheckpointResult> {
    let start = Instant::now();
    let (busy, log, checkpointed): (i64, i64, i64) =
        c.query_one("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    Ok(CheckpointResult {
        busy,
        log,
        checkpointed,
        elapsed_us: start.elapsed().as_secs_f64() * 1e6,
    })
}

pub fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |m| m.len())
}

pub fn sidecar_path(db_path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

pub fn read_settings(c: &Connection, variant: Variant) -> Result<Value> {
    let journal_mode: String = c.query_one("PRAGMA journal_mode", [], |r| r.get(0))?;
    let synchronous: i64 = c.query_one("PRAGMA synchronous", [], |r| r.get(0))?;
    let synchronous_name = match synchronous {
        0 => "OFF",
        1 => "NORMAL",
        2 => "FULL",
        3 => "EXTRA",
        _ => "UNKNOWN",
    };
    let secure_delete: i64 = c.query_one("PRAGMA secure_delete", [], |r| r.get(0))?;
    let cache_size: i64 = c.query_one("PRAGMA cache_size", [], |r| r.get(0))?;
    let mmap_size: i64 = c.query_one("PRAGMA mmap_size", [], |r| r.get(0))?;
    let page_size: i64 = c.query_one("PRAGMA page_size", [], |r| r.get(0))?;
    let wal_autocheckpoint: i64 = c.query_one("PRAGMA wal_autocheckpoint", [], |r| r.get(0))?;
    let foreign_keys: i64 = c.query_one("PRAGMA foreign_keys", [], |r| r.get(0))?;
    let trusted_schema: i64 = c.query_one("PRAGMA trusted_schema", [], |r| r.get(0))?;
    let user_version: i64 = c.query_one("PRAGMA user_version", [], |r| r.get(0))?;
    let application_id: i64 = c.query_one("PRAGMA application_id", [], |r| r.get(0))?;
    let covering_index: bool = c.query_one(
        "SELECT count(*) > 0 FROM sqlite_schema WHERE type='index' AND name='items_live_covering'",
        [],
        |r| r.get(0),
    )?;
    let terms_sql: String = c.query_one(
        "SELECT sql FROM sqlite_schema WHERE name='terms'",
        [],
        |r| r.get(0),
    )?;
    let stmt_cache_capacity = if variant == Variant::Prepared {
        PREPARED_STMT_CACHE_CAPACITY
    } else {
        DEFAULT_STMT_CACHE_CAPACITY
    };
    Ok(json!({
        "journal_mode": journal_mode,
        "synchronous": synchronous,
        "synchronous_name": synchronous_name,
        "secure_delete": secure_delete,
        "cache_size": cache_size,
        "mmap_size": mmap_size,
        "page_size": page_size,
        "wal_autocheckpoint": wal_autocheckpoint,
        "foreign_keys": foreign_keys,
        "trusted_schema": trusted_schema,
        "user_version": user_version,
        "application_id": application_id,
        "covering_index": covering_index,
        "prepared_cache_capacity": stmt_cache_capacity,
        "metadata_cache": variant == Variant::Metadata,
        "terms_sql": terms_sql,
    }))
}

fn count_marker_in_file(path: &Path, marker: &[u8]) -> u64 {
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    if marker.is_empty() || bytes.len() < marker.len() {
        return 0;
    }
    u64::try_from(bytes.windows(marker.len()).filter(|w| *w == marker).count()).unwrap_or(0)
}

pub fn scan_marker_files(db_path: &Path, marker: &str) -> MarkerHits {
    let needle = marker.as_bytes();
    MarkerHits {
        db_hits: count_marker_in_file(db_path, needle),
        wal_hits: count_marker_in_file(&sidecar_path(db_path, "-wal"), needle),
        shm_hits: count_marker_in_file(&sidecar_path(db_path, "-shm"), needle),
        journal_hits: count_marker_in_file(&sidecar_path(db_path, "-journal"), needle),
    }
}

pub fn probe_busy_checkpoint(
    c: &mut Connection,
    db_path: &Path,
    variant: Variant,
    n: i64,
    now: i64,
) -> Result<Value> {
    let journal_mode: String = c.query_one("PRAGMA journal_mode", [], |r| r.get(0))?;
    if n > 0 {
        let _ = crate::save(c, 1, "busy checkpoint prewrite", now)?;
    }

    let reader = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    reader.busy_timeout(Duration::from_millis(PROBE_BUSY_TIMEOUT_MS))?;
    reader.execute_batch("BEGIN")?;
    let _pinned: Option<i64> = reader
        .prepare("SELECT id FROM items LIMIT 1")?
        .query_map([], |r| r.get(0))?
        .next()
        .transpose()?;

    c.busy_timeout(Duration::from_millis(PROBE_BUSY_TIMEOUT_MS))?;
    let write_start = Instant::now();
    let write_res = if n > 0 {
        crate::save(c, 1, "busy checkpoint concurrent write", now + 1)
    } else {
        c.execute(
            "INSERT INTO items(id,kind,title,tags,description,language,body,created,updated,uses,pinned,deleted)
             VALUES(999999,'note','probe','p','fixture','','probe',?1,?1,0,0,NULL)",
            [now + 1],
        )
        .map_err(Into::into)
    };
    let writer_while_reader_us = write_start.elapsed().as_secs_f64() * 1e6;
    let writer_while_reader_ok = write_res.is_ok();
    let writer_while_reader_error = write_res.err().map(|e| e.to_string());
    if n == 0 && writer_while_reader_ok {
        let _ = c.execute("DELETE FROM items WHERE id=999999", []);
    }

    let wal_bytes_during = file_len(&sidecar_path(db_path, "-wal"));
    let busy_cp = wal_checkpoint_truncate(c)?;

    reader.execute_batch("ROLLBACK")?;
    drop(reader);

    let after_cp = wal_checkpoint_truncate(c)?;
    let wal_bytes_after_release = file_len(&sidecar_path(db_path, "-wal"));
    c.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;

    Ok(json!({
        "journal_mode": journal_mode,
        "variant": variant.as_str(),
        "writer_while_reader_ok": writer_while_reader_ok,
        "writer_while_reader_us": writer_while_reader_us,
        "writer_while_reader_error": writer_while_reader_error,
        "checkpoint_busy_us": busy_cp.elapsed_us,
        "checkpoint_busy": busy_cp.busy,
        "checkpoint_log": busy_cp.log,
        "checkpoint_checkpointed": busy_cp.checkpointed,
        "after_release_us": after_cp.elapsed_us,
        "after_release_busy": after_cp.busy,
        "after_release_log": after_cp.log,
        "after_release_checkpointed": after_cp.checkpointed,
        "wal_bytes_during": wal_bytes_during,
        "wal_bytes_after_release": wal_bytes_after_release,
    }))
}

pub fn probe_deleted_ordinary_canary(
    c: &mut Connection,
    db_path: &Path,
    variant: Variant,
    canary_id: i64,
    now: i64,
) -> Result<Value> {
    let body = format!("ordinary canary record {ORDINARY_CANARY}");

    let insert_start = Instant::now();
    {
        let tx = c.transaction()?;
        tx.execute(
            "INSERT INTO items(id,kind,title,tags,description,language,body,created,updated,uses,pinned,deleted)
             VALUES(?1,'note','Canary note','canary','fixture','',?2,?3,?3,0,0,NULL)",
            params![canary_id, body, now],
        )?;
        search::index(&tx, canary_id)?;
        tx.commit()?;
    }
    let insert_us = insert_start.elapsed().as_secs_f64() * 1e6;

    let present_logical_before = find_variant(c, ORDINARY_CANARY, variant)?.contains(&canary_id);
    if !present_logical_before {
        return Err("ordinary canary missing before delete".into());
    }
    let before_delete = scan_marker_files(db_path, ORDINARY_CANARY);

    let delete_start = Instant::now();
    {
        let tx = c.transaction()?;
        tx.execute("DELETE FROM items WHERE id=?1", [canary_id])?;
        search::index(&tx, canary_id)?;
        tx.commit()?;
    }
    let delete_us = delete_start.elapsed().as_secs_f64() * 1e6;

    let present_logical_after = find_variant(c, ORDINARY_CANARY, variant)?.contains(&canary_id);
    if present_logical_after {
        return Err("deleted ordinary canary still searchable".into());
    }
    let after_delete = scan_marker_files(db_path, ORDINARY_CANARY);

    let cp = if variant.is_wal() {
        wal_checkpoint_truncate(c)?
    } else {
        CheckpointResult::default()
    };
    let after_checkpoint = scan_marker_files(db_path, ORDINARY_CANARY);

    let opt_start = Instant::now();
    c.execute("INSERT INTO terms(terms) VALUES('optimize')", [])?;
    if variant.is_wal() {
        let _ = wal_checkpoint_truncate(c)?;
    }
    let optimize_us = opt_start.elapsed().as_secs_f64() * 1e6;
    let after_fts_optimize = scan_marker_files(db_path, ORDINARY_CANARY);

    let vac_start = Instant::now();
    c.execute_batch("VACUUM")?;
    if variant.is_wal() {
        let _ = wal_checkpoint_truncate(c)?;
    }
    let vacuum_us = vac_start.elapsed().as_secs_f64() * 1e6;
    let after_vacuum = scan_marker_files(db_path, ORDINARY_CANARY);

    crate::integrity(c)?;
    let secret_residue_ok = db_path.parent().map_or(Ok(()), crate::residue).is_ok();

    Ok(json!({
        "canary": ORDINARY_CANARY,
        "canary_id": canary_id,
        "insert_us": insert_us,
        "present_logical_before": present_logical_before,
        "before_delete": before_delete.to_json(),
        "delete_us": delete_us,
        "present_logical_after": present_logical_after,
        "after_delete": after_delete.to_json(),
        "checkpoint_us": cp.elapsed_us,
        "checkpoint_busy": cp.busy,
        "after_checkpoint": after_checkpoint.to_json(),
        "optimize_us": optimize_us,
        "after_fts_optimize": after_fts_optimize.to_json(),
        "vacuum_us": vacuum_us,
        "after_vacuum": after_vacuum.to_json(),
        "secret_residue_ok": secret_residue_ok,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NOW, integrity, residue, save, search, seed, transfer, vault};

    const PIN: &str = "0042";
    const TEST_N: i64 = 160;

    fn setup_seeded(path: &Path, variant: Variant) -> Result<(Connection, vault::Vault)> {
        let mut v = vault::Vault::default();
        let mut c = open_variant(path, variant)?;
        if variant == Variant::Prefix {
            search::configure(&c, variant.as_str())?;
        }
        v.setup(&c, PIN)?;
        seed(&mut c, TEST_N, &mut v)?;
        Ok((c, v))
    }

    #[test]
    fn parse_exact_variant_names() -> Result<()> {
        let expected = [
            "baseline",
            "covering",
            "seek",
            "prepared",
            "mapped",
            "metadata",
            "normal",
            "checkpoint",
            "rollback",
            "secure",
            "prefix",
            "bounded",
            "incremental",
        ];
        assert_eq!(Variant::ALL.len(), expected.len());
        for (variant, name) in Variant::ALL.iter().zip(expected.iter()) {
            assert_eq!(variant.as_str(), *name);
            assert_eq!(Variant::parse(name)?, *variant);
        }
        assert!(Variant::parse("unknown").is_err());
        Ok(())
    }

    #[test]
    fn h1_covering_and_seek_match_baseline_and_avoid_sort() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base_path = dir.path().join("base.db");
        let cov_path = dir.path().join("cov.db");
        let seek_path = dir.path().join("seek.db");

        let (base, _) = setup_seeded(&base_path, Variant::Baseline)?;
        let (cov, _) = setup_seeded(&cov_path, Variant::Covering)?;
        let (seek, _) = setup_seeded(&seek_path, Variant::Seek)?;

        let base_plan = list_plan(&base, Variant::Baseline, false)?;
        let cov_plan = list_plan(&cov, Variant::Covering, false)?;
        let seek_plan_first = list_plan(&seek, Variant::Seek, false)?;
        let seek_plan_after = list_plan(&seek, Variant::Seek, true)?;

        assert!(base_plan.iter().any(|s| s.contains("TEMP B-TREE")));
        assert!(cov_plan.iter().any(|s| s.contains("COVERING INDEX")));
        assert!(!cov_plan.iter().any(|s| s.contains("TEMP B-TREE")));
        assert!(seek_plan_first.iter().any(|s| s.contains("COVERING INDEX")));
        assert!(!seek_plan_first.iter().any(|s| s.contains("TEMP B-TREE")));
        assert!(seek_plan_after.iter().any(|s| s.contains("COVERING INDEX")));
        assert!(!seek_plan_after.iter().any(|s| s.contains("TEMP B-TREE")));

        // Compare identical output across start, tied mid-pages, end, and past-end offsets.
        for offset in [0_i64, 1, 2, 3, 25, TEST_N / 2, TEST_N - 5, TEST_N * 2] {
            let b = list_plain(&base, offset)?;
            assert_eq!(
                list_plain(&cov, offset)?,
                b,
                "covering mismatch at {offset}"
            );
            assert_eq!(
                list_seek_offset(&seek, offset)?,
                b,
                "seek mismatch at {offset}"
            );
        }

        // Snapshot restore parity with schema change applied to dest.
        let snap = dir.path().join("seek.snap");
        transfer::backup(&seek, &snap)?;
        let mut dest = open_variant(&dir.path().join("dest.db"), Variant::Seek)?;
        configure_dest(&dest, Variant::Seek)?;
        transfer::restore(&snap, &mut dest)?;
        integrity(&dest)?;
        assert_eq!(
            list_seek_offset(&dest, TEST_N / 2)?,
            list_plain(&base, TEST_N / 2)?
        );
        residue(dir.path())?;
        Ok(())
    }

    #[test]
    fn h3_prepared_mapped_and_metadata_match_and_invalidate() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base_path = dir.path().join("base.db");
        let prep_path = dir.path().join("prep.db");
        let map_path = dir.path().join("map.db");
        let meta_path = dir.path().join("meta.db");

        let (base, _) = setup_seeded(&base_path, Variant::Baseline)?;
        let (prep, _) = setup_seeded(&prep_path, Variant::Prepared)?;
        let (map, _) = setup_seeded(&map_path, Variant::Mapped)?;
        let (mut meta, _) = setup_seeded(&meta_path, Variant::Metadata)?;

        assert_eq!(
            list_prepared(&prep, TEST_N / 2)?,
            list_plain(&base, TEST_N / 2)?
        );
        assert_eq!(
            list_prepared(&prep, TEST_N / 2)?,
            list_plain(&base, TEST_N / 2)?
        );
        assert_eq!(
            open_body(&prep, 1, Variant::Prepared)?,
            open_body(&base, 1, Variant::Baseline)?
        );

        let map_settings = read_settings(&map, Variant::Mapped)?;
        assert_eq!(map_settings["cache_size"], json!(MAPPED_CACHE_SIZE_KIB));
        assert_eq!(map_settings["mmap_size"], json!(MAPPED_MMAP_SIZE_BYTES));
        assert_eq!(
            list_plain(&map, TEST_N / 2)?,
            list_plain(&base, TEST_N / 2)?
        );

        // Metadata cache hit + invalidation checks.
        let mut cache = MetadataCache::default();
        let p0 = cache.list(&meta, 0)?;
        assert_eq!(p0, list_plain(&base, 0)?);
        assert_eq!(cache.misses, 1);
        assert_eq!(cache.hits, 0);

        // Repeated read hits cache.
        assert_eq!(cache.list(&meta, 0)?, p0);
        assert_eq!(cache.hits, 1);

        // Same-connection write invalidates cache coherently.
        assert_eq!(save(&mut meta, 1, "metadata updated", NOW + 10)?, 1);
        let p0_after_save = cache.list(&meta, 0)?;
        assert_eq!(p0_after_save, list_plain(&meta, 0)?);
        assert_eq!(p0_after_save[0].0, 1);
        assert!(cache.invalidations >= 1);

        // External connection write invalidates cache via data_version.
        let other = open_variant(&meta_path, Variant::Metadata)?;
        other.execute("UPDATE items SET title='External Title' WHERE id=1", [])?;
        drop(other);
        let p0_after_ext = cache.list(&meta, 0)?;
        assert_eq!(p0_after_ext[0].1, "External Title");
        assert_eq!(p0_after_ext, list_plain(&meta, 0)?);

        // Restore with explicit invalidation never serves stale data.
        let snap = dir.path().join("meta.snap");
        transfer::backup(&meta, &snap)?;
        let _ = save(&mut meta, 1, "post snapshot", NOW + 20)?;
        other_update_title(&meta_path, "Temporary Title")?;
        let _ = cache.list(&meta, 0)?;
        let mut dest = open_variant(&dir.path().join("meta_dest.db"), Variant::Metadata)?;
        transfer::restore(&snap, &mut dest)?;
        let mut dest_cache = MetadataCache::default();
        assert_eq!(dest_cache.list(&dest, 0)?, list_plain(&dest, 0)?);
        cache.invalidate();
        assert_eq!(cache.list(&meta, 0)?, list_plain(&meta, 0)?);

        integrity(&meta)?;
        integrity(&dest)?;
        residue(dir.path())?;
        Ok(())
    }

    fn other_update_title(path: &Path, title: &str) -> Result<()> {
        let other = open_variant(path, Variant::Metadata)?;
        other.execute("UPDATE items SET title=?1 WHERE id=1", [title])?;
        Ok(())
    }

    #[test]
    fn h4_modes_settings_busy_checkpoint_and_canary_differential() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base_path = dir.path().join("base.db");
        let norm_path = dir.path().join("normal.db");
        let cp_path = dir.path().join("checkpoint.db");
        let rb_path = dir.path().join("rollback.db");
        let sec_path = dir.path().join("secure.db");

        let (base, _) = setup_seeded(&base_path, Variant::Baseline)?;
        let (norm, _) = setup_seeded(&norm_path, Variant::Normal)?;
        let (mut cp, _) = setup_seeded(&cp_path, Variant::Checkpoint)?;
        let (mut rb, _) = setup_seeded(&rb_path, Variant::Rollback)?;
        let (mut sec, _) = setup_seeded(&sec_path, Variant::Secure)?;

        let expected = list_plain(&base, TEST_N / 2)?;
        assert_eq!(list_plain(&norm, TEST_N / 2)?, expected);
        assert_eq!(list_plain(&cp, TEST_N / 2)?, expected);
        assert_eq!(list_plain(&rb, TEST_N / 2)?, expected);
        assert_eq!(list_plain(&sec, TEST_N / 2)?, expected);

        assert_eq!(
            read_settings(&norm, Variant::Normal)?["synchronous_name"],
            "NORMAL"
        );
        assert_eq!(
            read_settings(&rb, Variant::Rollback)?["journal_mode"],
            "delete"
        );
        assert_eq!(
            read_settings(&rb, Variant::Rollback)?["synchronous_name"],
            "FULL"
        );
        assert_eq!(read_settings(&sec, Variant::Secure)?["secure_delete"], 1);

        // Rollback mode never creates WAL or SHM sidecars.
        assert!(!sidecar_path(&rb_path, "-wal").exists());
        assert!(!sidecar_path(&rb_path, "-shm").exists());

        // Rollback rejects newer user_version / foreign DBs too.
        let future_path = dir.path().join("future_rb.db");
        {
            let f = open_variant(&future_path, Variant::Rollback)?;
            f.execute_batch("PRAGMA user_version = 2")?;
        }
        assert!(open_variant(&future_path, Variant::Rollback).is_err());

        // Checkpoint variant truncates WAL on save.
        let mut totals = CheckpointTotals::default();
        assert_eq!(
            save_variant(
                &mut cp,
                1,
                "checkpointed body",
                NOW + 10,
                Variant::Checkpoint,
                &mut totals
            )?,
            1
        );
        assert_eq!(totals.count, 1);
        assert_eq!(file_len(&sidecar_path(&cp_path, "-wal")), 0);

        // Busy checkpoint probe: WAL allows overlapping writer and reports busy checkpoint.
        let cp_probe =
            probe_busy_checkpoint(&mut cp, &cp_path, Variant::Checkpoint, TEST_N, NOW + 20)?;
        assert_eq!(cp_probe["writer_while_reader_ok"], true);
        assert_eq!(cp_probe["checkpoint_busy"], 1);
        assert_eq!(cp_probe["after_release_busy"], 0);

        // Rollback blocks overlapping writer while reader holds snapshot.
        let rb_probe =
            probe_busy_checkpoint(&mut rb, &rb_path, Variant::Rollback, TEST_N, NOW + 20)?;
        assert_eq!(rb_probe["writer_while_reader_ok"], false);

        // Deleted ordinary canary differential removes logical hits everywhere and runs cleanly.
        let sec_canary = probe_deleted_ordinary_canary(
            &mut sec,
            &sec_path,
            Variant::Secure,
            TEST_N + 1,
            NOW + 30,
        )?;
        assert_eq!(sec_canary["present_logical_before"], true);
        assert_eq!(sec_canary["present_logical_after"], false);
        assert_eq!(sec_canary["secret_residue_ok"], true);
        assert_eq!(sec_canary["after_vacuum"]["total_hits"], 0);

        let rb_canary = probe_deleted_ordinary_canary(
            &mut rb,
            &rb_path,
            Variant::Rollback,
            TEST_N + 1,
            NOW + 30,
        )?;
        assert_eq!(rb_canary["present_logical_before"], true);
        assert_eq!(rb_canary["present_logical_after"], false);
        assert_eq!(rb_canary["secret_residue_ok"], true);

        integrity(&cp)?;
        integrity(&rb)?;
        integrity(&sec)?;
        residue(dir.path())?;
        Ok(())
    }
}
