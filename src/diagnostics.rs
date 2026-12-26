use crate::{
    LIST, NOW, PAGE, PURGE_DELETE_ITEMS, PURGE_DELETE_SECRETS, PURGE_SELECT_ITEMS, Result,
    SAVE_UPDATE, integrity, purge, residue, search, seed,
    variants::{self, Variant},
    vault,
};
use rusqlite::{
    Connection, Params, StatementStatus, params,
    trace::{TraceEvent, TraceEventCodes},
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};
use tempfile::NamedTempFile;

pub const DIAGNOSTICS_SCHEMA_VERSION: u32 = 1;
pub const MAX_TRACE_EVENTS: usize = 128;
const MAX_OTHER_EVENTS_PER_PHASE: usize = 4;

// Exact mirrors of the read-only templates in `src/search.rs`.
const SEARCH_MATCHES_TEMPLATE: &str = "SELECT i.id,i.updated,terms.heading FROM terms JOIN items i ON i.id=terms.rowid WHERE terms MATCH ?1 AND i.deleted IS NULL";
const SEARCH_RECENT_TEMPLATE: &str =
    "SELECT id FROM items WHERE deleted IS NULL ORDER BY updated DESC,id LIMIT ?1";
const SEARCH_INDEX_SELECT_TEMPLATE: &str = "SELECT title || ' ' || tags, description || ' ' || language || ' ' || body FROM items WHERE id=?1";
const SEARCH_INDEX_DELETE_TEMPLATE: &str = "DELETE FROM terms WHERE rowid=?1";
const SEARCH_INDEX_INSERT_TEMPLATE: &str =
    "INSERT INTO terms(rowid,heading,detail) VALUES(?1,?2,?3)";

const DIAGNOSTIC_PIN: &str = "0042";
const DIAGNOSTIC_BODY: &str = "diagnostic draft";

#[derive(Debug, Default)]
struct OpAggregate {
    count: u64,
    total_us: f64,
    max_us: f64,
    total_vm_steps: i64,
    total_fullscan_steps: i64,
    total_sorts: i64,
}

impl OpAggregate {
    fn record(&mut self, duration_us: f64, vm_step: i32, fullscan_step: i32, sort: i32) {
        self.count += 1;
        self.total_us += duration_us;
        if duration_us > self.max_us {
            self.max_us = duration_us;
        }
        self.total_vm_steps += i64::from(vm_step);
        self.total_fullscan_steps += i64::from(fullscan_step);
        self.total_sorts += i64::from(sort);
    }

    fn to_json(&self) -> Value {
        json!({
            "count": self.count,
            "total_us": self.total_us,
            "max_us": self.max_us,
            "total_vm_steps": self.total_vm_steps,
            "total_fullscan_steps": self.total_fullscan_steps,
            "total_sorts": self.total_sorts,
        })
    }
}

#[derive(Debug, Default)]
struct TraceTotals {
    total_events: usize,
    truncated: bool,
    total_profile_us: f64,
    total_vm_steps: i64,
    total_fullscan_steps: i64,
    total_sorts: i64,
    total_auto_indexes: i64,
    total_reprepares: i64,
    total_filter_hits: i64,
    total_filter_misses: i64,
    max_stmt_mem_bytes: i64,
    by_op: BTreeMap<&'static str, OpAggregate>,
}

#[derive(Debug, Serialize)]
struct TraceEventRecord<'a> {
    seq: usize,
    phase: &'static str,
    op: &'static str,
    sql_template: &'a str,
    duration_ns: u64,
    duration_us: f64,
    vm_step: i32,
    fullscan_step: i32,
    sort: i32,
    auto_index: i32,
    reprepare: i32,
    run_count: i32,
    filter_hit: i32,
    filter_miss: i32,
    mem_used_bytes: i32,
}

#[derive(Debug)]
struct TraceJsonlSink {
    writer: Option<BufWriter<NamedTempFile>>,
    relative_path: String,
    events_written: usize,
    error: Option<String>,
}

impl TraceJsonlSink {
    fn create(results_dir: &Path, variant: Variant, n: i64) -> Result<Self> {
        let traces_dir = results_dir.join("traces");
        fs::create_dir_all(&traces_dir)?;
        let prefix = format!("{}-n{n}-", variant.as_str());
        let temp = tempfile::Builder::new()
            .prefix(&prefix)
            .suffix(".jsonl")
            .tempfile_in(&traces_dir)?;
        let file_name = temp
            .path()
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or("diagnostic trace filename is not valid UTF-8")?;
        let relative_path = format!("traces/{file_name}");
        Ok(Self {
            writer: Some(BufWriter::new(temp)),
            relative_path,
            events_written: 0,
            error: None,
        })
    }

    fn write_event(&mut self, record: &TraceEventRecord<'_>) {
        if self.error.is_some() {
            return;
        }
        let Some(writer) = self.writer.as_mut() else {
            self.error = Some("diagnostic trace writer already finalized".to_owned());
            return;
        };
        let result = (|| -> std::result::Result<(), String> {
            serde_json::to_writer(&mut *writer, record).map_err(|e| e.to_string())?;
            writer.write_all(b"\n").map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.events_written += 1;
            }
            Err(err) => {
                self.error = Some(format!("failed writing diagnostic trace JSONL: {err}"));
            }
        }
    }

    fn abort(&mut self) {
        let _ = self.writer.take();
    }

    fn finish(&mut self, expected_events: usize) -> Result<(String, usize)> {
        if let Some(err) = self.error.take() {
            self.abort();
            return Err(err.into());
        }
        if self.events_written != expected_events {
            self.abort();
            return Err(format!(
                "diagnostic trace JSONL event count mismatch: wrote {}, expected {expected_events}",
                self.events_written
            )
            .into());
        }
        let mut writer = self
            .writer
            .take()
            .ok_or("diagnostic trace writer already finalized")?;
        writer.flush()?;
        let temp = writer
            .into_inner()
            .map_err(|e| format!("failed flushing diagnostic trace JSONL: {}", e.error()))?;
        let (file, _path) = temp
            .keep()
            .map_err(|e| format!("failed persisting diagnostic trace JSONL: {}", e.error))?;
        drop(file);
        Ok((self.relative_path.clone(), self.events_written))
    }
}

#[derive(Debug)]
struct TraceCollector {
    current_phase: &'static str,
    max_events: usize,
    totals: TraceTotals,
    phase_events: usize,
    phase_other_captured: usize,
    phase_profile_us: f64,
    events: Vec<Value>,
    stream: Option<TraceJsonlSink>,
    capture_error: Option<String>,
}

impl TraceCollector {
    fn new(max_events: usize, stream: Option<TraceJsonlSink>) -> Self {
        Self {
            current_phase: "idle",
            max_events,
            totals: TraceTotals::default(),
            phase_events: 0,
            phase_other_captured: 0,
            phase_profile_us: 0.0,
            events: Vec::new(),
            stream,
            capture_error: None,
        }
    }

    fn abort_stream(&mut self) {
        if let Some(stream) = self.stream.as_mut() {
            stream.abort();
        }
    }

    fn finish_stream(&mut self) -> Result<Option<(String, usize)>> {
        let Some(stream) = self.stream.as_mut() else {
            return Ok(None);
        };
        Ok(Some(stream.finish(self.totals.total_events)?))
    }

    fn begin_phase(&mut self, phase: &'static str) {
        self.current_phase = phase;
        self.phase_events = 0;
        self.phase_other_captured = 0;
        self.phase_profile_us = 0.0;
    }

    fn end_phase(&mut self) -> (usize, f64) {
        let out = (self.phase_events, self.phase_profile_us);
        self.current_phase = "idle";
        self.phase_events = 0;
        self.phase_other_captured = 0;
        self.phase_profile_us = 0.0;
        out
    }

    fn record_profile(&mut self, event: TraceEvent<'_>) {
        let TraceEvent::Profile(stmt, duration) = event else {
            return;
        };
        let sql_template = redact_sql_literals(&stmt.sql());
        let op = classify_op(&sql_template);
        let duration_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let duration_us = duration.as_secs_f64() * 1e6;

        let vm_step = stmt.get_status(StatementStatus::VmStep);
        let fullscan_step = stmt.get_status(StatementStatus::FullscanStep);
        let sort = stmt.get_status(StatementStatus::Sort);
        let auto_index = stmt.get_status(StatementStatus::AutoIndex);
        let reprepare = stmt.get_status(StatementStatus::RePrepare);
        let run_count = stmt.get_status(StatementStatus::Run);
        let filter_hit = stmt.get_status(StatementStatus::FilterHit);
        let filter_miss = stmt.get_status(StatementStatus::FilterMiss);
        let mem_used_bytes = stmt.get_status(StatementStatus::MemUsed);

        let seq = self.totals.total_events;
        self.totals.total_events += 1;
        self.totals.total_profile_us += duration_us;
        self.totals.total_vm_steps += i64::from(vm_step);
        self.totals.total_fullscan_steps += i64::from(fullscan_step);
        self.totals.total_sorts += i64::from(sort);
        self.totals.total_auto_indexes += i64::from(auto_index);
        self.totals.total_reprepares += i64::from(reprepare);
        self.totals.total_filter_hits += i64::from(filter_hit);
        self.totals.total_filter_misses += i64::from(filter_miss);
        let mem_i64 = i64::from(mem_used_bytes);
        if mem_i64 > self.totals.max_stmt_mem_bytes {
            self.totals.max_stmt_mem_bytes = mem_i64;
        }
        self.totals
            .by_op
            .entry(op)
            .or_default()
            .record(duration_us, vm_step, fullscan_step, sort);

        self.phase_events += 1;
        self.phase_profile_us += duration_us;

        let should_stream = self.stream.is_some();
        let can_capture_op =
            op != "other" || self.phase_other_captured < MAX_OTHER_EVENTS_PER_PHASE;
        let should_capture = self.events.len() < self.max_events && can_capture_op;

        if should_stream || should_capture {
            let record = TraceEventRecord {
                seq,
                phase: self.current_phase,
                op,
                sql_template: &sql_template,
                duration_ns,
                duration_us,
                vm_step,
                fullscan_step,
                sort,
                auto_index,
                reprepare,
                run_count,
                filter_hit,
                filter_miss,
                mem_used_bytes,
            };
            if let Some(stream) = self.stream.as_mut() {
                stream.write_event(&record);
            }
            if should_capture {
                match serde_json::to_value(&record) {
                    Ok(value) => {
                        if op == "other" {
                            self.phase_other_captured += 1;
                        }
                        self.events.push(value);
                    }
                    Err(err) => {
                        if self.capture_error.is_none() {
                            self.capture_error =
                                Some(format!("failed serializing trace excerpt event: {err}"));
                        }
                    }
                }
            } else {
                self.totals.truncated = true;
            }
        } else {
            self.totals.truncated = true;
        }
    }

    fn summary_json(&self) -> Value {
        let mut by_op = Map::new();
        for (op, agg) in &self.totals.by_op {
            by_op.insert((*op).to_owned(), agg.to_json());
        }
        json!({
            "total_profile_us": self.totals.total_profile_us,
            "total_vm_steps": self.totals.total_vm_steps,
            "total_fullscan_steps": self.totals.total_fullscan_steps,
            "total_sorts": self.totals.total_sorts,
            "total_auto_indexes": self.totals.total_auto_indexes,
            "total_reprepares": self.totals.total_reprepares,
            "total_filter_hits": self.totals.total_filter_hits,
            "total_filter_misses": self.totals.total_filter_misses,
            "max_stmt_mem_bytes": self.totals.max_stmt_mem_bytes,
            "by_op": by_op,
        })
    }
}

/// Normalize whitespace and replace single-quoted SQL string literals with `'?'`.
///
/// Bound parameter values are never present in `StmtRef::sql()`; redacting single-quoted
/// literals provides defense in depth against accidental literal leakage.
pub fn redact_sql_literals(sql: &str) -> String {
    let mut redacted = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            redacted.push_str("'?'");
            while let Some(inner) = chars.next() {
                if inner == '\'' {
                    if chars.peek() == Some(&'\'') {
                        let _ = chars.next();
                    } else {
                        break;
                    }
                }
            }
        } else {
            redacted.push(ch);
        }
    }
    redacted.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Map a redacted SQL statement template to a stable operation label.
pub fn classify_op(sql_template: &str) -> &'static str {
    let upper = sql_template.to_ascii_uppercase();
    if sql_template == LIST {
        "list"
    } else if sql_template == variants::LIST_SEEK_FIRST {
        "list_seek_first"
    } else if sql_template == variants::LIST_SEEK_AFTER {
        "list_seek_after"
    } else if sql_template == variants::CURSOR_AT_OFFSET {
        "cursor_at_offset"
    } else if sql_template == variants::OPEN_BODY {
        "open_body"
    } else if sql_template == SAVE_UPDATE {
        "save_update"
    } else if sql_template == PURGE_SELECT_ITEMS {
        "purge_select_items"
    } else if sql_template == PURGE_DELETE_ITEMS {
        "purge_delete_items"
    } else if sql_template == PURGE_DELETE_SECRETS {
        "purge_delete_secrets"
    } else if upper.contains("FROM TERMS") && upper.contains("MATCH") {
        "search_fts"
    } else if sql_template == SEARCH_RECENT_TEMPLATE {
        "search_recent"
    } else if upper.starts_with("SELECT TITLE ||") && upper.contains("FROM ITEMS WHERE ID=") {
        "search_index_select"
    } else if upper.starts_with("DELETE FROM TERMS WHERE ROWID=") {
        "search_index_delete"
    } else if upper.starts_with("INSERT INTO TERMS(") {
        "search_index_insert"
    } else if upper.starts_with("PRAGMA WAL_CHECKPOINT") {
        "wal_checkpoint"
    } else if upper.starts_with("PRAGMA ") {
        "pragma"
    } else if upper.starts_with("BEGIN")
        || upper.starts_with("COMMIT")
        || upper.starts_with("ROLLBACK")
        || upper.starts_with("SAVEPOINT")
        || upper.starts_with("RELEASE")
    {
        "tx_control"
    } else if upper.starts_with("EXPLAIN ") {
        "explain"
    } else {
        "other"
    }
}

fn pragma_i64(c: &Connection, sql: &str) -> Result<i64> {
    Ok(c.query_one(sql, [], |r| r.get(0))?)
}

fn pragma_string(c: &Connection, sql: &str) -> Result<String> {
    Ok(c.query_one(sql, [], |r| r.get(0))?)
}

fn synchronous_name(value: i64) -> &'static str {
    match value {
        0 => "OFF",
        1 => "NORMAL",
        2 => "FULL",
        3 => "EXTRA",
        _ => "UNKNOWN",
    }
}

fn read_sqlite_info(c: &Connection) -> Result<Value> {
    let source_id: String = c.query_one("SELECT sqlite_source_id()", [], |r| r.get(0))?;
    let compile_options = c
        .prepare("PRAGMA compile_options")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({
        "version": rusqlite::version(),
        "version_number": rusqlite::version_number(),
        "source_id": source_id,
        "compile_options": compile_options,
    }))
}

fn read_pragmas(c: &Connection) -> Result<Value> {
    let synchronous = pragma_i64(c, "PRAGMA synchronous")?;
    Ok(json!({
        "application_id": pragma_i64(c, "PRAGMA application_id")?,
        "auto_vacuum": pragma_i64(c, "PRAGMA auto_vacuum")?,
        "busy_timeout": pragma_i64(c, "PRAGMA busy_timeout")?,
        "cache_size": pragma_i64(c, "PRAGMA cache_size")?,
        "cache_spill": pragma_i64(c, "PRAGMA cache_spill")?,
        "cell_size_check": pragma_i64(c, "PRAGMA cell_size_check")?,
        "data_version": pragma_i64(c, "PRAGMA data_version")?,
        "encoding": pragma_string(c, "PRAGMA encoding")?,
        "foreign_keys": pragma_i64(c, "PRAGMA foreign_keys")?,
        "freelist_count": pragma_i64(c, "PRAGMA freelist_count")?,
        "journal_mode": pragma_string(c, "PRAGMA journal_mode")?,
        "locking_mode": pragma_string(c, "PRAGMA locking_mode")?,
        "mmap_size": pragma_i64(c, "PRAGMA mmap_size")?,
        "page_count": pragma_i64(c, "PRAGMA page_count")?,
        "page_size": pragma_i64(c, "PRAGMA page_size")?,
        "query_only": pragma_i64(c, "PRAGMA query_only")?,
        "recursive_triggers": pragma_i64(c, "PRAGMA recursive_triggers")?,
        "reverse_unordered_selects": pragma_i64(c, "PRAGMA reverse_unordered_selects")?,
        "schema_version": pragma_i64(c, "PRAGMA schema_version")?,
        "secure_delete": pragma_i64(c, "PRAGMA secure_delete")?,
        "synchronous": synchronous,
        "synchronous_name": synchronous_name(synchronous),
        "temp_store": pragma_i64(c, "PRAGMA temp_store")?,
        "trusted_schema": pragma_i64(c, "PRAGMA trusted_schema")?,
        "user_version": pragma_i64(c, "PRAGMA user_version")?,
        "wal_autocheckpoint": pragma_i64(c, "PRAGMA wal_autocheckpoint")?,
    }))
}

fn read_storage_snapshot(c: &Connection, db_path: &Path) -> Result<Value> {
    let page_count = pragma_i64(c, "PRAGMA page_count")?;
    let freelist_count = pragma_i64(c, "PRAGMA freelist_count")?;
    let db_bytes = variants::file_len(db_path);
    let wal_bytes = variants::file_len(&variants::sidecar_path(db_path, "-wal"));
    let shm_bytes = variants::file_len(&variants::sidecar_path(db_path, "-shm"));
    let journal_bytes = variants::file_len(&variants::sidecar_path(db_path, "-journal"));
    Ok(json!({
        "page_count": page_count,
        "freelist_count": freelist_count,
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "shm_bytes": shm_bytes,
        "journal_bytes": journal_bytes,
        "total_disk_bytes": db_bytes + wal_bytes + shm_bytes + journal_bytes,
    }))
}

fn explain_template(c: &Connection, sql_template: &str, args: impl Params) -> Result<Value> {
    let plan = c
        .prepare(&format!("EXPLAIN QUERY PLAN {sql_template}"))?
        .query_map(args, |r| r.get::<_, String>(3))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({
        "sql_template": sql_template,
        "plan": plan,
    }))
}

fn collect_query_plans(c: &Connection, variant: Variant) -> Result<Value> {
    let mut plans = Map::new();
    plans.insert("list".to_owned(), explain_template(c, LIST, [0_i64])?);
    if variant == Variant::Seek {
        plans.insert(
            "list_seek_first".to_owned(),
            explain_template(c, variants::LIST_SEEK_FIRST, [])?,
        );
        plans.insert(
            "list_seek_after".to_owned(),
            explain_template(c, variants::LIST_SEEK_AFTER, params![0_i64, 0_i64])?,
        );
        plans.insert(
            "cursor_at_offset".to_owned(),
            explain_template(c, variants::CURSOR_AT_OFFSET, [0_i64])?,
        );
    }
    plans.insert(
        "search_common".to_owned(),
        json!({
            "sql_template": SEARCH_MATCHES_TEMPLATE,
            "plan": search::plan(c, "file")?,
        }),
    );
    plans.insert(
        "search_short".to_owned(),
        json!({
            "sql_template": SEARCH_MATCHES_TEMPLATE,
            "plan": search::plan(c, "fi")?,
        }),
    );
    plans.insert(
        "search_rare".to_owned(),
        json!({
            "sql_template": SEARCH_MATCHES_TEMPLATE,
            "plan": search::plan(c, "rareNeed")?,
        }),
    );
    plans.insert(
        "search_recent".to_owned(),
        explain_template(c, SEARCH_RECENT_TEMPLATE, [PAGE])?,
    );
    plans.insert(
        "open_body".to_owned(),
        explain_template(c, variants::OPEN_BODY, [1_i64])?,
    );
    plans.insert(
        "save_update".to_owned(),
        explain_template(c, SAVE_UPDATE, params!["", 0_i64, 1_i64])?,
    );
    plans.insert(
        "search_index_select".to_owned(),
        explain_template(c, SEARCH_INDEX_SELECT_TEMPLATE, [1_i64])?,
    );
    plans.insert(
        "search_index_delete".to_owned(),
        explain_template(c, SEARCH_INDEX_DELETE_TEMPLATE, [1_i64])?,
    );
    plans.insert(
        "search_index_insert".to_owned(),
        explain_template(c, SEARCH_INDEX_INSERT_TEMPLATE, params![1_i64, "", ""])?,
    );
    plans.insert(
        "purge_select_items".to_owned(),
        explain_template(c, PURGE_SELECT_ITEMS, [0_i64])?,
    );
    plans.insert(
        "purge_delete_items".to_owned(),
        explain_template(c, PURGE_DELETE_ITEMS, [0_i64])?,
    );
    plans.insert(
        "purge_delete_secrets".to_owned(),
        explain_template(c, PURGE_DELETE_SECRETS, [0_i64])?,
    );
    Ok(Value::Object(plans))
}

fn lock_collector<'a>(
    collector: &'a Arc<Mutex<TraceCollector>>,
) -> Result<std::sync::MutexGuard<'a, TraceCollector>> {
    collector
        .lock()
        .map_err(|_| "diagnostic trace collector lock poisoned".into())
}

fn run_traced_phase<T>(
    collector: &Arc<Mutex<TraceCollector>>,
    phase: &'static str,
    work: impl FnOnce() -> Result<T>,
    count_fn: impl FnOnce(&T) -> usize,
) -> Result<Value> {
    lock_collector(collector)?.begin_phase(phase);
    let start = Instant::now();
    let result = work()?;
    let wall_us = start.elapsed().as_secs_f64() * 1e6;
    let (profile_events, profile_total_us) = lock_collector(collector)?.end_phase();
    Ok(json!({
        "phase": phase,
        "wall_us": wall_us,
        "profile_events": profile_events,
        "profile_total_us": profile_total_us,
        "result_count": count_fn(&result),
    }))
}

fn results_dir_from_os(value: Option<&OsStr>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Run an independent, post-measurement diagnostic session on a fresh synthetic database.
///
/// Tracing uses only `rusqlite::Connection::trace_v2` with `SQLITE_TRACE_PROFILE` and
/// records unexpanded, literal-redacted SQL templates alongside per-statement status counters
/// and timings. When `RESULTS_DIR` is set and non-empty, every profile event (including
/// `"other"`) is also streamed to a uniquely named JSONL file under `RESULTS_DIR/traces/`.
/// No vault unlock/find operations or secret values are traced or emitted.
pub fn run_post_measurement(n: i64, variant: Variant) -> Result<Value> {
    let raw_results_dir = env::var_os("RESULTS_DIR");
    let results_dir = results_dir_from_os(raw_results_dir.as_deref());
    run_post_measurement_with_options(n, variant, MAX_TRACE_EVENTS, results_dir.as_deref())
}

#[cfg(test)]
fn run_post_measurement_with_cap(n: i64, variant: Variant, max_events: usize) -> Result<Value> {
    run_post_measurement_with_options(n, variant, max_events, None)
}

fn run_post_measurement_with_options(
    n: i64,
    variant: Variant,
    max_events: usize,
    results_dir: Option<&Path>,
) -> Result<Value> {
    if n < 0 {
        return Err("invalid diagnostic row count".into());
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("diagnostic.db");

    // Prepare a synthetic database mirroring the benchmark seed lifecycle with no trace attached.
    let mut vault = vault::Vault::default();
    let mut setup_conn = variants::open_variant(&path, variant)?;
    if variant == Variant::Prefix {
        search::configure(&setup_conn, variant.as_str())?;
    }
    vault.setup(&setup_conn, DIAGNOSTIC_PIN)?;
    seed(&mut setup_conn, n, &mut vault)?;
    if variant == Variant::Checkpoint {
        let _ = variants::wal_checkpoint_truncate(&setup_conn)?;
    }
    vault.lock();
    drop(setup_conn);

    // Reopen fresh connection for diagnostic inspection and post-measurement tracing.
    let mut c = variants::open_variant(&path, variant)?;
    let sqlite_info = read_sqlite_info(&c)?;
    let pragmas = read_pragmas(&c)?;
    let storage_before = read_storage_snapshot(&c, &path)?;
    let query_plans = collect_query_plans(&c, variant)?;
    let total_changes_before = c.total_changes();

    let offset = n / 2;
    let stream = match results_dir {
        Some(dir) => Some(TraceJsonlSink::create(dir, variant, n)?),
        None => None,
    };
    let collector = Arc::new(Mutex::new(TraceCollector::new(max_events, stream)));
    let callback_collector = Arc::clone(&collector);
    c.trace_v2(
        TraceEventCodes::SQLITE_TRACE_PROFILE,
        Some(move |event: TraceEvent<'_>| {
            if let Ok(mut guard) = callback_collector.lock() {
                guard.record_profile(event);
            }
        }),
    )?;

    let mut meta_cache = variants::MetadataCache::default();
    let mut save_checkpoints = variants::CheckpointTotals::default();
    let mut phases = Vec::new();

    let workload_result = (|| -> Result<()> {
        let cursor = if variant == Variant::Seek {
            let mut found = None;
            phases.push(run_traced_phase(
                &collector,
                "list_cursor",
                || {
                    let cur = variants::cursor_at(&c, offset)?;
                    found = cur;
                    Ok(cur)
                },
                |cur| usize::from(cur.is_some()),
            )?);
            found
        } else {
            None
        };

        phases.push(run_traced_phase(
            &collector,
            "list",
            || variants::list_for_variant(&c, offset, variant, cursor, &mut meta_cache),
            Vec::len,
        )?);
        phases.push(run_traced_phase(
            &collector,
            "search_common",
            || variants::find_variant(&c, "file", variant),
            Vec::len,
        )?);
        phases.push(run_traced_phase(
            &collector,
            "search_short",
            || variants::find_variant(&c, "fi", variant),
            Vec::len,
        )?);
        phases.push(run_traced_phase(
            &collector,
            "search_rare",
            || variants::find_variant(&c, "rareNeed", variant),
            Vec::len,
        )?);
        phases.push(run_traced_phase(
            &collector,
            "search_recent",
            || variants::find_variant(&c, "", variant),
            Vec::len,
        )?);
        if n > 0 {
            phases.push(run_traced_phase(
                &collector,
                "open_body",
                || variants::open_body(&c, 1, variant),
                String::len,
            )?);
            phases.push(run_traced_phase(
                &collector,
                "save",
                || {
                    variants::save_variant(
                        &mut c,
                        1,
                        DIAGNOSTIC_BODY,
                        NOW + 1,
                        variant,
                        &mut save_checkpoints,
                    )
                },
                |changed| *changed,
            )?);
        }
        phases.push(run_traced_phase(
            &collector,
            "purge",
            || purge(&mut c, NOW + 2),
            |count| *count,
        )?);
        Ok(())
    })();

    // Always detach trace callback before post-trace checks or returning errors.
    let detach_result = c.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>);
    if let Err(err) = workload_result {
        if let Ok(mut guard) = lock_collector(&collector) {
            guard.abort_stream();
        }
        return Err(err);
    }
    if let Err(err) = detach_result {
        if let Ok(mut guard) = lock_collector(&collector) {
            guard.abort_stream();
        }
        return Err(err.into());
    }

    let total_changes_after = c.total_changes();
    let changes_after_last = c.changes();
    let storage_after = read_storage_snapshot(&c, &path)?;

    if let Err(err) = integrity(&c).and_then(|()| residue(dir.path())) {
        if let Ok(mut guard) = lock_collector(&collector) {
            guard.abort_stream();
        }
        return Err(err);
    }

    let mut guard = lock_collector(&collector)?;
    if let Some(err) = guard.capture_error.take() {
        guard.abort_stream();
        return Err(err.into());
    }
    let (full_trace_path, full_trace_events) = match guard.finish_stream()? {
        Some((rel_path, count)) => (Value::String(rel_path), json!(count)),
        None => (Value::Null, Value::Null),
    };
    let trace_json = json!({
        "mode": "rusqlite::trace_v2(SQLITE_TRACE_PROFILE)",
        "expanded_sql_captured": false,
        "literals_redacted": true,
        "max_events": guard.max_events,
        "total_events": guard.totals.total_events,
        "captured_events": guard.events.len(),
        "truncated": guard.totals.truncated,
        "full_trace_path": full_trace_path,
        "full_trace_events": full_trace_events,
        "summary": guard.summary_json(),
        "phases": phases,
        "events": guard.events,
    });
    drop(guard);

    let metadata_cache = if variant == Variant::Metadata {
        meta_cache.stats_json()
    } else {
        Value::Null
    };
    let save_checkpoints_json = if variant == Variant::Checkpoint {
        save_checkpoints.to_json()
    } else {
        Value::Null
    };

    Ok(json!({
        "schema_version": DIAGNOSTICS_SCHEMA_VERSION,
        "independent_post_measurement": true,
        "variant": variant.as_str(),
        "n": n,
        "sqlite": sqlite_info,
        "pragmas": pragmas,
        "storage": {
            "before_workload": storage_before,
            "after_workload": storage_after,
        },
        "db_status": {
            "available": false,
            "api": "rusqlite 0.44 safe API",
            "reason": "rusqlite 0.44 does not expose a safe wrapper for sqlite3_db_status (cache_hit, cache_miss, cache_write, cache_used, schema_used, stmt_used, lookaside_used); per-statement StatementStatus counters and connection total_changes are recorded instead.",
            "total_changes_before": total_changes_before,
            "total_changes_after": total_changes_after,
            "changes_after_last": changes_after_last,
        },
        "query_plans": query_plans,
        "trace": trace_json,
        "metadata_cache": metadata_cache,
        "save_checkpoints": save_checkpoints_json,
        "integrity_ok": true,
        "secret_residue_ok": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_sql_literals_replaces_single_quoted_strings_and_collapses_ws() {
        let raw =
            "SELECT  id\nFROM items WHERE title = 'secret''s title' AND body = 'abc' AND id = ?1";
        assert_eq!(
            redact_sql_literals(raw),
            "SELECT id FROM items WHERE title = '?' AND body = '?' AND id = ?1"
        );
    }

    #[test]
    fn redact_sql_literals_handles_unclosed_quote() {
        assert_eq!(redact_sql_literals("SELECT 'unterminated"), "SELECT '?'");
    }

    #[test]
    fn classify_op_matches_representative_templates() {
        assert_eq!(classify_op(LIST), "list");
        assert_eq!(classify_op(variants::LIST_SEEK_FIRST), "list_seek_first");
        assert_eq!(classify_op(variants::LIST_SEEK_AFTER), "list_seek_after");
        assert_eq!(classify_op(variants::OPEN_BODY), "open_body");
        assert_eq!(classify_op(SAVE_UPDATE), "save_update");
        assert_eq!(classify_op(PURGE_SELECT_ITEMS), "purge_select_items");
        assert_eq!(classify_op(PURGE_DELETE_ITEMS), "purge_delete_items");
        assert_eq!(classify_op(PURGE_DELETE_SECRETS), "purge_delete_secrets");
        assert_eq!(classify_op(SEARCH_MATCHES_TEMPLATE), "search_fts");
        assert_eq!(classify_op(SEARCH_RECENT_TEMPLATE), "search_recent");
        assert_eq!(
            classify_op(SEARCH_INDEX_SELECT_TEMPLATE),
            "search_index_select"
        );
        assert_eq!(
            classify_op(SEARCH_INDEX_DELETE_TEMPLATE),
            "search_index_delete"
        );
        assert_eq!(
            classify_op(SEARCH_INDEX_INSERT_TEMPLATE),
            "search_index_insert"
        );
        assert_eq!(
            classify_op("PRAGMA wal_checkpoint(TRUNCATE)"),
            "wal_checkpoint"
        );
    }

    #[test]
    fn collect_query_plans_does_not_mutate_database() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("plan.db");
        let mut v = vault::Vault::default();
        let mut c = variants::open_variant(&path, Variant::Baseline)?;
        v.setup(&c, DIAGNOSTIC_PIN)?;
        seed(&mut c, 32, &mut v)?;
        drop(c);

        let c = variants::open_variant(&path, Variant::Baseline)?;
        let before = c.total_changes();
        let plans = collect_query_plans(&c, Variant::Baseline)?;
        assert_eq!(c.total_changes(), before);
        assert!(plans["list"]["plan"].as_array().is_some());
        assert!(plans["search_common"]["plan"].as_array().is_some());
        assert!(plans["open_body"]["plan"].as_array().is_some());
        assert!(plans["save_update"]["plan"].as_array().is_some());
        assert!(plans["purge_delete_items"]["plan"].as_array().is_some());
        assert!(plans["purge_delete_secrets"]["plan"].as_array().is_some());
        Ok(())
    }

    #[test]
    fn run_post_measurement_records_complete_redacted_diagnostics_for_all_variants() -> Result<()> {
        for &variant in Variant::ALL {
            let diag = run_post_measurement(40, variant)?;
            assert_eq!(diag["schema_version"], DIAGNOSTICS_SCHEMA_VERSION);
            assert_eq!(diag["independent_post_measurement"], true);
            assert_eq!(diag["variant"], variant.as_str());
            assert_eq!(diag["integrity_ok"], true);
            assert_eq!(diag["secret_residue_ok"], true);

            assert!(
                diag["sqlite"]["version"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
            assert!(
                diag["sqlite"]["source_id"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
            assert!(
                diag["sqlite"]["compile_options"]
                    .as_array()
                    .is_some_and(|opts| !opts.is_empty())
            );

            assert!(
                diag["pragmas"]["page_count"]
                    .as_i64()
                    .is_some_and(|p| p > 0)
            );
            assert!(diag["pragmas"]["freelist_count"].as_i64().is_some());
            assert!(diag["pragmas"]["journal_mode"].as_str().is_some());
            assert_eq!(diag["db_status"]["available"], false);

            let plans = &diag["query_plans"];
            assert!(plans["list"]["plan"].as_array().is_some());
            assert!(plans["search_common"]["plan"].as_array().is_some());
            assert!(plans["open_body"]["plan"].as_array().is_some());
            assert!(plans["save_update"]["plan"].as_array().is_some());
            assert!(plans["purge_delete_secrets"]["plan"].as_array().is_some());

            if variant == Variant::Seek {
                assert!(plans["list_seek_after"]["plan"].as_array().is_some());
                assert!(
                    plans["list_seek_after"]["plan"]
                        .as_array()
                        .is_some_and(|rows| rows
                            .iter()
                            .any(|v| v.as_str().is_some_and(|s| s.contains("COVERING INDEX"))))
                );
            }

            let trace = &diag["trace"];
            assert_eq!(trace["expanded_sql_captured"], false);
            assert_eq!(trace["literals_redacted"], true);
            assert!(trace["total_events"].as_u64().is_some_and(|c| c > 0));
            assert!(
                trace["captured_events"]
                    .as_u64()
                    .is_some_and(|c| c <= u64::try_from(MAX_TRACE_EVENTS).unwrap_or(0))
            );
            assert!(trace["events"].as_array().is_some_and(|e| !e.is_empty()));
            assert!(trace["phases"].as_array().is_some_and(|p| p.len() >= 8));
            assert!(
                trace["events"].as_array().is_some_and(|events| {
                    ["list", "search_common", "open_body", "save", "purge"]
                        .into_iter()
                        .all(|phase| events.iter().any(|ev| ev["phase"] == phase))
                }),
                "primary workload phases missing from captured trace events for {variant:?}"
            );

            let serialized = serde_json::to_string(&diag)?;
            for forbidden in [
                vault::MARKER,
                vault::LABEL,
                DIAGNOSTIC_PIN,
                DIAGNOSTIC_BODY,
                "rareNeed",
            ] {
                assert!(
                    !serialized.contains(forbidden),
                    "forbidden string leaked for {variant:?}: {forbidden}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn run_post_measurement_handles_zero_rows() -> Result<()> {
        let diag = run_post_measurement(0, Variant::Baseline)?;
        assert_eq!(diag["n"], 0);
        assert_eq!(diag["integrity_ok"], true);
        assert_eq!(diag["secret_residue_ok"], true);
        assert!(
            diag["trace"]["total_events"]
                .as_u64()
                .is_some_and(|c| c > 0)
        );
        Ok(())
    }

    #[test]
    fn run_post_measurement_truncates_trace_events_when_capped() -> Result<()> {
        let diag = run_post_measurement_with_cap(40, Variant::Baseline, 3)?;
        let trace = &diag["trace"];
        assert_eq!(trace["max_events"], 3);
        assert_eq!(trace["captured_events"], 3);
        assert_eq!(trace["truncated"], true);
        assert_eq!(trace["full_trace_path"], Value::Null);
        assert_eq!(trace["full_trace_events"], Value::Null);
        assert!(trace["total_events"].as_u64().is_some_and(|c| c > 3));
        assert_eq!(trace["events"].as_array().map(Vec::len), Some(3));
        Ok(())
    }

    #[test]
    fn results_dir_from_os_ignores_absent_and_empty() {
        assert_eq!(results_dir_from_os(None), None);
        assert_eq!(results_dir_from_os(Some(OsStr::new(""))), None);
        assert_eq!(
            results_dir_from_os(Some(OsStr::new("results"))),
            Some(PathBuf::from("results"))
        );
    }

    #[test]
    fn run_post_measurement_streams_complete_redacted_jsonl_trace() -> Result<()> {
        let results_dir = tempfile::tempdir()?;
        for &variant in Variant::ALL {
            let diag = run_post_measurement_with_options(40, variant, 3, Some(results_dir.path()))?;
            let trace = &diag["trace"];
            let total_events = trace["total_events"]
                .as_u64()
                .ok_or("missing total_events")?;
            assert_eq!(trace["captured_events"], 3);
            assert_eq!(trace["truncated"], true);
            assert_eq!(trace["full_trace_events"], total_events);

            let rel_path = trace["full_trace_path"]
                .as_str()
                .ok_or("missing full_trace_path")?;
            assert!(rel_path.starts_with("traces/"));
            assert!(rel_path.ends_with(".jsonl"));
            assert!(rel_path.contains(variant.as_str()));
            assert!(rel_path.contains("-n40-"));
            assert!(!Path::new(rel_path).is_absolute());

            let full_path = results_dir.path().join(rel_path);
            let contents = fs::read_to_string(&full_path)?;
            for forbidden in [
                vault::MARKER,
                vault::LABEL,
                DIAGNOSTIC_PIN,
                DIAGNOSTIC_BODY,
                "rareNeed",
            ] {
                assert!(
                    !contents.contains(forbidden),
                    "forbidden string leaked into JSONL trace for {variant:?}: {forbidden}"
                );
            }

            let lines: Vec<&str> = contents.lines().collect();
            assert_eq!(u64::try_from(lines.len())?, total_events);
            let mut by_op_counts: BTreeMap<String, u64> = BTreeMap::new();
            for (expected_seq, line) in lines.iter().enumerate() {
                let ev: Value = serde_json::from_str(line)?;
                assert_eq!(ev["seq"], expected_seq);
                assert!(ev["phase"].as_str().is_some());
                let op = ev["op"].as_str().ok_or("missing op in JSONL event")?;
                *by_op_counts.entry(op.to_owned()).or_default() += 1;
                assert!(ev["sql_template"].as_str().is_some());
                assert!(ev["duration_ns"].as_u64().is_some());
                assert!(ev["duration_us"].as_f64().is_some());
                assert!(ev["vm_step"].as_i64().is_some());
            }

            let summary_by_op = trace["summary"]["by_op"]
                .as_object()
                .ok_or("missing summary.by_op")?;
            for (op, stats) in summary_by_op {
                let expected = stats["count"].as_u64().ok_or("missing op count")?;
                assert_eq!(
                    by_op_counts.get(op).copied().unwrap_or(0),
                    expected,
                    "JSONL count mismatch for op {op} in {variant:?}"
                );
            }
            let summary_total: u64 = summary_by_op
                .values()
                .map(|s| s["count"].as_u64().unwrap_or(0))
                .sum();
            assert_eq!(summary_total, total_events);
        }
        Ok(())
    }

    #[test]
    fn run_post_measurement_creates_unique_trace_files_per_run() -> Result<()> {
        let results_dir = tempfile::tempdir()?;
        let first = run_post_measurement_with_options(
            16,
            Variant::Baseline,
            MAX_TRACE_EVENTS,
            Some(results_dir.path()),
        )?;
        let second = run_post_measurement_with_options(
            16,
            Variant::Baseline,
            MAX_TRACE_EVENTS,
            Some(results_dir.path()),
        )?;
        let first_path = first["trace"]["full_trace_path"]
            .as_str()
            .ok_or("missing first full_trace_path")?;
        let second_path = second["trace"]["full_trace_path"]
            .as_str()
            .ok_or("missing second full_trace_path")?;
        assert_ne!(first_path, second_path);
        assert!(results_dir.path().join(first_path).exists());
        assert!(results_dir.path().join(second_path).exists());
        Ok(())
    }

    #[test]
    fn trace_jsonl_sink_propagates_error_without_persisting_partial_file() -> Result<()> {
        let results_dir = tempfile::tempdir()?;
        let mut sink = TraceJsonlSink::create(results_dir.path(), Variant::Baseline, 8)?;
        let rel_path = sink.relative_path.clone();
        sink.error = Some("simulated write failure".to_owned());
        let err = sink
            .finish(0)
            .err()
            .ok_or("expected sink finish to propagate error")?;
        assert!(err.to_string().contains("simulated write failure"));
        assert!(!results_dir.path().join(rel_path).exists());
        Ok(())
    }

    #[test]
    fn trace_jsonl_sink_rejects_count_mismatch_without_persisting() -> Result<()> {
        let results_dir = tempfile::tempdir()?;
        let mut sink = TraceJsonlSink::create(results_dir.path(), Variant::Baseline, 8)?;
        let rel_path = sink.relative_path.clone();
        let err = sink
            .finish(1)
            .err()
            .ok_or("expected count mismatch error")?;
        assert!(err.to_string().contains("count mismatch"));
        assert!(!results_dir.path().join(rel_path).exists());
        Ok(())
    }
}
