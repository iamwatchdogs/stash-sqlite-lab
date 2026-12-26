use crate::{
    LIST, NOW, RETENTION, Result, integrity, open, purge, residue, save, search, seed, transfer,
    vault::{self, Vault},
};
use rusqlite::{Connection, ErrorCode, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub const PIN: &str = "0042";
pub const WRONG_PIN: &str = "0043";
pub const DEFAULT_ITERATIONS: usize = 100;
pub const DEFAULT_SEED_ROWS: i64 = 2000;
pub const TYPING_BURST: usize = 4;
pub const WRITER_QUEUE_BOUND: usize = 32;
pub const READER_THREADS: usize = 2;
const EDIT_POOL_SIZE: usize = 16;
const BUSY_TIMEOUT_MS: u64 = 500;
const PURGE_TRASH_BATCH: i64 = 4;
const PROGRESS_OPS: i32 = 100;
const CANCEL_AFTER_TICKS: usize = 3;
const LONG_QUERY_SQL: &str = "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x < 2000000) SELECT sum(x) FROM cnt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConcurrencyMode {
    Serial,
    BoundedActor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypingPolicy {
    Eager,
    Coalesced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupPolicy {
    Whole,
    Incremental,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeSpec {
    pub name: &'static str,
    pub concurrency: ConcurrencyMode,
    pub typing: TypingPolicy,
    pub backup: BackupPolicy,
}

pub const MODES: [ModeSpec; 4] = [
    ModeSpec {
        name: "serial_eager_whole",
        concurrency: ConcurrencyMode::Serial,
        typing: TypingPolicy::Eager,
        backup: BackupPolicy::Whole,
    },
    ModeSpec {
        name: "actor_eager_whole",
        concurrency: ConcurrencyMode::BoundedActor,
        typing: TypingPolicy::Eager,
        backup: BackupPolicy::Whole,
    },
    ModeSpec {
        name: "actor_eager_incremental",
        concurrency: ConcurrencyMode::BoundedActor,
        typing: TypingPolicy::Eager,
        backup: BackupPolicy::Incremental,
    },
    ModeSpec {
        name: "actor_coalesced_whole",
        concurrency: ConcurrencyMode::BoundedActor,
        typing: TypingPolicy::Coalesced,
        backup: BackupPolicy::Whole,
    },
];

#[derive(Debug, Clone)]
pub struct StressConfig {
    pub iterations: usize,
    pub seed_rows: i64,
}

impl Default for StressConfig {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_ITERATIONS,
            seed_rows: DEFAULT_SEED_ROWS,
        }
    }
}

impl StressConfig {
    pub fn validate(&self) -> Result<()> {
        if self.iterations == 0 {
            return Err("iterations must be at least 1".into());
        }
        if self.seed_rows < 50 {
            return Err("seed_rows must be at least 50".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencyStats {
    pub count: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

impl LatencyStats {
    fn from_samples(mut samples_us: Vec<f64>) -> Self {
        if samples_us.is_empty() {
            return Self {
                count: 0,
                p50_us: 0.0,
                p95_us: 0.0,
                p99_us: 0.0,
                max_us: 0.0,
            };
        }
        samples_us.sort_by(f64::total_cmp);
        let count = samples_us.len();
        let pick = |pct: usize| -> f64 {
            let rank = (pct * count).div_ceil(100);
            let idx = rank.saturating_sub(1).min(count.saturating_sub(1));
            samples_us[idx]
        };
        let max_us = samples_us[count.saturating_sub(1)];
        Self {
            count,
            p50_us: pick(50),
            p95_us: pick(95),
            p99_us: pick(99),
            max_us,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModeReport {
    pub mode: String,
    pub concurrency: ConcurrencyMode,
    pub typing: TypingPolicy,
    pub backup: BackupPolicy,
    pub iterations: usize,
    pub seed_rows: i64,
    pub elapsed_ms: f64,
    pub logical_ops: usize,
    pub throughput_ops_s: f64,
    pub save_attempts: usize,
    pub save_writes: usize,
    pub save_latency: LatencyStats,
    pub save_during_backup_latency: LatencyStats,
    pub read_completed: usize,
    pub read_cancelled_progress: usize,
    pub read_cancelled_interrupt: usize,
    pub read_latency: LatencyStats,
    pub backup_count: usize,
    pub backup_latency: LatencyStats,
    pub backup_restore_verified: bool,
    pub purge_count: usize,
    pub purge_deleted_rows: usize,
    pub vault_unlocks: usize,
    pub vault_unlock_max_us: f64,
    pub stale_reads_rejected: usize,
    pub stale_vault_rejected: usize,
    pub stale_delivered: usize,
    pub revoked_delivered: usize,
    pub lost_writes: usize,
    pub backpressure_events: usize,
    pub final_text_verified: bool,
    pub fts_consistent: bool,
    pub integrity_ok: bool,
    pub residue_ok: bool,
    pub instance_lock_verified: bool,
    pub rss_start_bytes: usize,
    pub rss_end_bytes: usize,
    pub db_bytes: u64,
    pub wal_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComparisonSummary {
    pub h5_throughput_ratio_actor_vs_serial: f64,
    pub h5_save_p95_ratio_actor_vs_serial: f64,
    pub h6_save_p95_ratio_incremental_vs_whole: f64,
    pub h6_backup_p95_ratio_incremental_vs_whole: f64,
    pub h7_write_ratio_coalesced_vs_eager: f64,
    pub h7_writes_saved: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct StressReport {
    pub sqlite_version: String,
    pub iterations: usize,
    pub seed_rows: i64,
    pub writer_queue_bound: usize,
    pub reader_threads: usize,
    pub typing_burst: usize,
    pub modes: Vec<ModeReport>,
    pub comparison: ComparisonSummary,
    pub caveat: &'static str,
}

#[derive(Debug)]
pub struct InstanceLock {
    file: File,
    path: PathBuf,
}

#[derive(Debug)]
pub enum LockAttempt {
    Acquired(InstanceLock),
    Contended,
}

impl InstanceLock {
    pub fn try_acquire(path: &Path) -> Result<LockAttempt> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => Ok(LockAttempt::Acquired(Self {
                file,
                path: path.to_path_buf(),
            })),
            Err(TryLockError::WouldBlock) => Ok(LockAttempt::Contended),
            Err(TryLockError::Error(err)) => Err(err.into()),
        }
    }

    pub fn acquire(path: &Path) -> Result<Self> {
        match Self::try_acquire(path)? {
            LockAttempt::Acquired(lock) => Ok(lock),
            LockAttempt::Contended => Err("database instance lock is already held".into()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn release(self) -> Result<()> {
        self.file.unlock()?;
        Ok(())
    }
}

fn rss_bytes() -> Result<usize> {
    Ok(memory_stats::memory_stats()
        .ok_or("RSS unavailable")?
        .physical_mem)
}

fn safe_ratio(num: f64, den: f64) -> f64 {
    if den <= 0.0 { 0.0 } else { num / den }
}

fn usize_to_f64(value: usize) -> f64 {
    match u32::try_from(value) {
        Ok(v) => f64::from(v),
        Err(_) => {
            let hi = f64::from(u32::try_from(value >> 32).unwrap_or(u32::MAX));
            let lo = f64::from(u32::try_from(value & 0xffff_ffff).unwrap_or(u32::MAX));
            hi * 4_294_967_296.0 + lo
        }
    }
}

fn open_readonly(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
    conn.pragma_update(None, "trusted_schema", false)?;
    Ok(conn)
}

fn run_backup(conn: &Connection, dest: &Path, policy: BackupPolicy) -> Result<f64> {
    let start = Instant::now();
    match policy {
        BackupPolicy::Whole => transfer::backup(conn, dest)?,
        BackupPolicy::Incremental => transfer::incremental(conn, dest)?,
    }
    Ok(start.elapsed().as_secs_f64() * 1e6)
}

fn check_fts_consistent(conn: &Connection) -> Result<bool> {
    let items: i64 = conn.query_row("SELECT count(*) FROM items", [], |r| r.get(0))?;
    let terms: i64 = conn.query_row("SELECT count(*) FROM terms", [], |r| r.get(0))?;
    let orphans: i64 = conn.query_row(
        "SELECT count(*) FROM terms WHERE rowid NOT IN (SELECT id FROM items)",
        [],
        |r| r.get(0),
    )?;
    if items != terms || orphans != 0 {
        return Ok(false);
    }
    for marker in [vault::MARKER, vault::LABEL] {
        let pattern = format!("%{marker}%");
        let hits: i64 = conn.query_row(
            "SELECT count(*) FROM terms WHERE heading LIKE ?1 OR detail LIKE ?1",
            [pattern],
            |r| r.get(0),
        )?;
        if hits != 0 || !search::find(conn, marker)?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn insert_expired_trash(
    conn: &mut Connection,
    now: i64,
    batch_seq: i64,
    seed_rows: i64,
) -> Result<i64> {
    let tx = conn.transaction()?;
    let created = now - RETENTION - 20;
    let updated = now - RETENTION - 10;
    let deleted = now - RETENTION - 5;
    for k in 0..PURGE_TRASH_BATCH {
        let idx = batch_seq * PURGE_TRASH_BATCH + k;
        tx.execute(
            "INSERT INTO items(kind,title,tags,description,language,body,created,updated,uses,pinned,deleted)
             VALUES('note', ?1, 'trash', '', '', ?2, ?3, ?4, 0, 0, ?5)",
            params![
                format!("Expired trash {idx}"),
                format!("expiredTrashToken_{idx}"),
                created,
                updated,
                deleted
            ],
        )?;
        let id = tx.last_insert_rowid();
        search::index(&tx, id)?;
    }
    let secret_id = -(seed_rows * 100 + batch_seq + 1);
    let placeholder = [0_u8; 40];
    tx.execute(
        "INSERT INTO secrets(id,created,deleted,payload) VALUES(?,?,?,?)",
        params![secret_id, created, deleted, placeholder.as_slice()],
    )?;
    tx.commit()?;
    Ok(PURGE_TRASH_BATCH + 1)
}

fn is_interrupted(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if ffi_err.code == ErrorCode::OperationInterrupted
    )
}

fn cancel_by_progress(conn: &mut Connection) -> Result<bool> {
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_cb = Arc::clone(&ticks);
    conn.progress_handler(
        PROGRESS_OPS,
        Some(move || ticks_cb.fetch_add(1, Ordering::AcqRel) + 1 >= CANCEL_AFTER_TICKS),
    )?;
    let res: rusqlite::Result<i64> = conn.query_row(LONG_QUERY_SQL, [], |r| r.get(0));
    conn.progress_handler(0, None::<fn() -> bool>)?;
    let cancelled = match res {
        Err(ref err) => is_interrupted(err),
        Ok(_) => false,
    };
    let sanity: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
    Ok(cancelled && sanity == 1)
}

fn cancel_by_interrupt_inline(conn: &mut Connection) -> Result<bool> {
    let handle = conn.get_interrupt_handle();
    let fired = Arc::new(AtomicBool::new(false));
    let fired_cb = Arc::clone(&fired);
    conn.progress_handler(
        PROGRESS_OPS,
        Some(move || {
            if !fired_cb.swap(true, Ordering::AcqRel) {
                handle.interrupt();
            }
            false
        }),
    )?;
    let res: rusqlite::Result<i64> = conn.query_row(LONG_QUERY_SQL, [], |r| r.get(0));
    conn.progress_handler(0, None::<fn() -> bool>)?;
    let cancelled = match res {
        Err(ref err) => is_interrupted(err),
        Ok(_) => false,
    };
    let sanity: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
    Ok(cancelled && sanity == 1)
}

fn edit_pool(seed_rows: i64) -> Vec<i64> {
    let mut ids = Vec::with_capacity(EDIT_POOL_SIZE);
    let mut candidate = 1_i64;
    while candidate <= seed_rows && ids.len() < EDIT_POOL_SIZE {
        if candidate % 10 != 0 && candidate % 13 != 0 {
            ids.push(candidate);
        }
        candidate += 1;
    }
    ids
}

fn periodic_every(iterations: usize, target_events: usize) -> usize {
    (iterations / target_events.max(1)).max(1)
}

fn alpha_tag(mut value: usize) -> String {
    let mut out = String::with_capacity(8);
    for _ in 0..8 {
        let ch = char::from(b'a' + u8::try_from(value % 26).unwrap_or(0));
        out.push(ch);
        value /= 26;
    }
    out
}

fn typing_body(iter: usize, rev: usize, id: i64) -> String {
    let id_usize = usize::try_from(id.max(0)).unwrap_or(0);
    let combined = iter
        .wrapping_mul(1009)
        .wrapping_add(rev.wrapping_mul(131))
        .wrapping_add(id_usize.wrapping_mul(17));
    format!(
        "stress iter {iter} rev {rev} tok{}{}",
        alpha_tag(id_usize.wrapping_add(rev.wrapping_mul(1024))),
        alpha_tag(combined)
    )
}

fn verify_final_state(
    conn: &Connection,
    expected_final: &HashMap<i64, String>,
    latest_snapshot: Option<&Path>,
    dir: &Path,
) -> Result<(usize, bool, bool, bool, bool, bool)> {
    let mut lost_writes = 0_usize;
    let mut final_text_verified = true;
    for (&id, expected_body) in expected_final {
        let actual: String =
            conn.query_row("SELECT body FROM items WHERE id = ?1", [id], |r| r.get(0))?;
        if actual != *expected_body {
            lost_writes += 1;
            final_text_verified = false;
        }
        if let Some(token) = expected_body.split_whitespace().last() {
            let hits = search::find(conn, token)?;
            if !hits.contains(&id) {
                lost_writes += 1;
                final_text_verified = false;
            }
        }
    }
    let fts_consistent = check_fts_consistent(conn)?;
    let integrity_ok = integrity(conn).is_ok();
    let backup_restore_verified = match latest_snapshot {
        Some(snap) => {
            let restore_path = dir.join("restored_verify.db");
            let mut dest = open(&restore_path)?;
            let restored = transfer::restore(snap, &mut dest).is_ok();
            let check = integrity(&dest).is_ok();
            let _ = fs::remove_file(&restore_path);
            let _ = fs::remove_file(restore_path.with_extension("db-wal"));
            let _ = fs::remove_file(restore_path.with_extension("db-shm"));
            restored && check
        }
        None => false,
    };
    let residue_ok = residue(dir).is_ok();
    Ok((
        lost_writes,
        final_text_verified,
        fts_consistent,
        integrity_ok,
        backup_restore_verified,
        residue_ok,
    ))
}

fn file_sizes(db_path: &Path) -> (u64, u64) {
    let db_bytes = fs::metadata(db_path).map_or(0, |m| m.len());
    let wal_bytes = fs::metadata(db_path.with_extension("db-wal")).map_or(0, |m| m.len());
    (db_bytes, wal_bytes)
}

fn setup_workspace(seed_rows: i64) -> Result<(tempfile::TempDir, PathBuf, InstanceLock, Vault)> {
    let dir = tempfile::tempdir()?;
    let lock_path = dir.path().join("instance.lock");
    let lock = InstanceLock::acquire(&lock_path)?;
    let db_path = dir.path().join("main.db");
    let mut conn = open(&db_path)?;
    let mut vault = Vault::default();
    vault.setup(&conn, PIN)?;
    seed(&mut conn, seed_rows, &mut vault)?;
    vault.lock();
    drop(conn);
    Ok((dir, db_path, lock, vault))
}

struct BackupActiveGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for BackupActiveGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

enum WriterCmd {
    Save {
        id: i64,
        body: String,
        now: i64,
    },
    Purge {
        now: i64,
        batch_seq: i64,
        seed_rows: i64,
        reply: mpsc::SyncSender<Result<usize>>,
    },
    Flush {
        reply: mpsc::SyncSender<Result<()>>,
    },
    Shutdown {
        reply: mpsc::SyncSender<Result<WriterSummary>>,
    },
}

struct WriterSummary {
    save_attempts: usize,
    save_writes: usize,
    save_samples_us: Vec<f64>,
    save_during_backup_us: Vec<f64>,
    purge_count: usize,
    purge_deleted_rows: usize,
}

enum ReaderCmd {
    Search {
        generation: u64,
        query: String,
    },
    DeepList {
        generation: u64,
        offset: i64,
    },
    CancelByProgress {
        reply: mpsc::SyncSender<Result<bool>>,
    },
    CancelByInterrupt {
        started: mpsc::SyncSender<()>,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    VaultProbe {
        epoch: u64,
        ready_to_deliver: mpsc::SyncSender<()>,
        proceed: mpsc::Receiver<()>,
        reply: mpsc::SyncSender<Result<(u64, Vec<i64>)>>,
    },
}

struct ReaderStats {
    completed: usize,
    cancelled_progress: usize,
    cancelled_interrupt: usize,
    stale_rejected: usize,
    stale_delivered: usize,
    samples_us: Vec<f64>,
}

struct BackupJob {
    dest: PathBuf,
    reply: mpsc::SyncSender<Result<f64>>,
}

struct RunCounters {
    save_attempts: usize,
    save_writes: usize,
    save_samples_us: Vec<f64>,
    save_during_backup_us: Vec<f64>,
    read_completed: usize,
    read_cancelled_progress: usize,
    read_cancelled_interrupt: usize,
    read_samples_us: Vec<f64>,
    backup_samples_us: Vec<f64>,
    purge_count: usize,
    purge_deleted_rows: usize,
    vault_unlocks: usize,
    vault_unlock_max_us: f64,
    stale_reads_rejected: usize,
    stale_vault_rejected: usize,
    stale_delivered: usize,
    revoked_delivered: usize,
    backpressure_events: usize,
    logical_ops: usize,
}

impl RunCounters {
    fn new() -> Self {
        Self {
            save_attempts: 0,
            save_writes: 0,
            save_samples_us: Vec::new(),
            save_during_backup_us: Vec::new(),
            read_completed: 0,
            read_cancelled_progress: 0,
            read_cancelled_interrupt: 0,
            read_samples_us: Vec::new(),
            backup_samples_us: Vec::new(),
            purge_count: 0,
            purge_deleted_rows: 0,
            vault_unlocks: 0,
            vault_unlock_max_us: 0.0,
            stale_reads_rejected: 0,
            stale_vault_rejected: 0,
            stale_delivered: 0,
            revoked_delivered: 0,
            backpressure_events: 0,
            logical_ops: 0,
        }
    }
}

fn send_writer_cmd(
    tx: &mpsc::SyncSender<WriterCmd>,
    cmd: WriterCmd,
    backpressure_events: &mut usize,
) -> Result<()> {
    match tx.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(mpsc::TrySendError::Full(pending)) => {
            *backpressure_events += 1;
            tx.send(pending).map_err(|_| "writer actor stopped".into())
        }
        Err(mpsc::TrySendError::Disconnected(_)) => Err("writer actor disconnected".into()),
    }
}

struct FinishArgs<'a> {
    spec: ModeSpec,
    config: &'a StressConfig,
    elapsed_ms: f64,
    rss_start_bytes: usize,
    instance_lock_verified: bool,
    db_path: &'a Path,
    dir: &'a Path,
    expected_final: &'a HashMap<i64, String>,
    latest_snapshot: Option<&'a Path>,
    counters: RunCounters,
}

fn finish_mode_report(args: FinishArgs<'_>) -> Result<ModeReport> {
    let verify_conn = open_readonly(args.db_path)?;
    let (
        lost_writes,
        final_text_verified,
        fts_consistent,
        integrity_ok,
        backup_restore_verified,
        residue_ok,
    ) = verify_final_state(
        &verify_conn,
        args.expected_final,
        args.latest_snapshot,
        args.dir,
    )?;
    drop(verify_conn);
    let (db_bytes, wal_bytes) = file_sizes(args.db_path);
    let rss_end_bytes = rss_bytes()?;
    let throughput_ops_s = safe_ratio(
        usize_to_f64(args.counters.logical_ops),
        args.elapsed_ms / 1000.0,
    );
    Ok(ModeReport {
        mode: args.spec.name.to_owned(),
        concurrency: args.spec.concurrency,
        typing: args.spec.typing,
        backup: args.spec.backup,
        iterations: args.config.iterations,
        seed_rows: args.config.seed_rows,
        elapsed_ms: args.elapsed_ms,
        logical_ops: args.counters.logical_ops,
        throughput_ops_s,
        save_attempts: args.counters.save_attempts,
        save_writes: args.counters.save_writes,
        save_latency: LatencyStats::from_samples(args.counters.save_samples_us),
        save_during_backup_latency: LatencyStats::from_samples(args.counters.save_during_backup_us),
        read_completed: args.counters.read_completed,
        read_cancelled_progress: args.counters.read_cancelled_progress,
        read_cancelled_interrupt: args.counters.read_cancelled_interrupt,
        read_latency: LatencyStats::from_samples(args.counters.read_samples_us),
        backup_count: args.counters.backup_samples_us.len(),
        backup_latency: LatencyStats::from_samples(args.counters.backup_samples_us),
        backup_restore_verified,
        purge_count: args.counters.purge_count,
        purge_deleted_rows: args.counters.purge_deleted_rows,
        vault_unlocks: args.counters.vault_unlocks,
        vault_unlock_max_us: args.counters.vault_unlock_max_us,
        stale_reads_rejected: args.counters.stale_reads_rejected,
        stale_vault_rejected: args.counters.stale_vault_rejected,
        stale_delivered: args.counters.stale_delivered,
        revoked_delivered: args.counters.revoked_delivered,
        lost_writes,
        backpressure_events: args.counters.backpressure_events,
        final_text_verified,
        fts_consistent,
        integrity_ok,
        residue_ok,
        instance_lock_verified: args.instance_lock_verified,
        rss_start_bytes: args.rss_start_bytes,
        rss_end_bytes,
        db_bytes,
        wal_bytes,
    })
}

fn run_serial_mode(spec: ModeSpec, config: &StressConfig) -> Result<ModeReport> {
    let rss_start = rss_bytes()?;
    let (dir, db_path, lock, mut vault) = setup_workspace(config.seed_rows)?;
    let instance_lock_verified = matches!(
        InstanceLock::try_acquire(lock.path())?,
        LockAttempt::Contended
    );
    let mut conn = open(&db_path)?;
    let pool = edit_pool(config.seed_rows);
    let mut expected_final: HashMap<i64, String> = HashMap::new();
    let mut dirty: BTreeMap<i64, (String, i64)> = BTreeMap::new();
    let mut counters = RunCounters::new();
    let mut seq = 1_i64;
    let mut latest_gen = 0_u64;
    let mut purge_seq = 0_i64;
    let mut backup_seq = 0_usize;
    let mut latest_snapshot: Option<PathBuf> = None;

    let backup_every = periodic_every(config.iterations, 4);
    let purge_every = periodic_every(config.iterations, 4);
    let vault_every = periodic_every(config.iterations, 2);
    let cancel_every = periodic_every(config.iterations, 4);

    let start = Instant::now();
    for iter in 0..config.iterations {
        let id = pool[iter % pool.len()];
        for rev in 0..TYPING_BURST {
            let body = typing_body(iter, rev, id);
            let now = NOW + seq;
            seq += 1;
            expected_final.insert(id, body.clone());
            counters.logical_ops += 1;
            match spec.typing {
                TypingPolicy::Eager => {
                    let t = Instant::now();
                    let changed = save(&mut conn, id, &body, now)?;
                    counters
                        .save_samples_us
                        .push(t.elapsed().as_secs_f64() * 1e6);
                    counters.save_attempts += 1;
                    counters.save_writes += changed;
                }
                TypingPolicy::Coalesced => {
                    dirty.insert(id, (body, now));
                }
            }
        }
        if spec.typing == TypingPolicy::Coalesced {
            for (dirty_id, (dirty_body, dirty_now)) in std::mem::take(&mut dirty) {
                let t = Instant::now();
                let changed = save(&mut conn, dirty_id, &dirty_body, dirty_now)?;
                counters
                    .save_samples_us
                    .push(t.elapsed().as_secs_f64() * 1e6);
                counters.save_attempts += 1;
                counters.save_writes += changed;
            }
        }

        // Common prefix FTS search and deep list scan with generation gate.
        latest_gen += 1;
        let query_gen = latest_gen;
        let query = if iter % 5 == 0 { "rareNeed" } else { "file" };
        let t = Instant::now();
        let _hits = search::find(&conn, query)?;
        let elapsed_us = t.elapsed().as_secs_f64() * 1e6;
        counters.logical_ops += 1;
        if query_gen < latest_gen {
            counters.stale_reads_rejected += 1;
        } else {
            counters.read_completed += 1;
            counters.read_samples_us.push(elapsed_us);
        }

        let stale_gen = latest_gen;
        latest_gen += 1;
        let t = Instant::now();
        let _page: Vec<(i64, String)> = conn
            .prepare(LIST)?
            .query_map([config.seed_rows / 2], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let elapsed_us = t.elapsed().as_secs_f64() * 1e6;
        counters.logical_ops += 1;
        if stale_gen < latest_gen {
            counters.stale_reads_rejected += 1;
        } else {
            counters.read_completed += 1;
            counters.read_samples_us.push(elapsed_us);
        }

        if iter % cancel_every == 0 {
            if cancel_by_progress(&mut conn)? {
                counters.read_cancelled_progress += 1;
            }
            if cancel_by_interrupt_inline(&mut conn)? {
                counters.read_cancelled_interrupt += 1;
            }
            counters.logical_ops += 2;
        }

        if iter % purge_every == 0 {
            let inserted = insert_expired_trash(&mut conn, NOW + seq, purge_seq, config.seed_rows)?;
            let deleted = purge(&mut conn, NOW + seq)?;
            if i64::try_from(deleted)? < inserted {
                return Err("purge deleted fewer rows than expired batch".into());
            }
            counters.purge_count += 1;
            counters.purge_deleted_rows += deleted;
            counters.logical_ops += 1;
            purge_seq += 1;
        }

        if iter % backup_every == 0 || iter + 1 == config.iterations {
            let snap_path = dir
                .path()
                .join(format!("snap_{}_{backup_seq}.db", spec.name));
            backup_seq += 1;
            let us = run_backup(&conn, &snap_path, spec.backup)?;
            counters.backup_samples_us.push(us);
            counters.logical_ops += 1;
            if let Some(old) = latest_snapshot.replace(snap_path) {
                let _ = fs::remove_file(old);
            }
        }

        if iter % vault_every == 0 {
            let t = Instant::now();
            vault.unlock(&conn, PIN)?;
            let unlock_us = t.elapsed().as_secs_f64() * 1e6;
            counters.vault_unlocks += 1;
            counters.vault_unlock_max_us = counters.vault_unlock_max_us.max(unlock_us);
            let old_epoch = vault.epoch();
            let _private_hits = vault.find(&conn, vault::LABEL)?;
            vault.lock();
            if vault.accepts(old_epoch) {
                counters.revoked_delivered += 1;
            } else {
                counters.stale_vault_rejected += 1;
            }
            if vault.unlock(&conn, WRONG_PIN).is_ok() {
                return Err("wrong PIN unlocked vault".into());
            }
            if !vault.find(&conn, vault::LABEL)?.is_empty() {
                return Err("locked vault returned results".into());
            }
            counters.logical_ops += 1;
        }
    }

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    vault.lock();
    drop(conn);
    let report = finish_mode_report(FinishArgs {
        spec,
        config,
        elapsed_ms,
        rss_start_bytes: rss_start,
        instance_lock_verified,
        db_path: &db_path,
        dir: dir.path(),
        expected_final: &expected_final,
        latest_snapshot: latest_snapshot.as_deref(),
        counters,
    })?;
    lock.release()?;
    Ok(report)
}

fn spawn_writer_actor(
    db_path: PathBuf,
    backup_active: Arc<AtomicBool>,
) -> Result<(
    mpsc::SyncSender<WriterCmd>,
    thread::JoinHandle<Result<WriterSummary>>,
)> {
    let (tx, rx) = mpsc::sync_channel::<WriterCmd>(WRITER_QUEUE_BOUND);
    let handle = thread::spawn(move || -> Result<WriterSummary> {
        let mut conn = open(&db_path)?;
        let mut summary = WriterSummary {
            save_attempts: 0,
            save_writes: 0,
            save_samples_us: Vec::new(),
            save_during_backup_us: Vec::new(),
            purge_count: 0,
            purge_deleted_rows: 0,
        };
        while let Ok(cmd) = rx.recv() {
            match cmd {
                WriterCmd::Save { id, body, now } => {
                    let during = backup_active.load(Ordering::Acquire);
                    let t = Instant::now();
                    let changed = save(&mut conn, id, &body, now)?;
                    let us = t.elapsed().as_secs_f64() * 1e6;
                    summary.save_attempts += 1;
                    summary.save_writes += changed;
                    summary.save_samples_us.push(us);
                    if during {
                        summary.save_during_backup_us.push(us);
                    }
                }
                WriterCmd::Purge {
                    now,
                    batch_seq,
                    seed_rows,
                    reply,
                } => {
                    let result = (|| -> Result<usize> {
                        let inserted = insert_expired_trash(&mut conn, now, batch_seq, seed_rows)?;
                        let deleted = purge(&mut conn, now)?;
                        if i64::try_from(deleted)? < inserted {
                            return Err("purge deleted fewer rows than expired batch".into());
                        }
                        summary.purge_count += 1;
                        summary.purge_deleted_rows += deleted;
                        Ok(deleted)
                    })();
                    let _ = reply.send(result);
                }
                WriterCmd::Flush { reply } => {
                    let _ = reply.send(Ok(()));
                }
                WriterCmd::Shutdown { reply } => {
                    drop(conn);
                    let _ = reply.send(Ok(summary));
                    return Ok(WriterSummary {
                        save_attempts: 0,
                        save_writes: 0,
                        save_samples_us: Vec::new(),
                        save_during_backup_us: Vec::new(),
                        purge_count: 0,
                        purge_deleted_rows: 0,
                    });
                }
            }
        }
        Ok(summary)
    });
    Ok((tx, handle))
}

struct ReaderPool {
    senders: Vec<mpsc::SyncSender<ReaderCmd>>,
    interrupt_handles: Vec<rusqlite::InterruptHandle>,
    threads: Vec<thread::JoinHandle<Result<ReaderStats>>>,
}

fn spawn_reader_pool(
    db_path: &Path,
    latest_gen: &Arc<AtomicU64>,
    vault: &Arc<Mutex<Vault>>,
) -> Result<ReaderPool> {
    let mut senders = Vec::with_capacity(READER_THREADS);
    let mut interrupt_handles = Vec::with_capacity(READER_THREADS);
    let mut threads = Vec::with_capacity(READER_THREADS);

    for _ in 0..READER_THREADS {
        let path = db_path.to_path_buf();
        let gen_ref = Arc::clone(latest_gen);
        let vault_ref = Arc::clone(vault);
        let (tx, rx) = mpsc::sync_channel::<ReaderCmd>(WRITER_QUEUE_BOUND);
        let (ih_tx, ih_rx) = mpsc::sync_channel::<Result<rusqlite::InterruptHandle>>(1);
        let join = thread::spawn(move || -> Result<ReaderStats> {
            let mut conn = match open_readonly(&path) {
                Ok(c) => c,
                Err(err) => {
                    let _ = ih_tx.send(Err(err));
                    return Err("reader failed to open database".into());
                }
            };
            let _ = ih_tx.send(Ok(conn.get_interrupt_handle()));
            let mut stats = ReaderStats {
                completed: 0,
                cancelled_progress: 0,
                cancelled_interrupt: 0,
                stale_rejected: 0,
                stale_delivered: 0,
                samples_us: Vec::new(),
            };
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    ReaderCmd::Search { generation, query } => {
                        let t = Instant::now();
                        let _hits = search::find(&conn, &query)?;
                        let us = t.elapsed().as_secs_f64() * 1e6;
                        if generation < gen_ref.load(Ordering::Acquire) {
                            stats.stale_rejected += 1;
                        } else {
                            stats.completed += 1;
                            stats.samples_us.push(us);
                        }
                    }
                    ReaderCmd::DeepList { generation, offset } => {
                        let t = Instant::now();
                        let _rows: Vec<(i64, String)> = conn
                            .prepare(LIST)?
                            .query_map([offset], |r| Ok((r.get(0)?, r.get(1)?)))?
                            .collect::<rusqlite::Result<_>>()?;
                        let us = t.elapsed().as_secs_f64() * 1e6;
                        if generation < gen_ref.load(Ordering::Acquire) {
                            stats.stale_rejected += 1;
                        } else {
                            stats.completed += 1;
                            stats.samples_us.push(us);
                        }
                    }
                    ReaderCmd::CancelByProgress { reply } => {
                        let cancelled = cancel_by_progress(&mut conn)?;
                        if cancelled {
                            stats.cancelled_progress += 1;
                        }
                        let _ = reply.send(Ok(cancelled));
                    }
                    ReaderCmd::CancelByInterrupt { started, reply } => {
                        let notified = Arc::new(AtomicBool::new(false));
                        let notified_cb = Arc::clone(&notified);
                        let started_cb = started.clone();
                        conn.progress_handler(
                            PROGRESS_OPS,
                            Some(move || {
                                if !notified_cb.swap(true, Ordering::AcqRel) {
                                    let _ = started_cb.try_send(());
                                }
                                false
                            }),
                        )?;
                        let res: rusqlite::Result<i64> =
                            conn.query_row(LONG_QUERY_SQL, [], |r| r.get(0));
                        conn.progress_handler(0, None::<fn() -> bool>)?;
                        let cancelled = match res {
                            Err(ref err) => is_interrupted(err),
                            Ok(_) => false,
                        };
                        let sanity: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
                        let ok = cancelled && sanity == 1;
                        if ok {
                            stats.cancelled_interrupt += 1;
                        }
                        let _ = reply.send(Ok(ok));
                    }
                    ReaderCmd::VaultProbe {
                        epoch,
                        ready_to_deliver,
                        proceed,
                        reply,
                    } => {
                        let hits = {
                            let guard = vault_ref.lock().map_err(|_| "vault mutex poisoned")?;
                            if !guard.accepts(epoch) {
                                Vec::new()
                            } else {
                                guard.find(&conn, vault::LABEL)?
                            }
                        };
                        let _ = ready_to_deliver.send(());
                        let _ = proceed.recv();
                        let _ = reply.send(Ok((epoch, hits)));
                    }
                }
            }
            Ok(stats)
        });
        let ih = ih_rx
            .recv()
            .map_err(|_| "reader interrupt handshake failed")??;
        senders.push(tx);
        interrupt_handles.push(ih);
        threads.push(join);
    }

    Ok(ReaderPool {
        senders,
        interrupt_handles,
        threads,
    })
}

fn spawn_backup_actor(
    db_path: PathBuf,
    policy: BackupPolicy,
    backup_active: Arc<AtomicBool>,
) -> (mpsc::SyncSender<BackupJob>, thread::JoinHandle<Result<()>>) {
    let (tx, rx) = mpsc::sync_channel::<BackupJob>(4);
    let handle = thread::spawn(move || -> Result<()> {
        let conn = open_readonly(&db_path)?;
        while let Ok(job) = rx.recv() {
            backup_active.store(true, Ordering::Release);
            let _guard = BackupActiveGuard {
                flag: Arc::clone(&backup_active),
            };
            let result = run_backup(&conn, &job.dest, policy);
            drop(_guard);
            let _ = job.reply.send(result);
        }
        Ok(())
    });
    (tx, handle)
}

fn drain_backup_slot(
    pending: &mut Option<(mpsc::Receiver<Result<f64>>, PathBuf)>,
    latest_snapshot: &mut Option<PathBuf>,
    counters: &mut RunCounters,
) -> Result<()> {
    if let Some((rx, snap_path)) = pending.take() {
        let us = rx.recv().map_err(|_| "backup actor failed")??;
        counters.backup_samples_us.push(us);
        counters.logical_ops += 1;
        if let Some(old) = latest_snapshot.replace(snap_path) {
            let _ = fs::remove_file(old);
        }
    }
    Ok(())
}

fn run_actor_mode(spec: ModeSpec, config: &StressConfig) -> Result<ModeReport> {
    let rss_start = rss_bytes()?;
    let (dir, db_path, lock, vault_initial) = setup_workspace(config.seed_rows)?;
    let instance_lock_verified = matches!(
        InstanceLock::try_acquire(lock.path())?,
        LockAttempt::Contended
    );
    let vault = Arc::new(Mutex::new(vault_initial));
    let backup_active = Arc::new(AtomicBool::new(false));
    let latest_gen = Arc::new(AtomicU64::new(0));

    let (writer_tx, writer_handle) =
        spawn_writer_actor(db_path.clone(), Arc::clone(&backup_active))?;
    let ReaderPool {
        senders: reader_txs,
        interrupt_handles: reader_ihs,
        threads: reader_handles,
    } = spawn_reader_pool(&db_path, &latest_gen, &vault)?;
    let (backup_tx, backup_handle) =
        spawn_backup_actor(db_path.clone(), spec.backup, Arc::clone(&backup_active));

    let pool = edit_pool(config.seed_rows);
    let mut expected_final: HashMap<i64, String> = HashMap::new();
    let mut dirty: BTreeMap<i64, (String, i64)> = BTreeMap::new();
    let mut counters = RunCounters::new();
    let mut seq = 1_i64;
    let mut purge_seq = 0_i64;
    let mut backup_seq = 0_usize;
    let mut latest_snapshot: Option<PathBuf> = None;
    let mut pending_backup: Option<(mpsc::Receiver<Result<f64>>, PathBuf)> = None;

    let backup_every = periodic_every(config.iterations, 4);
    let purge_every = periodic_every(config.iterations, 4);
    let vault_every = periodic_every(config.iterations, 2);
    let cancel_every = periodic_every(config.iterations, 4);

    let start = Instant::now();
    for iter in 0..config.iterations {
        // Trigger backup concurrently so saves overlap with whole vs incremental copying.
        if iter % backup_every == 0 || iter + 1 == config.iterations {
            drain_backup_slot(&mut pending_backup, &mut latest_snapshot, &mut counters)?;
            let snap_path = dir
                .path()
                .join(format!("snap_{}_{backup_seq}.db", spec.name));
            backup_seq += 1;
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            backup_tx
                .send(BackupJob {
                    dest: snap_path.clone(),
                    reply: reply_tx,
                })
                .map_err(|_| "backup actor disconnected")?;
            pending_backup = Some((reply_rx, snap_path));
        }

        // Queue overlapping search and deep list reads on independent readers.
        let cur_gen = latest_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let query = if iter % 5 == 0 {
            "rareNeed".to_owned()
        } else {
            "file".to_owned()
        };
        let search_cmd = ReaderCmd::Search {
            generation: cur_gen,
            query,
        };
        let list_cmd = ReaderCmd::DeepList {
            generation: cur_gen,
            offset: config.seed_rows / 2,
        };
        if let Err(mpsc::TrySendError::Full(cmd)) =
            reader_txs[iter % reader_txs.len()].try_send(search_cmd)
        {
            counters.backpressure_events += 1;
            reader_txs[iter % reader_txs.len()]
                .send(cmd)
                .map_err(|_| "reader disconnected")?;
        }
        if let Err(mpsc::TrySendError::Full(cmd)) =
            reader_txs[(iter + 1) % reader_txs.len()].try_send(list_cmd)
        {
            counters.backpressure_events += 1;
            reader_txs[(iter + 1) % reader_txs.len()]
                .send(cmd)
                .map_err(|_| "reader disconnected")?;
        }
        counters.logical_ops += 2;

        // Typing burst (eager vs coalesced dirty revisions).
        let id = pool[iter % pool.len()];
        for rev in 0..TYPING_BURST {
            let body = typing_body(iter, rev, id);
            let now = NOW + seq;
            seq += 1;
            expected_final.insert(id, body.clone());
            counters.logical_ops += 1;
            match spec.typing {
                TypingPolicy::Eager => {
                    send_writer_cmd(
                        &writer_tx,
                        WriterCmd::Save { id, body, now },
                        &mut counters.backpressure_events,
                    )?;
                }
                TypingPolicy::Coalesced => {
                    dirty.insert(id, (body, now));
                }
            }
        }
        if spec.typing == TypingPolicy::Coalesced {
            for (dirty_id, (dirty_body, dirty_now)) in std::mem::take(&mut dirty) {
                send_writer_cmd(
                    &writer_tx,
                    WriterCmd::Save {
                        id: dirty_id,
                        body: dirty_body,
                        now: dirty_now,
                    },
                    &mut counters.backpressure_events,
                )?;
            }
        }

        // Exercise both progress_handler and InterruptHandle cancellation on live readers.
        if iter % cancel_every == 0 {
            let reader_idx = iter % reader_txs.len();
            let (prog_tx, prog_rx) = mpsc::sync_channel(1);
            reader_txs[reader_idx]
                .send(ReaderCmd::CancelByProgress { reply: prog_tx })
                .map_err(|_| "reader disconnected")?;
            let _ = prog_rx.recv().map_err(|_| "progress cancel failed")??;

            let (started_tx, started_rx) = mpsc::sync_channel(1);
            let (int_tx, int_rx) = mpsc::sync_channel(1);
            reader_txs[reader_idx]
                .send(ReaderCmd::CancelByInterrupt {
                    started: started_tx,
                    reply: int_tx,
                })
                .map_err(|_| "reader disconnected")?;
            if started_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                reader_ihs[reader_idx].interrupt();
            }
            let _ = int_rx.recv().map_err(|_| "interrupt cancel failed")??;
            counters.logical_ops += 2;
        }

        if iter % purge_every == 0 {
            let (purge_tx, purge_rx) = mpsc::sync_channel(1);
            send_writer_cmd(
                &writer_tx,
                WriterCmd::Purge {
                    now: NOW + seq,
                    batch_seq: purge_seq,
                    seed_rows: config.seed_rows,
                    reply: purge_tx,
                },
                &mut counters.backpressure_events,
            )?;
            let _deleted = purge_rx.recv().map_err(|_| "purge reply lost")??;
            purge_seq += 1;
            counters.logical_ops += 1;
        }

        // Deterministic in-flight stale vault result rejection across lock epoch change.
        if iter % vault_every == 0 {
            let epoch = {
                let conn = open_readonly(&db_path)?;
                let mut guard = vault.lock().map_err(|_| "vault mutex poisoned")?;
                let t = Instant::now();
                guard.unlock(&conn, PIN)?;
                let unlock_us = t.elapsed().as_secs_f64() * 1e6;
                counters.vault_unlocks += 1;
                counters.vault_unlock_max_us = counters.vault_unlock_max_us.max(unlock_us);
                guard.epoch()
            };
            let (ready_tx, ready_rx) = mpsc::sync_channel(1);
            let (proceed_tx, proceed_rx) = mpsc::sync_channel(1);
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            reader_txs[iter % reader_txs.len()]
                .send(ReaderCmd::VaultProbe {
                    epoch,
                    ready_to_deliver: ready_tx,
                    proceed: proceed_rx,
                    reply: reply_tx,
                })
                .map_err(|_| "reader disconnected")?;
            ready_rx
                .recv()
                .map_err(|_| "vault probe handshake failed")?;
            // Lock vault while the probe result is already computed and in flight.
            {
                let mut guard = vault.lock().map_err(|_| "vault mutex poisoned")?;
                guard.lock();
                let conn = open_readonly(&db_path)?;
                if guard.unlock(&conn, WRONG_PIN).is_ok() {
                    return Err("wrong PIN unlocked vault".into());
                }
            }
            let _ = proceed_tx.send(());
            let (delivered_epoch, _hits) = reply_rx.recv().map_err(|_| "vault probe failed")??;
            let accepted = {
                let guard = vault.lock().map_err(|_| "vault mutex poisoned")?;
                guard.accepts(delivered_epoch)
            };
            if accepted {
                counters.revoked_delivered += 1;
            } else {
                counters.stale_vault_rejected += 1;
            }
            counters.logical_ops += 1;
        }
    }

    // Flush any remaining dirty revisions and drain backup before clean shutdown.
    for (dirty_id, (dirty_body, dirty_now)) in std::mem::take(&mut dirty) {
        send_writer_cmd(
            &writer_tx,
            WriterCmd::Save {
                id: dirty_id,
                body: dirty_body,
                now: dirty_now,
            },
            &mut counters.backpressure_events,
        )?;
    }
    drain_backup_slot(&mut pending_backup, &mut latest_snapshot, &mut counters)?;
    drop(backup_tx);
    backup_handle
        .join()
        .map_err(|_| "backup thread panicked")??;

    // Flush writer before stopping readers, then collect writer summary.
    let (flush_tx, flush_rx) = mpsc::sync_channel(1);
    send_writer_cmd(
        &writer_tx,
        WriterCmd::Flush { reply: flush_tx },
        &mut counters.backpressure_events,
    )?;
    flush_rx.recv().map_err(|_| "writer flush failed")??;

    drop(reader_txs);
    for join in reader_handles {
        let stats = join.join().map_err(|_| "reader thread panicked")??;
        counters.read_completed += stats.completed;
        counters.read_cancelled_progress += stats.cancelled_progress;
        counters.read_cancelled_interrupt += stats.cancelled_interrupt;
        counters.stale_reads_rejected += stats.stale_rejected;
        counters.stale_delivered += stats.stale_delivered;
        counters.read_samples_us.extend(stats.samples_us);
    }

    let (shutdown_tx, shutdown_rx) = mpsc::sync_channel(1);
    writer_tx
        .send(WriterCmd::Shutdown { reply: shutdown_tx })
        .map_err(|_| "writer shutdown send failed")?;
    let summary = shutdown_rx.recv().map_err(|_| "writer shutdown failed")??;
    drop(writer_tx);
    let _ = writer_handle
        .join()
        .map_err(|_| "writer thread panicked")??;

    counters.save_attempts = summary.save_attempts;
    counters.save_writes = summary.save_writes;
    counters.save_samples_us = summary.save_samples_us;
    counters.save_during_backup_us = summary.save_during_backup_us;
    counters.purge_count = summary.purge_count;
    counters.purge_deleted_rows = summary.purge_deleted_rows;

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let report = finish_mode_report(FinishArgs {
        spec,
        config,
        elapsed_ms,
        rss_start_bytes: rss_start,
        instance_lock_verified,
        db_path: &db_path,
        dir: dir.path(),
        expected_final: &expected_final,
        latest_snapshot: latest_snapshot.as_deref(),
        counters,
    })?;
    lock.release()?;
    Ok(report)
}

pub fn run_mode(spec: ModeSpec, config: &StressConfig) -> Result<ModeReport> {
    config.validate()?;
    match spec.concurrency {
        ConcurrencyMode::Serial => run_serial_mode(spec, config),
        ConcurrencyMode::BoundedActor => run_actor_mode(spec, config),
    }
}

pub fn run(config: &StressConfig) -> Result<StressReport> {
    config.validate()?;
    let mut modes = Vec::with_capacity(MODES.len());
    for spec in MODES {
        modes.push(run_mode(spec, config)?);
    }
    let serial = &modes[0];
    let actor_eager_whole = &modes[1];
    let actor_eager_inc = &modes[2];
    let actor_coalesced = &modes[3];
    let comparison = ComparisonSummary {
        h5_throughput_ratio_actor_vs_serial: safe_ratio(
            actor_eager_whole.throughput_ops_s,
            serial.throughput_ops_s,
        ),
        h5_save_p95_ratio_actor_vs_serial: safe_ratio(
            actor_eager_whole.save_latency.p95_us,
            serial.save_latency.p95_us,
        ),
        h6_save_p95_ratio_incremental_vs_whole: safe_ratio(
            actor_eager_inc.save_latency.p95_us,
            actor_eager_whole.save_latency.p95_us,
        ),
        h6_backup_p95_ratio_incremental_vs_whole: safe_ratio(
            actor_eager_inc.backup_latency.p95_us,
            actor_eager_whole.backup_latency.p95_us,
        ),
        h7_write_ratio_coalesced_vs_eager: safe_ratio(
            usize_to_f64(actor_coalesced.save_writes),
            usize_to_f64(actor_eager_whole.save_writes),
        ),
        h7_writes_saved: actor_eager_whole
            .save_writes
            .saturating_sub(actor_coalesced.save_writes),
    };
    Ok(StressReport {
        sqlite_version: rusqlite::version().to_owned(),
        iterations: config.iterations,
        seed_rows: config.seed_rows,
        writer_queue_bound: WRITER_QUEUE_BOUND,
        reader_threads: READER_THREADS,
        typing_burst: TYPING_BURST,
        modes,
        comparison,
        caveat: "Process kills and synthetic stress runs do not model hardware power loss or offline PIN resistance.",
    })
}
