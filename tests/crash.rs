use rusqlite::{Connection, params};
use stash_sqlite_lab::{
    NOW, Result, integrity, open, residue, save, search, seed,
    stress::{self, InstanceLock, LockAttempt, PIN, StressConfig},
    transfer,
    vault::{self, Vault},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

const CHILD_MODE_ENV: &str = "STASH_LAB_CRASH_MODE";
const CHILD_DB_ENV: &str = "STASH_LAB_CRASH_DB";
const CHILD_LOCK_ENV: &str = "STASH_LAB_CRASH_LOCK";
const MODE_BEFORE_COMMIT: &str = "before_commit";
const MODE_AFTER_COMMIT: &str = "after_commit";
const MODE_LOCK_PROBE: &str = "lock_probe";
const MODE_HOLD_LOCK: &str = "hold_lock";
const SEED_ROWS: i64 = 120;

fn count(c: &Connection, sql: &str) -> Result<i64> {
    Ok(c.query_row(sql, [], |r| r.get(0))?)
}

fn assert_fts_consistent(c: &Connection) -> Result<()> {
    let items = count(c, "SELECT count(*) FROM items")?;
    let terms = count(c, "SELECT count(*) FROM terms")?;
    assert_eq!(items, terms);
    let orphans = count(
        c,
        "SELECT count(*) FROM terms WHERE rowid NOT IN (SELECT id FROM items)",
    )?;
    assert_eq!(orphans, 0);
    for needle in [vault::MARKER, vault::LABEL] {
        assert!(search::find(c, needle)?.is_empty());
    }
    Ok(())
}

fn setup_db(db_path: &Path, baseline_body: &str) -> Result<()> {
    let mut c = open(db_path)?;
    let mut v = Vault::default();
    v.setup(&c, PIN)?;
    seed(&mut c, SEED_ROWS, &mut v)?;
    assert_eq!(save(&mut c, 1, baseline_body, NOW + 1)?, 1);
    v.lock();
    Ok(())
}

fn wait_for_ready_line(stdout: impl Read, expected: &str) -> Result<()> {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut seen = Vec::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(format!("missing readiness line {expected:?}; saw {seen:?}").into());
        }
        let trimmed = line.trim();
        if trimmed == expected {
            return Ok(());
        }
        seen.push(trimmed.to_owned());
    }
}

fn spawn_self(mode: &str, db_path: &Path, lock_path: &Path) -> Result<std::process::Child> {
    Ok(Command::new(std::env::current_exe()?)
        .args(["--exact", "child_crash_worker", "--nocapture"])
        .env(CHILD_MODE_ENV, mode)
        .env(CHILD_DB_ENV, db_path)
        .env(CHILD_LOCK_ENV, lock_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?)
}

#[test]
fn child_crash_worker() -> Result<()> {
    let Ok(mode) = std::env::var(CHILD_MODE_ENV) else {
        return Ok(());
    };
    let db_path = std::env::var(CHILD_DB_ENV)?;
    let lock_path = std::env::var(CHILD_LOCK_ENV)?;
    let db_path = Path::new(&db_path);
    let lock_path = Path::new(&lock_path);

    if mode == MODE_LOCK_PROBE {
        match InstanceLock::try_acquire(lock_path)? {
            LockAttempt::Contended => {
                println!("LOCK_CONTENDED");
                std::io::stdout().flush()?;
                return Ok(());
            }
            LockAttempt::Acquired(lock) => {
                lock.release()?;
                return Err("expected lock contention but acquired lock".into());
            }
        }
    }

    let _lock = InstanceLock::acquire(lock_path)?;
    if mode == MODE_HOLD_LOCK {
        println!("READY_LOCK_HELD");
        std::io::stdout().flush()?;
        let mut sink = [0_u8; 1];
        let _ = std::io::stdin().read(&mut sink);
        return Ok(());
    }

    let mut c = open(db_path)?;
    let tx = c.transaction()?;
    let (body, insert_token, updated, ready_line) = match mode.as_str() {
        MODE_BEFORE_COMMIT => (
            "uncommittedCrashToken",
            "uncommittedInsertToken",
            NOW + 10,
            "READY_BEFORE_COMMIT",
        ),
        MODE_AFTER_COMMIT => (
            "committedAfterCrashToken",
            "committedInsertToken",
            NOW + 20,
            "READY_AFTER_COMMIT",
        ),
        other => return Err(format!("unknown child mode: {other}").into()),
    };

    tx.execute(
        "UPDATE items SET body = ?1, updated = ?2 WHERE id = 1 AND deleted IS NULL",
        params![body, updated],
    )?;
    search::index(&tx, 1)?;
    tx.execute(
        "INSERT INTO items(kind,title,tags,description,language,body,created,updated,uses,pinned)
         VALUES('note', 'Crash row', 'crash', '', '', ?1, ?2, ?2, 0, 0)",
        params![insert_token, updated],
    )?;
    let new_id = tx.last_insert_rowid();
    search::index(&tx, new_id)?;

    if mode == MODE_AFTER_COMMIT {
        tx.commit()?;
    }

    // Signal parent and block until killed (leaving lock and DB handle open).
    println!("{ready_line}");
    std::io::stdout().flush()?;
    let mut sink = [0_u8; 1];
    let _ = std::io::stdin().read(&mut sink);
    Ok(())
}

#[test]
fn kill_before_commit_rolls_back_and_releases_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    std::fs::create_dir(&data_dir)?;
    let db_path = data_dir.join("main.db");
    let lock_path = dir.path().join("instance.lock");
    setup_db(&db_path, "baselineBeforeCrash")?;

    let mut child = spawn_self(MODE_BEFORE_COMMIT, &db_path, &lock_path)?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    wait_for_ready_line(stdout, "READY_BEFORE_COMMIT")?;

    // While child is alive, parent cannot acquire the single-instance lock.
    assert!(matches!(
        InstanceLock::try_acquire(&lock_path)?,
        LockAttempt::Contended
    ));

    child.kill()?;
    let status = child.wait()?;
    assert!(!status.success());

    // After abrupt child death, OS releases the lock and parent acquires it.
    let lock = InstanceLock::acquire(&lock_path)?;
    let c = open(&db_path)?;
    integrity(&c)?;
    assert_fts_consistent(&c)?;
    assert_eq!(search::find(&c, "baselineBeforeCrash")?, [1]);
    assert!(search::find(&c, "uncommittedCrashToken")?.is_empty());
    assert!(search::find(&c, "uncommittedInsertToken")?.is_empty());
    let mut v = Vault::default();
    v.unlock(&c, PIN)?;
    assert_eq!(v.find(&c, vault::LABEL)?.len(), 12);
    assert!(v.find(&c, vault::MARKER)?.is_empty());
    v.lock();
    drop(c);
    residue(&data_dir)?;
    lock.release()?;
    Ok(())
}

#[test]
fn kill_after_commit_preserves_data_and_releases_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    std::fs::create_dir(&data_dir)?;
    let db_path = data_dir.join("main.db");
    let lock_path = dir.path().join("instance.lock");
    setup_db(&db_path, "baselineBeforeCommit")?;

    let mut child = spawn_self(MODE_AFTER_COMMIT, &db_path, &lock_path)?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    wait_for_ready_line(stdout, "READY_AFTER_COMMIT")?;

    assert!(matches!(
        InstanceLock::try_acquire(&lock_path)?,
        LockAttempt::Contended
    ));

    child.kill()?;
    let status = child.wait()?;
    assert!(!status.success());

    let lock = InstanceLock::acquire(&lock_path)?;
    let c = open(&db_path)?;
    integrity(&c)?;
    assert_fts_consistent(&c)?;
    assert!(search::find(&c, "baselineBeforeCommit")?.is_empty());
    assert_eq!(search::find(&c, "committedAfterCrashToken")?, [1]);
    assert_eq!(search::find(&c, "committedInsertToken")?.len(), 1);

    // Incremental snapshot of the recovered DB restores cleanly with search parity.
    let snap = data_dir.join("recovered.db");
    transfer::incremental(&c, &snap)?;
    let mut restored = open(&data_dir.join("restored.db"))?;
    transfer::restore(&snap, &mut restored)?;
    integrity(&restored)?;
    assert_eq!(search::find(&restored, "committedAfterCrashToken")?, [1]);
    assert_eq!(search::find(&restored, "committedInsertToken")?.len(), 1);

    let mut v = Vault::default();
    v.unlock(&c, PIN)?;
    assert_eq!(v.find(&c, vault::LABEL)?.len(), 12);
    assert!(v.find(&c, vault::MARKER)?.is_empty());
    v.lock();
    drop(restored);
    drop(c);
    residue(&data_dir)?;
    lock.release()?;
    Ok(())
}

#[test]
fn single_instance_lock_excludes_second_process_until_death() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("main.db");
    let lock_path = dir.path().join("instance.lock");

    // Parent holds lock -> child probe must report contention.
    let parent_lock = InstanceLock::acquire(&lock_path)?;
    let probe_output = spawn_self(MODE_LOCK_PROBE, &db_path, &lock_path)?.wait_with_output()?;
    assert!(probe_output.status.success());
    assert!(
        String::from_utf8_lossy(&probe_output.stdout)
            .lines()
            .any(|line| line.trim() == "LOCK_CONTENDED")
    );
    parent_lock.release()?;

    // Child holds lock -> parent sees contention until child is killed.
    let mut holder = spawn_self(MODE_HOLD_LOCK, &db_path, &lock_path)?;
    let stdout = holder.stdout.take().ok_or("missing holder stdout")?;
    wait_for_ready_line(stdout, "READY_LOCK_HELD")?;
    assert!(matches!(
        InstanceLock::try_acquire(&lock_path)?,
        LockAttempt::Contended
    ));
    holder.kill()?;
    let status = holder.wait()?;
    assert!(!status.success());
    let reacquired = InstanceLock::acquire(&lock_path)?;
    reacquired.release()?;
    Ok(())
}

#[test]
fn short_mixed_stress_run_passes_all_invariants() -> Result<()> {
    let config = StressConfig {
        iterations: 12,
        seed_rows: 200,
    };
    let report = stress::run(&config)?;
    assert_eq!(report.modes.len(), 4);
    for mode in &report.modes {
        assert!(mode.final_text_verified, "{}", mode.mode);
        assert!(mode.fts_consistent, "{}", mode.mode);
        assert!(mode.integrity_ok, "{}", mode.mode);
        assert!(mode.backup_restore_verified, "{}", mode.mode);
        assert!(mode.residue_ok, "{}", mode.mode);
        assert!(mode.instance_lock_verified, "{}", mode.mode);
        assert_eq!(mode.stale_delivered, 0, "{}", mode.mode);
        assert_eq!(mode.revoked_delivered, 0, "{}", mode.mode);
        assert_eq!(mode.lost_writes, 0, "{}", mode.mode);
        assert!(mode.stale_vault_rejected > 0, "{}", mode.mode);
        assert!(
            mode.read_cancelled_progress + mode.read_cancelled_interrupt > 0,
            "{}",
            mode.mode
        );
        assert!(mode.backup_count > 0, "{}", mode.mode);
        assert!(mode.purge_count > 0, "{}", mode.mode);
    }
    let actor_eager = &report.modes[1];
    let actor_coalesced = &report.modes[3];
    assert!(actor_coalesced.save_writes < actor_eager.save_writes);
    assert!(report.comparison.h7_writes_saved > 0);
    let json = serde_json::to_string(&report)?;
    assert!(json.contains("serial_eager_whole"));
    assert!(json.contains("actor_eager_incremental"));
    Ok(())
}

#[test]
fn residue_detects_planted_markers_with_lock_held() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lock_path = dir.path().join("instance.lock");
    let lock = InstanceLock::acquire(&lock_path)?;
    let data_dir = dir.path().join("data");
    std::fs::create_dir(&data_dir)?;
    let db_path = data_dir.join("main.db");
    setup_db(&db_path, "cleanBaseline")?;
    let snap_path = data_dir.join("snapshot.db");
    let c = open(&db_path)?;
    transfer::incremental(&c, &snap_path)?;
    drop(c);

    // Clean DB, WAL (if present), and snapshot pass while lock stays held outside data_dir.
    residue(&data_dir)?;

    let wal_planted = data_dir.join("planted.db-wal");
    std::fs::write(&wal_planted, vault::MARKER.as_bytes())?;
    let err = residue(&data_dir)
        .err()
        .ok_or("expected residue to detect marker in WAL file")?;
    assert!(err.to_string().contains("secret residue"), "got: {err}");
    std::fs::remove_file(&wal_planted)?;
    residue(&data_dir)?;

    let snap_planted = data_dir.join("planted_snap.db");
    std::fs::write(&snap_planted, vault::LABEL.as_bytes())?;
    let err = residue(&data_dir)
        .err()
        .ok_or("expected residue to detect label in snapshot file")?;
    assert!(err.to_string().contains("secret residue"), "got: {err}");
    std::fs::remove_file(&snap_planted)?;
    residue(&data_dir)?;

    let mut db_file = std::fs::OpenOptions::new().append(true).open(&db_path)?;
    db_file.write_all(vault::MARKER.as_bytes())?;
    drop(db_file);
    let err = residue(&data_dir)
        .err()
        .ok_or("expected residue to detect marker in DB file")?;
    assert!(err.to_string().contains("secret residue"), "got: {err}");

    lock.release()?;
    Ok(())
}
