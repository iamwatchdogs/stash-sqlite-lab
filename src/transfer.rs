use crate::Result;
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
    params,
};
use serde::{Deserialize, Serialize};
use std::ffi::c_int;
use std::path::Path;
use std::time::{Duration, Instant};

const BACKUP_PAGES_PER_STEP: c_int = 64;
const BACKUP_MAX_RETRIES: usize = 64;
const BACKUP_RETRY_SLEEP: Duration = Duration::from_millis(5);
const BACKUP_DEADLINE: Duration = Duration::from_secs(10);

pub fn backup(c: &Connection, path: &Path) -> Result<()> {
    let temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing parent")?)?;
    c.backup("main", temp.path(), rusqlite::backup::NO_PROGRESS)?;
    validate_and_publish(temp, path)
}

fn copy_incremental(
    c: &Connection,
    dest: &mut Connection,
    pages_per_step: c_int,
    max_retries: usize,
    retry_sleep: Duration,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut retries = 0usize;
    let backup = Backup::new(c, dest)?;
    loop {
        if Instant::now() >= deadline {
            return Err("incremental backup deadline exceeded".into());
        }
        match backup.step(pages_per_step)? {
            StepResult::Done => return Ok(()),
            StepResult::More => {
                retries = 0;
                std::thread::yield_now();
            }
            StepResult::Busy | StepResult::Locked => {
                retries += 1;
                if retries > max_retries {
                    return Err("incremental backup busy retry limit exceeded".into());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("incremental backup deadline exceeded".into());
                }
                std::thread::sleep(retry_sleep.min(remaining));
            }
            _ => return Err("unexpected backup step result".into()),
        }
    }
}

fn validate_and_publish(temp: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    {
        let snapshot = Connection::open(temp.path())?;
        snapshot.execute_batch("PRAGMA journal_mode=DELETE")?;
        crate::integrity(&snapshot)?;
    }
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    Ok(())
}

/// Online incremental backup stepping a bounded number of pages at a time
/// with explicit busy/locked retry limits and a wall-clock deadline.
pub fn incremental(c: &Connection, path: &Path) -> Result<()> {
    let temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing parent")?)?;
    {
        let mut dest = Connection::open(temp.path())?;
        copy_incremental(
            c,
            &mut dest,
            BACKUP_PAGES_PER_STEP,
            BACKUP_MAX_RETRIES,
            BACKUP_RETRY_SLEEP,
            BACKUP_DEADLINE,
        )?;
    }
    validate_and_publish(temp, path)
}

fn schema(c: &Connection) -> Result<Vec<(String, String)>> {
    let mut query = c.prepare(
        "SELECT name, sql FROM sqlite_schema
        WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*' ORDER BY name, sql",
    )?;
    Ok(query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn validate_snapshot_invariants(c: &Connection) -> Result<()> {
    let bad_item: bool = c.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM items
            WHERE NOT coalesce(
                kind IN ('note', 'snippet')
                AND updated >= created
                AND uses >= 0
                AND pinned IN (0, 1)
                AND length(trim(title)) > 0,
                0
            )
        )",
        [],
        |r| r.get(0),
    )?;
    if bad_item {
        return Err("integrity violation: invalid item row".into());
    }
    let bad_vault: bool = c.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM vault
            WHERE NOT coalesce(
                singleton = 1
                AND length(salt) = 16
                AND length(wrapped) = 72,
                0
            )
        )",
        [],
        |r| r.get(0),
    )?;
    if bad_vault {
        return Err("integrity violation: invalid vault row".into());
    }
    let bad_secret: bool = c.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM secrets
            WHERE NOT coalesce(length(payload) >= 40, 0)
        )",
        [],
        |r| r.get(0),
    )?;
    if bad_secret {
        return Err("integrity violation: invalid secret row".into());
    }
    let bad_fts: bool = c.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM items i
            WHERE NOT EXISTS(SELECT 1 FROM terms t WHERE t.rowid = i.id)
        ) OR EXISTS(
            SELECT 1 FROM terms t
            WHERE NOT EXISTS(SELECT 1 FROM items i WHERE i.id = t.rowid)
        )",
        [],
        |r| r.get(0),
    )?;
    if bad_fts {
        return Err("integrity violation: fts index mismatch".into());
    }
    Ok(())
}

pub fn restore(path: &Path, dest: &mut Connection) -> Result<()> {
    let mut snapshot = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    snapshot.pragma_update(None, "trusted_schema", false)?;
    // Pin validation and copy to a single read snapshot, including any committed WAL frames.
    let source = snapshot.transaction()?;
    let version =
        |c: &Connection| c.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0));
    let app = |c: &Connection| c.query_row("PRAGMA application_id", [], |row| row.get::<_, i64>(0));
    if version(&source)? != version(dest)?
        || app(&source)? != app(dest)?
        || schema(&source)? != schema(dest)?
    {
        return Err("incompatible snapshot".into());
    }
    crate::integrity(&source)?;
    // PRAGMA integrity_check skips CHECK expressions when trusted_schema=OFF,
    // so validate table CHECK invariants and FTS rowid correspondence explicitly.
    validate_snapshot_invariants(&source)?;
    dest.flush_prepared_statement_cache();
    if Backup::new(&source, dest)?.step(-1)? != StepResult::Done {
        return Err("snapshot replacement blocked".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    kind: String,
    title: String,
    tags: String,
    description: String,
    language: String,
    body: String,
    created: i64,
    updated: i64,
    uses: i64,
    pinned: bool,
}

pub fn export(c: &Connection) -> Result<String> {
    let mut query = c.prepare(
        "SELECT kind,title,tags,description,language,body,created,updated,uses,pinned
        FROM items WHERE deleted IS NULL AND kind IN ('note','snippet') ORDER BY id",
    )?;
    let docs = query
        .query_map([], |row| {
            Ok(Document {
                kind: row.get(0)?,
                title: row.get(1)?,
                tags: row.get(2)?,
                description: row.get(3)?,
                language: row.get(4)?,
                body: row.get(5)?,
                created: row.get(6)?,
                updated: row.get(7)?,
                uses: row.get(8)?,
                pinned: row.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(serde_json::to_string(&docs)?)
}

pub fn import(c: &mut Connection, data: &str) -> Result<()> {
    let docs: Vec<Document> = serde_json::from_str(data).map_err(|_| "invalid document JSON")?;
    for doc in &docs {
        if !matches!(doc.kind.as_str(), "note" | "snippet")
            || doc.title.trim().is_empty()
            || doc.uses < 0
            || doc.created > doc.updated
            || (doc.kind == "snippet" && doc.language.trim().is_empty())
        {
            return Err("invalid ordinary document".into());
        }
    }
    let tx = c.transaction()?;
    for doc in docs {
        tx.execute("INSERT INTO items(kind,title,tags,description,language,body,created,updated,uses,pinned)
            VALUES (?,?,?,?,?,?,?,?,?,?)", params![doc.kind,doc.title,doc.tags,doc.description,
            doc.language,doc.body,doc.created,doc.updated,doc.uses,doc.pinned])?;
        crate::search::index(&tx, tx.last_insert_rowid())?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTE: &str = r#"[{"kind":"note","title":"saved","tags":"work","description":"","language":"Markdown","body":"  abc\n","created":1,"updated":2,"uses":3,"pinned":true}]"#;

    #[test]
    fn snapshots_include_commits_and_invalid_replacements_preserve_live_data() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut c = crate::open(&dir.path().join("live"))?;
        let path = dir.path().join("snapshot");
        import(&mut c, NOTE)?;
        backup(&c, &path)?;
        c.execute("UPDATE items SET deleted=3", [])?;
        assert_eq!(export(&c)?, "[]");
        assert!(backup(&c, &path).is_err());
        restore(&path, &mut c)?;
        assert_eq!(export(&c)?, NOTE);
        let bad = dir.path().join("bad");
        std::fs::write(&bad, b"corrupt")?;
        assert!(restore(&bad, &mut c).is_err());
        Connection::open(&path)?.execute_batch("CREATE TABLE unwanted(x)")?;
        assert!(restore(&path, &mut c).is_err());
        assert_eq!(export(&c)?, NOTE);
        Ok(())
    }

    #[test]
    fn invalid_second_record_never_imports_the_first() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut c = crate::open(&dir.path().join("live"))?;
        let invalid = NOTE.replace("note", "secret");
        let pair = format!(
            "{},{}",
            NOTE.trim_end_matches(']'),
            invalid.trim_start_matches('[')
        );
        assert!(import(&mut c, &pair).is_err());
        assert_eq!(export(&c)?, "[]");
        Ok(())
    }

    fn seed_multipage(c: &mut Connection, rows: i64) -> Result<()> {
        let tx = c.transaction()?;
        let body = "payload-block-".repeat(250);
        for id in 1..=rows {
            tx.execute(
                "INSERT INTO items(id,kind,title,tags,description,language,body,created,updated,uses,pinned)
                 VALUES(?1,'note',?2,'seed','','Markdown',?3,1,1,0,0)",
                params![id, format!("rev-0-{id}"), format!("rev-0-{id}:{body}")],
            )?;
            crate::search::index(&tx, id)?;
        }
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn incremental_backup_matches_snapshot_and_refuses_overwrite() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut c = crate::open(&dir.path().join("live"))?;
        seed_multipage(&mut c, 120)?;
        let pages: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        assert!(pages > i64::from(BACKUP_PAGES_PER_STEP));

        let path = dir.path().join("inc");
        incremental(&c, &path)?;
        assert!(incremental(&c, &path).is_err());
        assert!(!path.with_extension("wal").exists());

        let expected = export(&c)?;
        let snap = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mode: String = snap.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        assert_eq!(mode, "delete");
        crate::integrity(&snap)?;
        drop(snap);

        c.execute("UPDATE items SET deleted=5", [])?;
        assert_eq!(export(&c)?, "[]");
        restore(&path, &mut c)?;
        assert_eq!(export(&c)?, expected);
        Ok(())
    }

    #[test]
    fn incremental_backup_stays_consistent_under_concurrent_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("live");
        let mut initial = crate::open(&db_path)?;
        seed_multipage(&mut initial, 160)?;
        drop(initial);

        let writer_path = db_path.clone();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_writer = std::sync::Arc::clone(&stop);
        let writer = std::thread::spawn(move || -> Result<i64> {
            let mut w = crate::open(&writer_path)?;
            let mut rev = 0i64;
            while !stop_writer.load(std::sync::atomic::Ordering::Relaxed) || rev < 25 {
                rev += 1;
                let tx = w.transaction()?;
                let tag = format!("rev-{rev}");
                let updated_id = ((rev - 1) % 160) + 1;
                tx.execute(
                    "UPDATE items SET title=?1, body=?2, updated=?3 WHERE id=?4",
                    params![
                        tag,
                        format!("{tag}:{}", "x".repeat(2048)),
                        10 + rev,
                        updated_id
                    ],
                )?;
                crate::search::index(&tx, updated_id)?;
                tx.execute(
                    "INSERT INTO items(kind,title,tags,description,language,body,created,updated,uses,pinned)
                     VALUES('note',?1,'conc','','Markdown',?2,1,?3,0,0)",
                    params![format!("add-{rev}"), format!("add-{rev}"), 10 + rev],
                )?;
                crate::search::index(&tx, tx.last_insert_rowid())?;
                tx.commit()?;
                std::thread::yield_now();
            }
            Ok(rev)
        });

        let reader = crate::open(&db_path)?;
        let mut snaps = Vec::new();
        for i in 0..4 {
            let snap_path = dir.path().join(format!("snap-{i}"));
            incremental(&reader, &snap_path)?;
            snaps.push(snap_path);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let total_revs = writer.join().map_err(|_| "writer thread panicked")??;
        assert!(total_revs >= 25);

        let mut dest = crate::open(&dir.path().join("dest"))?;
        for snap_path in snaps {
            restore(&snap_path, &mut dest)?;
            crate::integrity(&dest)?;
            // Every row's title and body prefix must match (no torn update).
            let mut stmt = dest.prepare("SELECT title, body FROM items")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (title, body) = row?;
                assert!(
                    body == title || body.starts_with(&format!("{title}:")),
                    "torn row detected: title={title:?}, body_start={:?}",
                    &body[..body.len().min(32)]
                );
            }
        }
        Ok(())
    }

    #[test]
    fn incremental_backup_enforces_deadline_and_busy_retries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("rollback");
        let writer = Connection::open(&db_path)?;
        writer.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE t(x TEXT);")?;
        writer.execute("INSERT INTO t VALUES(?1)", ["a".repeat(4096)])?;

        let reader = Connection::open(&db_path)?;
        reader.busy_timeout(Duration::ZERO)?;
        let mut dest = Connection::open_in_memory()?;

        // Zero deadline must fail immediately.
        let zero_err = copy_incremental(
            &reader,
            &mut dest,
            1,
            3,
            Duration::from_millis(1),
            Duration::ZERO,
        );
        assert!(zero_err.is_err());

        // Exclusive lock on rollback-journal DB causes bounded busy retries to fail cleanly.
        writer.execute_batch("BEGIN EXCLUSIVE")?;
        let started = Instant::now();
        let busy_err = copy_incremental(
            &reader,
            &mut dest,
            1,
            3,
            Duration::from_millis(2),
            Duration::from_millis(500),
        );
        let msg = busy_err
            .err()
            .ok_or("expected busy retry error")?
            .to_string();
        assert!(msg.contains("busy retry limit"), "unexpected error: {msg}");
        assert!(started.elapsed() < Duration::from_secs(1));
        writer.execute_batch("ROLLBACK")?;
        Ok(())
    }

    #[test]
    fn restore_rejects_integrity_and_schema_violations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut c = crate::open(&dir.path().join("live"))?;
        import(&mut c, NOTE)?;
        let good = dir.path().join("good");
        backup(&c, &good)?;
        let expected = export(&c)?;

        // 1. Corrupt bytes on the live `items` root page inside a valid SQLite file (fails integrity_check).
        let corrupted = dir.path().join("corrupted");
        std::fs::copy(&good, &corrupted)?;
        let (page_size, items_root): (usize, usize) = {
            let inspect = Connection::open_with_flags(&good, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let ps: i64 = inspect.query_row("PRAGMA page_size", [], |r| r.get(0))?;
            let rp: i64 = inspect.query_row(
                "SELECT rootpage FROM sqlite_schema WHERE name='items'",
                [],
                |r| r.get(0),
            )?;
            (usize::try_from(ps)?, usize::try_from(rp)?)
        };
        let mut bytes = std::fs::read(&corrupted)?;
        let page_start = (items_root - 1) * page_size;
        assert!(bytes.len() >= page_start + page_size);
        for b in &mut bytes[page_start..page_start + 64] {
            *b ^= 0xFF;
        }
        std::fs::write(&corrupted, bytes)?;
        assert!(restore(&corrupted, &mut c).is_err());
        assert_eq!(export(&c)?, expected);

        // 2. CHECK constraint violation inside valid SQLite file with matching schema
        //    (must be rejected even with trusted_schema=OFF).
        let check_bad = dir.path().join("check_bad");
        std::fs::copy(&good, &check_bad)?;
        {
            let bad_conn = Connection::open(&check_bad)?;
            bad_conn.execute_batch(
                "PRAGMA ignore_check_constraints=ON;
                 INSERT INTO items(kind,title,tags,description,language,body,created,updated,uses,pinned)
                 VALUES('note','bad','t','','Markdown','b',10,1,0,0);",
            )?;
            // Keep FTS indexed so rejection specifically exercises the CHECK invariant.
            crate::search::index(&bad_conn, bad_conn.last_insert_rowid())?;
        }
        let check_err = restore(&check_bad, &mut c)
            .err()
            .ok_or("expected CHECK violation error")?;
        assert!(
            check_err.to_string().contains("invalid item row"),
            "unexpected error: {check_err}"
        );
        assert_eq!(export(&c)?, expected);

        // 2b. FTS index correspondence violation (missing row and extra orphan row).
        let fts_missing = dir.path().join("fts_missing");
        std::fs::copy(&good, &fts_missing)?;
        Connection::open(&fts_missing)?.execute_batch("DELETE FROM terms;")?;
        let fts_missing_err = restore(&fts_missing, &mut c)
            .err()
            .ok_or("expected FTS missing row error")?;
        assert!(
            fts_missing_err.to_string().contains("fts index mismatch"),
            "unexpected error: {fts_missing_err}"
        );
        assert_eq!(export(&c)?, expected);

        let fts_extra = dir.path().join("fts_extra");
        std::fs::copy(&good, &fts_extra)?;
        Connection::open(&fts_extra)?.execute_batch(
            "INSERT INTO terms(rowid, heading, detail) VALUES(999, 'orphan', 'row');",
        )?;
        let fts_extra_err = restore(&fts_extra, &mut c)
            .err()
            .ok_or("expected FTS extra row error")?;
        assert!(
            fts_extra_err.to_string().contains("fts index mismatch"),
            "unexpected error: {fts_extra_err}"
        );
        assert_eq!(export(&c)?, expected);

        // 3. Foreign key violation with matching schema (fails foreign_key_check).
        let mut fk_dest = crate::open(&dir.path().join("fk_dest"))?;
        let fk_ddl = "CREATE TABLE parent(id INTEGER PRIMARY KEY);
                      CREATE TABLE child(pid INTEGER NOT NULL REFERENCES parent(id));";
        fk_dest.execute_batch(fk_ddl)?;
        import(&mut fk_dest, NOTE)?;
        let fk_bad = dir.path().join("fk_bad");
        backup(&fk_dest, &fk_bad)?;
        Connection::open(&fk_bad)?.execute_batch(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO child VALUES(999);",
        )?;
        assert!(restore(&fk_bad, &mut fk_dest).is_err());
        assert_eq!(export(&fk_dest)?, NOTE);

        // 4. Mismatched user_version.
        let wrong_version = dir.path().join("wrong_version");
        std::fs::copy(&good, &wrong_version)?;
        Connection::open(&wrong_version)?.execute_batch("PRAGMA user_version=2")?;
        assert!(restore(&wrong_version, &mut c).is_err());
        assert_eq!(export(&c)?, expected);

        // 5. Mismatched application_id.
        let wrong_app = dir.path().join("wrong_app");
        std::fs::copy(&good, &wrong_app)?;
        Connection::open(&wrong_app)?.execute_batch("PRAGMA application_id=42")?;
        assert!(restore(&wrong_app, &mut c).is_err());
        assert_eq!(export(&c)?, expected);

        // 6. Mismatched FTS prefix configuration (prefix snapshot -> baseline dest rejected,
        //    prefix snapshot -> prefix dest accepted).
        let mut pref_src = crate::open(&dir.path().join("pref_src"))?;
        crate::search::configure(&pref_src, "prefix")?;
        import(&mut pref_src, NOTE)?;
        let pref_snap = dir.path().join("pref_snap");
        incremental(&pref_src, &pref_snap)?;
        assert!(restore(&pref_snap, &mut c).is_err());
        assert_eq!(export(&c)?, expected);

        let mut pref_dest = crate::open(&dir.path().join("pref_dest"))?;
        crate::search::configure(&pref_dest, "prefix")?;
        restore(&pref_snap, &mut pref_dest)?;
        assert_eq!(export(&pref_dest)?, NOTE);
        Ok(())
    }
}
