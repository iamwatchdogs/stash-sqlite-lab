use rusqlite::{Connection, params};
use serde_json::Value;
use stash_sqlite_lab::{
    NOW, PAGE, RETENTION, Result, integrity, open, purge, residue, save, search, seed, transfer,
    vault::{self, Vault},
};

const PIN: &str = "0042";
const SEED_COUNT: i64 = 150;

fn count(c: &Connection, sql: &str) -> Result<i64> {
    Ok(c.query_row(sql, [], |r| r.get(0))?)
}

fn assert_no_secret_markers_in_str(text: &str) {
    for marker in [vault::MARKER, vault::LABEL] {
        assert!(!text.contains(marker));
    }
}

fn assert_fts_consistent(c: &Connection) -> Result<()> {
    let items = count(c, "SELECT count(*) FROM items")?;
    let terms = count(c, "SELECT count(*) FROM terms")?;
    assert_eq!(terms, items);
    let orphans = count(
        c,
        "SELECT count(*) FROM terms WHERE rowid NOT IN (SELECT id FROM items)",
    )?;
    assert_eq!(orphans, 0);
    for needle in [vault::MARKER, vault::LABEL] {
        let pattern = format!("%{needle}%");
        let hits: i64 = c.query_row(
            "SELECT count(*) FROM terms WHERE heading LIKE ?1 OR detail LIKE ?1",
            [pattern],
            |r| r.get(0),
        )?;
        assert_eq!(hits, 0);
        assert!(search::find(c, needle)?.is_empty());
    }
    Ok(())
}

#[test]
fn integrated_headless_lifecycle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("main.db");
    let snap_path = dir.path().join("snapshot.db");
    let import_path = dir.path().join("import.db");
    let export_path = dir.path().join("export.json");

    // 1. Setup and seed.
    let mut c = open(&db_path)?;
    let mut v = Vault::default();
    assert!(v.find(&c, vault::LABEL)?.is_empty());

    // Vault setup must refuse an uncommitted transaction.
    {
        let tx = c.transaction()?;
        assert!(v.setup(&tx, PIN).is_err());
        tx.rollback()?;
    }

    v.setup(&c, PIN)?;
    let setup_epoch = v.epoch();
    assert!(v.accepts(setup_epoch));

    seed(&mut c, SEED_COUNT, &mut v)?;
    let initial_items = count(&c, "SELECT count(*) FROM items")?;
    let initial_trashed = count(&c, "SELECT count(*) FROM items WHERE deleted IS NOT NULL")?;
    let initial_secrets = count(&c, "SELECT count(*) FROM secrets")?;
    assert_eq!(initial_secrets, 15);
    assert_eq!(initial_items, SEED_COUNT - initial_secrets);
    assert_eq!(initial_trashed, 10);

    assert_eq!(search::find(&c, "rareNeed")?, [97]);
    assert!(
        search::plan(&c, "file")?
            .iter()
            .any(|s| s.contains("VIRTUAL TABLE"))
    );
    assert_eq!(search::find(&c, "file")?.len(), usize::try_from(PAGE)?);
    assert!(search::find(&c, "café")?.contains(&1));
    assert!(search::find(&c, "café")?.iter().all(|id| *id % 13 != 0));

    let all_secret_ids = v.find(&c, vault::LABEL)?;
    assert_eq!(all_secret_ids.len(), usize::try_from(initial_secrets)?);
    assert!(v.find(&c, vault::MARKER)?.is_empty());
    assert_fts_consistent(&c)?;
    integrity(&c)?;

    // 2. Edit, no-op edit, trashed edit, and failed commit recovery.
    assert_eq!(save(&mut c, 1, "alphaBeta uniqueEditToken", NOW + 10)?, 1);
    assert_eq!(search::find(&c, "uniqueEditToken")?, [1]);
    assert!(!search::find(&c, "café")?.contains(&1));
    let updated_after_edit: i64 =
        c.query_row("SELECT updated FROM items WHERE id = 1", [], |r| r.get(0))?;
    assert_eq!(updated_after_edit, NOW + 10);

    // No-op edit leaves updated timestamp untouched.
    assert_eq!(save(&mut c, 1, "alphaBeta uniqueEditToken", NOW + 20)?, 0);
    let updated_after_noop: i64 =
        c.query_row("SELECT updated FROM items WHERE id = 1", [], |r| r.get(0))?;
    assert_eq!(updated_after_noop, NOW + 10);

    // Trashed item cannot be edited.
    assert_eq!(save(&mut c, 13, "trashedEditToken", NOW + 30)?, 0);
    assert!(search::find(&c, "trashedEditToken")?.is_empty());

    // Constraint failure (updated < created) rolls back cleanly.
    assert!(save(&mut c, 1, "badTimestampToken", NOW - 2).is_err());
    let (body_after_err, updated_after_err): (String, i64) =
        c.query_row("SELECT body, updated FROM items WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    assert_eq!(body_after_err, "alphaBeta uniqueEditToken");
    assert_eq!(updated_after_err, NOW + 10);
    assert!(search::find(&c, "badTimestampToken")?.is_empty());
    assert_eq!(search::find(&c, "uniqueEditToken")?, [1]);

    // Mid-commit failure after UPDATE (via temp trigger on items) rolls back both item and FTS.
    c.execute_batch(
        "CREATE TEMP TRIGGER fail_after_item_update AFTER UPDATE ON items
         BEGIN SELECT RAISE(ABORT, 'injected commit failure'); END;",
    )?;
    let mid_commit = save(&mut c, 1, "failedIndexToken", NOW + 50);
    c.execute_batch("DROP TRIGGER temp.fail_after_item_update")?;
    assert!(mid_commit.is_err());
    let (body_after_trigger, updated_after_trigger): (String, i64) =
        c.query_row("SELECT body, updated FROM items WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    assert_eq!(body_after_trigger, "alphaBeta uniqueEditToken");
    assert_eq!(updated_after_trigger, NOW + 10);
    assert!(search::find(&c, "failedIndexToken")?.is_empty());
    assert_eq!(search::find(&c, "uniqueEditToken")?, [1]);

    // Connection recovers cleanly after failed commits.
    assert_eq!(save(&mut c, 1, "recoveredEditToken", NOW + 60)?, 1);
    assert!(search::find(&c, "uniqueEditToken")?.is_empty());
    assert_eq!(search::find(&c, "recoveredEditToken")?, [1]);
    assert_fts_consistent(&c)?;
    integrity(&c)?;

    // 3. Trash retention boundary and FTS consistency including secrets.
    let purge_now = NOW + RETENTION + 1000;
    let cutoff = purge_now - RETENTION;
    for (id, body, deleted) in [
        (2_i64, "keepTrashBoundary", cutoff + 1),
        (3_i64, "exactTrashBoundary", cutoff),
        (4_i64, "oldTrashBoundary", cutoff - 1),
    ] {
        assert_eq!(save(&mut c, id, body, NOW + 70)?, 1);
        c.execute(
            "UPDATE items SET deleted = ?1 WHERE id = ?2",
            params![deleted, id],
        )?;
        assert!(search::find(&c, body)?.is_empty());
    }
    for (secret_id, deleted) in [
        (-10_i64, cutoff + 1),
        (-20_i64, cutoff),
        (-30_i64, cutoff - 1),
    ] {
        c.execute(
            "UPDATE secrets SET deleted = ?1 WHERE id = ?2",
            params![deleted, secret_id],
        )?;
    }
    let live_secrets_before_purge = v.find(&c, vault::LABEL)?;
    assert!(!live_secrets_before_purge.contains(&-10));
    assert!(!live_secrets_before_purge.contains(&-20));
    assert!(!live_secrets_before_purge.contains(&-30));

    let purged = purge(&mut c, purge_now)?;
    assert_eq!(purged, usize::try_from(initial_trashed + 4)?);

    // cutoff + 1 survives; cutoff and cutoff - 1 are deleted from items, terms, and secrets.
    assert_eq!(count(&c, "SELECT count(*) FROM items WHERE id = 2")?, 1);
    assert_eq!(count(&c, "SELECT count(*) FROM terms WHERE rowid = 2")?, 1);
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM items WHERE id IN (3, 4) OR id % 13 = 0"
        )?,
        0
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM terms WHERE rowid IN (3, 4) OR rowid % 13 = 0"
        )?,
        0
    );
    assert_eq!(count(&c, "SELECT count(*) FROM secrets WHERE id = -10")?, 1);
    assert_eq!(
        count(&c, "SELECT count(*) FROM secrets WHERE id IN (-20, -30)")?,
        0
    );
    assert_fts_consistent(&c)?;

    // Advancing now by 1 second moves the boundary to include item 2 and secret -10.
    assert_eq!(purge(&mut c, purge_now + 1)?, 2);
    assert_eq!(count(&c, "SELECT count(*) FROM items WHERE id = 2")?, 0);
    assert_eq!(count(&c, "SELECT count(*) FROM terms WHERE rowid = 2")?, 0);
    assert_eq!(count(&c, "SELECT count(*) FROM secrets WHERE id = -10")?, 0);
    assert_fts_consistent(&c)?;
    integrity(&c)?;

    // 4. Snapshot backup and restore while vault is locked.
    let snapshot_export = transfer::export(&c)?;
    assert_no_secret_markers_in_str(&snapshot_export);
    let snapshot_secret_count = count(&c, "SELECT count(*) FROM secrets")?;
    let snapshot_secret_ids = v.find(&c, vault::LABEL)?;
    assert_eq!(snapshot_secret_count, 12);
    assert_eq!(snapshot_secret_ids.len(), 12);

    transfer::backup(&c, &snap_path)?;
    // Backup refuses to overwrite an existing snapshot.
    assert!(transfer::backup(&c, &snap_path).is_err());

    // Mutate live DB after snapshot.
    assert_eq!(save(&mut c, 1, "postSnapshotOnly", NOW + 200)?, 1);
    assert_eq!(search::find(&c, "postSnapshotOnly")?, [1]);
    c.execute("DELETE FROM secrets WHERE id = -40", [])?;
    assert_eq!(count(&c, "SELECT count(*) FROM secrets")?, 11);

    // Lock vault and restore snapshot while locked.
    v.lock();
    let locked_epoch = v.epoch();
    assert!(!v.accepts(locked_epoch));
    assert!(v.find(&c, vault::LABEL)?.is_empty());

    transfer::restore(&snap_path, &mut c)?;
    assert!(!v.accepts(locked_epoch));
    assert!(v.find(&c, vault::LABEL)?.is_empty());
    assert!(search::find(&c, "postSnapshotOnly")?.is_empty());
    assert_eq!(search::find(&c, "recoveredEditToken")?, [1]);
    assert_eq!(transfer::export(&c)?, snapshot_export);
    assert_eq!(
        count(&c, "SELECT count(*) FROM secrets")?,
        snapshot_secret_count
    );
    assert_fts_consistent(&c)?;
    integrity(&c)?;

    // Corrupt and schema-mismatched snapshots fail without clobbering live data.
    let corrupt_path = dir.path().join("corrupt.db");
    std::fs::write(&corrupt_path, b"not a sqlite database")?;
    assert!(transfer::restore(&corrupt_path, &mut c).is_err());

    let extra_table_snap = dir.path().join("extra_table.db");
    transfer::backup(&c, &extra_table_snap)?;
    Connection::open(&extra_table_snap)?.execute_batch("CREATE TABLE unexpected(x INTEGER)")?;
    assert!(transfer::restore(&extra_table_snap, &mut c).is_err());
    assert_eq!(transfer::export(&c)?, snapshot_export);

    // Wrong PIN fails; valid PIN unlocks restored secrets under a new epoch.
    assert!(v.unlock(&c, "9999").is_err());
    assert!(v.find(&c, vault::LABEL)?.is_empty());
    v.unlock(&c, PIN)?;
    assert!(!v.accepts(locked_epoch));
    assert_eq!(v.find(&c, vault::LABEL)?, snapshot_secret_ids);
    assert!(v.find(&c, vault::MARKER)?.is_empty());

    // 5. Export and import into a fresh database.
    let exported = transfer::export(&c)?;
    assert_no_secret_markers_in_str(&exported);
    std::fs::write(&export_path, &exported)?;

    let mut imported_db = open(&import_path)?;
    // Invalid batch (unknown field on record) rolls back atomically.
    assert!(transfer::import(&mut imported_db, r#"[{"kind":"note","title":"t","tags":"","description":"","language":"Markdown","body":"b","created":1,"updated":2,"uses":0,"pinned":false,"extra":true}]"#).is_err());
    assert_eq!(transfer::export(&imported_db)?, "[]");

    // Record with valid first entry and invalid second entry imports neither.
    let parsed: Vec<Value> = serde_json::from_str(&exported)?;
    assert_eq!(
        parsed.len(),
        usize::try_from(count(
            &c,
            "SELECT count(*) FROM items WHERE deleted IS NULL"
        )?)?
    );
    let first_valid = serde_json::to_string(&parsed[0])?;
    let invalid_second = r#"{"kind":"secret","title":"s","tags":"","description":"","language":"","body":"b","created":1,"updated":2,"uses":0,"pinned":false}"#;
    assert!(
        transfer::import(
            &mut imported_db,
            &format!("[{first_valid},{invalid_second}]")
        )
        .is_err()
    );
    assert_eq!(transfer::export(&imported_db)?, "[]");

    transfer::import(&mut imported_db, &exported)?;
    let reexported = transfer::export(&imported_db)?;
    assert_eq!(reexported, exported);
    assert_no_secret_markers_in_str(&reexported);
    assert_eq!(search::find(&imported_db, "recoveredEditToken")?.len(), 1);
    assert_eq!(search::find(&imported_db, "rareNeed")?.len(), 1);
    assert_fts_consistent(&imported_db)?;
    integrity(&imported_db)?;

    // 6. Shutdown and reopen.
    v.lock();
    drop(imported_db);
    drop(c);

    let reopened = open(&db_path)?;
    integrity(&reopened)?;
    assert_fts_consistent(&reopened)?;
    assert_eq!(search::find(&reopened, "recoveredEditToken")?, [1]);
    assert_eq!(search::find(&reopened, "rareNeed")?, [97]);
    assert_eq!(transfer::export(&reopened)?, snapshot_export);

    let mut reopened_vault = Vault::default();
    assert!(reopened_vault.find(&reopened, vault::LABEL)?.is_empty());
    assert!(reopened_vault.unlock(&reopened, "1234").is_err());
    reopened_vault.unlock(&reopened, PIN)?;
    assert_eq!(
        reopened_vault.find(&reopened, vault::LABEL)?,
        snapshot_secret_ids
    );
    assert!(reopened_vault.find(&reopened, vault::MARKER)?.is_empty());
    reopened_vault.lock();
    drop(reopened);

    // 7. Privacy/marker scan across all persisted files.
    residue(dir.path())?;
    Ok(())
}

#[test]
fn open_and_restore_refuse_newer_version_and_foreign_databases() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // Newer user_version refused by open().
    let future_path = dir.path().join("future.db");
    let live_path = dir.path().join("live.db");
    {
        let future = open(&future_path)?;
        future.execute_batch("PRAGMA user_version = 2")?;
    }
    assert!(open(&future_path).is_err());

    // Newer snapshot also refused by restore(), preserving live DB contents.
    let mut live = open(&live_path)?;
    transfer::import(
        &mut live,
        r#"[{"kind":"note","title":"alive","tags":"","description":"","language":"","body":"keep","created":1,"updated":2,"uses":0,"pinned":false}]"#,
    )?;
    let before = transfer::export(&live)?;
    assert!(transfer::restore(&future_path, &mut live).is_err());
    assert_eq!(transfer::export(&live)?, before);
    integrity(&live)?;

    // Wrong application_id with user_version = 1 refused by open().
    let wrong_app_path = dir.path().join("wrong_app.db");
    {
        let c = open(&wrong_app_path)?;
        c.execute_batch("PRAGMA application_id = 1")?;
    }
    assert!(open(&wrong_app_path).is_err());

    // Non-empty database with user_version = 0 refused by open().
    let foreign_path = dir.path().join("foreign.db");
    {
        let c = Connection::open(&foreign_path)?;
        c.execute_batch("CREATE TABLE foreign_table(id INTEGER PRIMARY KEY)")?;
    }
    assert!(open(&foreign_path).is_err());

    Ok(())
}
