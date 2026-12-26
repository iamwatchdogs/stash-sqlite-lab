use rusqlite::{
    Connection, OpenFlags, TransactionBehavior, functions::FunctionFlags, params, params_from_iter,
};
use stash_sqlite_lab::{
    NOW, RETENTION, Result, integrity, open, purge, residue, save, search,
    vault::{self, Vault},
};
use std::collections::BTreeSet;

const APP_ID: i64 = 1_398_030_664;
const PIN: &str = "0042";
const WEEK_SECS: f64 = 604_800.0;
const HOME_LIMIT: i64 = 5;
const AUTOSAVE_MS: u64 = 1_000;

fn count(c: &Connection, sql: &str) -> Result<i64> {
    Ok(c.query_row(sql, [], |r| r.get(0))?)
}

fn schema_snapshot(c: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut stmt = c.prepare(
        "SELECT type, name, coalesce(sql, '') FROM sqlite_schema
         WHERE name NOT GLOB 'sqlite_*'
         ORDER BY type, name",
    )?;
    Ok(stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn assert_fts_consistent(c: &Connection) -> Result<()> {
    assert_eq!(
        count(c, "SELECT count(*) FROM terms")?,
        count(c, "SELECT count(*) FROM items")?
    );
    assert_eq!(
        count(
            c,
            "SELECT count(*) FROM terms WHERE rowid NOT IN (SELECT id FROM items)"
        )?,
        0
    );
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

#[derive(Debug)]
struct ItemSeed<'a> {
    id: i64,
    kind: &'a str,
    title: &'a str,
    tags: &'a str,
    language: &'a str,
    body: &'a str,
    created: i64,
    updated: i64,
    uses: i64,
    pinned: i64,
    deleted: Option<i64>,
}

fn insert_item(c: &Connection, item: &ItemSeed<'_>) -> Result<()> {
    c.execute(
        "INSERT INTO items(id, kind, title, tags, description, language, body, created, updated, uses, pinned, deleted)
         VALUES (?1, ?2, ?3, ?4, 'contract fixture', ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            item.id,
            item.kind,
            item.title,
            item.tags,
            item.language,
            item.body,
            item.created,
            item.updated,
            item.uses,
            item.pinned,
            item.deleted,
        ],
    )?;
    search::index(c, item.id)?;
    Ok(())
}

fn normalize_tags(raw: &str) -> BTreeSet<String> {
    raw.split([',', ' ', '\t', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum MigrationOutcome {
    MigratedV2,
    AlreadyV2,
}

fn migrate_v1_to_v2(
    c: &mut Connection,
    now: i64,
    before_commit: impl FnOnce(&Connection) -> Result<()>,
) -> Result<MigrationOutcome> {
    let app: i64 = c.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if app != APP_ID {
        return Err("unsupported application_id".into());
    }
    match version {
        2 => return Ok(MigrationOutcome::AlreadyV2),
        1 => {}
        _ => return Err("unsupported schema version".into()),
    }

    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE schema_migrations(
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
         ) STRICT;
         ALTER TABLE items ADD COLUMN delete_event INTEGER;
         CREATE TABLE item_tags(
            item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            tag TEXT NOT NULL CHECK(length(tag) > 0),
            PRIMARY KEY(item_id, tag)
         ) STRICT;
         CREATE INDEX items_home_live ON items(pinned, updated DESC, id ASC)
            WHERE deleted IS NULL;
         PRAGMA user_version = 2;",
    )?;

    let existing_tags = {
        let mut stmt = tx.prepare("SELECT id, tags FROM items ORDER BY id")?;
        stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    {
        let mut insert_tag = tx.prepare("INSERT INTO item_tags(item_id, tag) VALUES (?1, ?2)")?;
        for (item_id, raw_tags) in existing_tags {
            for tag in normalize_tags(&raw_tags) {
                insert_tag.execute(params![item_id, tag])?;
            }
        }
    }
    tx.execute(
        "INSERT INTO schema_migrations(version, applied_at) VALUES (2, ?1)",
        [now],
    )?;
    before_commit(&tx)?;
    tx.commit()?;
    Ok(MigrationOutcome::MigratedV2)
}

#[test]
fn v1_to_v2_migration_rolls_back_succeeds_and_refuses_downgrade() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("migrate.db");
    let future_path = dir.path().join("future_v3.db");

    let mut c = open(&db_path)?;
    let mut v = Vault::default();
    v.setup(&c, PIN)?;
    {
        let tx = c.transaction()?;
        insert_item(
            &tx,
            &ItemSeed {
                id: 1,
                kind: "snippet",
                title: "Pinned Rust",
                tags: " Rust, db , ,API, rust ",
                language: "Rust",
                body: "fn alpha() {}",
                created: NOW - 100,
                updated: NOW - 10,
                uses: 4,
                pinned: 1,
                deleted: None,
            },
        )?;
        insert_item(
            &tx,
            &ItemSeed {
                id: 2,
                kind: "note",
                title: "Trashed Note",
                tags: "ops",
                language: "Markdown",
                body: "trashed body token",
                created: NOW - 200,
                updated: NOW - 50,
                uses: 0,
                pinned: 0,
                deleted: Some(NOW - 5),
            },
        )?;
        v.insert(&tx, -10)?;
        tx.commit()?;
    }

    let pre_schema = schema_snapshot(&c)?;
    let pre_items: Vec<(i64, String, String, i64, Option<i64>)> = c
        .prepare("SELECT id, title, tags, updated, deleted FROM items ORDER BY id")?
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let pre_secrets = v.find(&c, vault::LABEL)?;
    assert_eq!(pre_secrets, [-10]);
    assert_eq!(count(&c, "PRAGMA user_version")?, 1);

    // Inject a failure inside the real migration transaction AFTER DDL, backfill,
    // schema_migrations insert, and PRAGMA user_version = 2.
    let mut saw_in_tx_v2 = false;
    let failed_attempt = migrate_v1_to_v2(&mut c, NOW, |tx| {
        saw_in_tx_v2 = count(tx, "PRAGMA user_version")? == 2
            && count(tx, "SELECT count(*) FROM item_tags")? == 4;
        // Also exercise a real SQLite constraint error inside the same transaction.
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (2, 'bad-type')",
            [],
        )?;
        Ok(())
    });
    assert!(saw_in_tx_v2);
    assert!(failed_attempt.is_err());

    // Everything including DDL, partial backfill, and PRAGMA user_version must have rolled back.
    assert_eq!(count(&c, "PRAGMA user_version")?, 1);
    assert_eq!(count(&c, "PRAGMA application_id")?, APP_ID);
    assert_eq!(schema_snapshot(&c)?, pre_schema);
    let post_rollback_items: Vec<(i64, String, String, i64, Option<i64>)> = c
        .prepare("SELECT id, title, tags, updated, deleted FROM items ORDER BY id")?
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(post_rollback_items, pre_items);
    assert_eq!(v.find(&c, vault::LABEL)?, pre_secrets);
    assert_fts_consistent(&c)?;
    integrity(&c)?;

    // Also confirm real v1 migration succeeds cleanly after rollback.
    assert_eq!(
        migrate_v1_to_v2(&mut c, NOW, |_| Ok(()))?,
        MigrationOutcome::MigratedV2
    );
    assert_eq!(count(&c, "PRAGMA user_version")?, 2);
    assert_eq!(count(&c, "PRAGMA application_id")?, APP_ID);
    assert_eq!(
        count(
            &c,
            "SELECT applied_at FROM schema_migrations WHERE version = 2"
        )?,
        NOW
    );
    let backfilled: Vec<(i64, String)> = c
        .prepare("SELECT item_id, tag FROM item_tags ORDER BY item_id, tag")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(
        backfilled,
        vec![
            (1, "api".to_string()),
            (1, "db".to_string()),
            (1, "rust".to_string()),
            (2, "ops".to_string()),
        ]
    );
    // Secret markers must never leak into item_tags or terms.
    for needle in [vault::MARKER, vault::LABEL] {
        let leaks: i64 = c.query_row(
            "SELECT count(*) FROM item_tags WHERE tag LIKE ?1",
            [format!("%{needle}%")],
            |r| r.get(0),
        )?;
        assert_eq!(leaks, 0);
    }
    // Re-running migration on v2 is idempotent.
    assert_eq!(
        migrate_v1_to_v2(&mut c, NOW + 10, |_| Ok(()))?,
        MigrationOutcome::AlreadyV2
    );
    assert_eq!(count(&c, "SELECT count(*) FROM item_tags")?, 4);
    assert_eq!(v.find(&c, vault::LABEL)?, pre_secrets);
    assert_fts_consistent(&c)?;
    integrity(&c)?;
    drop(c);

    // Downgrade refusal: v1 opener MUST refuse the v2 database without mutating it.
    assert!(open(&db_path).is_err());
    let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    assert_eq!(count(&ro, "PRAGMA user_version")?, 2);
    assert_eq!(count(&ro, "PRAGMA application_id")?, APP_ID);
    assert_eq!(count(&ro, "SELECT count(*) FROM items")?, 2);
    assert_eq!(count(&ro, "SELECT count(*) FROM item_tags")?, 4);
    assert_eq!(count(&ro, "SELECT count(*) FROM secrets")?, 1);
    integrity(&ro)?;
    drop(ro);

    // Future v3 refusal and wrong application_id refusal.
    std::fs::copy(&db_path, &future_path)?;
    {
        let mut f = Connection::open(&future_path)?;
        f.execute_batch("PRAGMA user_version = 3")?;
        assert!(migrate_v1_to_v2(&mut f, NOW, |_| Ok(())).is_err());
        assert_eq!(count(&f, "PRAGMA user_version")?, 3);
    }
    let wrong_app_path = dir.path().join("wrong_app.db");
    {
        let mut w = open(&wrong_app_path)?;
        w.execute_batch("PRAGMA application_id = 42")?;
        let before = schema_snapshot(&w)?;
        assert!(migrate_v1_to_v2(&mut w, NOW, |_| Ok(())).is_err());
        assert_eq!(count(&w, "PRAGMA user_version")?, 1);
        assert_eq!(schema_snapshot(&w)?, before);
    }

    residue(dir.path())?;
    Ok(())
}

fn home_score_ref(uses: i64, updated: i64, now: i64) -> Result<f64> {
    let uses_f = f64::from(u32::try_from(uses)?);
    let age_secs = now.saturating_sub(updated).max(0);
    let age_f = f64::from(u32::try_from(age_secs)?);
    Ok((1.0 + uses_f).ln() + 2.0_f64.powf(-age_f / WEEK_SECS))
}

fn register_math_functions(c: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;
    c.create_scalar_function("ln", 1, flags, |ctx| {
        let x: f64 = ctx.get(0)?;
        Ok(x.ln())
    })?;
    c.create_scalar_function("pow", 2, flags, |ctx| {
        let base: f64 = ctx.get(0)?;
        let exp: f64 = ctx.get(1)?;
        Ok(base.powf(exp))
    })?;
    Ok(())
}

fn query_pinned_home(c: &Connection, now: i64, limit: i64) -> Result<Vec<(i64, f64)>> {
    const SQL: &str = "SELECT id,
        ln(1.0 + uses) + pow(2.0, -max(?1 - updated, 0) / 604800.0) AS score
        FROM items
        WHERE deleted IS NULL AND pinned = 1
        ORDER BY score DESC, updated DESC, id ASC
        LIMIT ?2";
    let mut stmt = c.prepare(SQL)?;
    Ok(stmt
        .query_map(params![now, limit], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

#[test]
fn pinned_home_ranking_is_stable_bounded_and_read_only() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("home.db");
    let mut c = open(&db_path)?;

    let week = 604_800_i64;
    let fixtures = [
        // Clamped future age (age < 0 -> max(age, 0) = 0 -> recency = 1.0).
        // Ties on score with id=11 and id=12, broken by updated DESC then id ASC.
        (10, "Future Older", NOW + 100, 1, 1, None),
        (11, "Future Newer B", NOW + 500, 1, 1, None),
        (12, "Future Newer A", NOW + 500, 1, 1, None),
        // High uses two weeks old: ln(1+2) + 2^-2 = ln(3) + 0.25 ≈ 1.34861
        (20, "Veteran Used", NOW - 2 * week, 2, 1, None),
        // Moderate uses one week old: ln(1+1) + 2^-1 = ln(2) + 0.5 ≈ 1.19315
        (21, "Weekly Used", NOW - week, 1, 1, None),
        // Zero uses fresh: 0 + 1.0 = 1.0 (below bound HOME_LIMIT=5!)
        (22, "Fresh Unused", NOW, 0, 1, None),
        // Very old zero uses: 0 + 2^-4 = 0.0625
        (23, "Old Unused", NOW - 4 * week, 0, 1, None),
        // Unpinned with huge uses must be excluded.
        (30, "Unpinned Hot", NOW + 999, 500, 0, None),
        // Trashed pinned with huge uses must be excluded.
        (31, "Trashed Hot", NOW + 999, 500, 1, Some(NOW - 1)),
    ];

    {
        let tx = c.transaction()?;
        for (id, title, updated, uses, pinned, deleted) in fixtures {
            insert_item(
                &tx,
                &ItemSeed {
                    id,
                    kind: "note",
                    title,
                    tags: "home",
                    language: "Markdown",
                    body: title,
                    created: NOW - 10 * week,
                    updated,
                    uses,
                    pinned,
                    deleted,
                },
            )?;
        }
        tx.commit()?;
    }
    // Checkpoint WAL so we can also confirm read-only access succeeds with zero writes.
    c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
    drop(c);

    // Build expected ranking directly from the mathematical formula in Rust.
    let mut expected: Vec<(f64, i64, i64)> = fixtures
        .iter()
        .filter(|(_, _, _, _, pinned, deleted)| *pinned == 1 && deleted.is_none())
        .map(|(id, _, updated, uses, _, _)| {
            Ok((home_score_ref(*uses, *updated, NOW)?, *updated, *id))
        })
        .collect::<Result<_>>()?;
    expected.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    expected.truncate(usize::try_from(HOME_LIMIT)?);

    let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    ro.execute_batch("PRAGMA query_only = ON")?;
    register_math_functions(&ro)?;
    let changes_before = ro.total_changes();
    let data_ver_before: i64 = count(&ro, "PRAGMA data_version")?;
    let uses_before: Vec<(i64, i64, i64)> = ro
        .prepare("SELECT id, uses, updated FROM items ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;

    let first = query_pinned_home(&ro, NOW, HOME_LIMIT)?;
    let second = query_pinned_home(&ro, NOW, HOME_LIMIT)?;

    // Strictly read-only: zero writes, unchanged data_version, unchanged uses/updated.
    assert_eq!(ro.total_changes(), changes_before);
    assert_eq!(count(&ro, "PRAGMA data_version")?, data_ver_before);
    let uses_after: Vec<(i64, i64, i64)> = ro
        .prepare("SELECT id, uses, updated FROM items ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(uses_after, uses_before);

    // Deterministic stability across repeated calls.
    assert_eq!(first, second);
    assert_eq!(first.len(), usize::try_from(HOME_LIMIT)?);

    let ids: Vec<i64> = first.iter().map(|(id, _)| *id).collect();
    let expected_ids: Vec<i64> = expected.iter().map(|(_, _, id)| *id).collect();
    // Exact order: id=11 & 12 (future newer, tied score broken by id ASC: 11 before 12),
    // id=10 (future older, same clamped score as 11/12 but lower updated),
    // id=20 (veteran high uses ≈1.3486), id=21 (weekly used ≈1.1931).
    assert_eq!(ids, vec![11, 12, 10, 20, 21]);
    assert_eq!(ids, expected_ids);

    for ((id, sql_score), (ref_score, _, ref_id)) in first.iter().zip(expected.iter()) {
        assert_eq!(id, ref_id);
        assert!((sql_score - ref_score).abs() < 1e-12);
    }

    // Items with future dates must never exceed recency weight 1.0.
    let future_score = home_score_ref(1, NOW + 500, NOW)?;
    assert!((future_score - ((2.0_f64).ln() + 1.0)).abs() < 1e-12);
    // Excluded items (unpinned, trashed, or past bound) never appear.
    for excluded in [22, 23, 30, 31] {
        assert!(!ids.contains(&excluded));
    }

    // Even when a future timestamp is equal across two items, mutating nothing keeps id order.
    let full = query_pinned_home(&ro, NOW, 100)?;
    assert_eq!(full.len(), 7);
    assert_eq!(full[5].0, 22);
    assert_eq!(full[6].0, 23);

    Ok(())
}

#[derive(Debug)]
struct StackedFilter<'a> {
    tags: &'a [&'a str],
    kind: Option<&'a str>,
    language: Option<&'a str>,
    query: Option<&'a str>,
}

fn find_with_filters(c: &Connection, filter: &StackedFilter<'_>) -> Result<Vec<i64>> {
    let required_tags: Vec<String> = filter
        .tags
        .iter()
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Pure SQL tag tokenizer over items.tags (comma/whitespace separated),
    // exact case-insensitive equality so LIKE wildcards and substrings cannot leak.
    let mut sql = String::from(
        "WITH RECURSIVE split(item_id, rest, tok) AS (
            SELECT id,
                   replace(replace(replace(replace(tags, char(13), ','), char(9), ','), char(10), ','), ' ', ',') || ',',
                   ''
            FROM items
            WHERE deleted IS NULL
            UNION ALL
            SELECT item_id,
                   substr(rest, instr(rest, ',') + 1),
                   lower(trim(substr(rest, 1, instr(rest, ',') - 1)))
            FROM split
            WHERE rest <> ''
         )
         SELECT i.id FROM items i
         WHERE i.deleted IS NULL",
    );
    let mut binds: Vec<rusqlite::types::Value> = Vec::new();

    if !required_tags.is_empty() {
        let placeholders = vec!["?"; required_tags.len()].join(",");
        sql.push_str(&format!(
            " AND (SELECT count(DISTINCT s.tok) FROM split s
                   WHERE s.item_id = i.id AND s.tok IN ({placeholders})) = ?"
        ));
        for tag in &required_tags {
            binds.push(rusqlite::types::Value::Text(tag.clone()));
        }
        binds.push(rusqlite::types::Value::Integer(i64::try_from(
            required_tags.len(),
        )?));
    }
    if let Some(kind) = filter.kind {
        sql.push_str(" AND i.kind = ?");
        binds.push(rusqlite::types::Value::Text(kind.to_string()));
    }
    if let Some(lang) = filter.language {
        sql.push_str(" AND lower(i.language) = lower(?)");
        binds.push(rusqlite::types::Value::Text(lang.to_string()));
    }
    if let Some(q) = filter.query {
        let fts_ids = search::find(c, q)?;
        if fts_ids.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = vec!["?"; fts_ids.len()].join(",");
        sql.push_str(&format!(" AND i.id IN ({placeholders})"));
        for id in fts_ids {
            binds.push(rusqlite::types::Value::Integer(id));
        }
    }
    sql.push_str(" ORDER BY i.updated DESC, i.id ASC");

    let mut stmt = c.prepare(&sql)?;
    Ok(stmt
        .query_map(params_from_iter(binds), |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

#[test]
fn stacked_tag_type_and_language_filters_match_exact_tokens() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = open(&dir.path().join("filters.db"))?;

    {
        let tx = c.transaction()?;
        let items = [
            ItemSeed {
                id: 1,
                kind: "snippet",
                title: "API client",
                tags: "api, db , group1",
                language: "Rust",
                body: "readFile2::<HTTP>()",
                created: NOW - 100,
                updated: NOW - 10,
                uses: 0,
                pinned: 0,
                deleted: None,
            },
            ItemSeed {
                id: 2,
                kind: "snippet",
                title: "SQL query",
                tags: " DB ,API, group10 ",
                language: "SQL",
                body: "SELECT 1;",
                created: NOW - 100,
                updated: NOW - 5,
                uses: 0,
                pinned: 0,
                deleted: None,
            },
            ItemSeed {
                id: 3,
                kind: "note",
                title: "API design",
                tags: "api, db",
                language: "Markdown",
                body: "readFile2 architecture",
                created: NOW - 100,
                updated: NOW - 2,
                uses: 0,
                pinned: 0,
                deleted: None,
            },
            ItemSeed {
                id: 4,
                kind: "snippet",
                title: "Rapid parser",
                tags: "rapid, api2, rusty",
                language: "Rusty",
                body: "not exact api or Rust",
                created: NOW - 100,
                updated: NOW - 1,
                uses: 0,
                pinned: 0,
                deleted: None,
            },
            ItemSeed {
                id: 5,
                kind: "snippet",
                title: "Literal wildcard",
                tags: "100%, c_lang",
                language: "Rust",
                body: "literal wildcards",
                created: NOW - 100,
                updated: NOW - 20,
                uses: 0,
                pinned: 0,
                deleted: None,
            },
            ItemSeed {
                id: 6,
                kind: "snippet",
                title: "Trashed match",
                tags: "api, db",
                language: "Rust",
                body: "readFile2 trashed",
                created: NOW - 100,
                updated: NOW,
                uses: 0,
                pinned: 0,
                deleted: Some(NOW),
            },
        ];
        for item in &items {
            insert_item(&tx, item)?;
        }
        tx.commit()?;
    }

    // Exact tag token matching prevents substring leaks (group1 vs group10, api vs rapid/api2).
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["group1"],
                kind: None,
                language: None,
                query: None,
            }
        )?,
        vec![1]
    );
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["API"],
                kind: None,
                language: None,
                query: None,
            }
        )?,
        vec![3, 2, 1]
    );
    // Duplicate/reordered tags use set-AND semantics.
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["db", "api", "API"],
                kind: None,
                language: None,
                query: None,
            }
        )?,
        vec![3, 2, 1]
    );
    // Stacked tags + kind.
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["api", "db"],
                kind: Some("snippet"),
                language: None,
                query: None,
            }
        )?,
        vec![2, 1]
    );
    // Stacked tags + kind + exact case-insensitive language (excludes Rusty and SQL and note).
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["api", "db"],
                kind: Some("snippet"),
                language: Some("rust"),
                query: None,
            }
        )?,
        vec![1]
    );
    // Stack FTS query on top of tag/type/language filters.
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["api", "db"],
                kind: Some("note"),
                language: None,
                query: Some("readFile"),
            }
        )?,
        vec![3]
    );
    // Wildcard & injection-like tags match literally, never broadening results.
    assert_eq!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["100%", "c_lang"],
                kind: Some("snippet"),
                language: Some("Rust"),
                query: None,
            }
        )?,
        vec![5]
    );
    for literal in ["%", "_", "' OR 1=1 --"] {
        assert!(
            find_with_filters(
                &c,
                &StackedFilter {
                    tags: &[literal],
                    kind: None,
                    language: None,
                    query: None,
                }
            )?
            .is_empty()
        );
    }
    // Impossible filter intersection yields empty.
    assert!(
        find_with_filters(
            &c,
            &StackedFilter {
                tags: &["api"],
                kind: Some("note"),
                language: Some("Rust"),
                query: None,
            }
        )?
        .is_empty()
    );
    integrity(&c)?;
    Ok(())
}

fn setup_trash_events(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE trash_seq(
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            next_event INTEGER NOT NULL
         ) STRICT;
         INSERT INTO trash_seq(singleton, next_event) VALUES (1, 1);
         CREATE TABLE trash_state(
            item_id INTEGER PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
            delete_event INTEGER NOT NULL UNIQUE
         ) STRICT;",
    )?;
    Ok(())
}

fn next_event(tx: &Connection) -> Result<i64> {
    let event: i64 = tx.query_row(
        "SELECT next_event FROM trash_seq WHERE singleton = 1",
        [],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE trash_seq SET next_event = ?1 WHERE singleton = 1",
        [event + 1],
    )?;
    Ok(event)
}

fn soft_delete(c: &mut Connection, id: i64, now: i64) -> Result<Option<i64>> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE items SET deleted = ?1 WHERE id = ?2 AND deleted IS NULL",
        params![now, id],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    let event = next_event(&tx)?;
    tx.execute(
        "INSERT INTO trash_state(item_id, delete_event) VALUES (?1, ?2)
         ON CONFLICT(item_id) DO UPDATE SET delete_event = excluded.delete_event",
        params![id, event],
    )?;
    tx.commit()?;
    Ok(Some(event))
}

#[derive(Debug, PartialEq, Eq)]
enum EventOutcome {
    Applied,
    IgnoredStale,
    RefusedExpired,
}

fn restore_by_event(
    c: &mut Connection,
    id: i64,
    expected_event: i64,
    now: i64,
) -> Result<EventOutcome> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row: Option<(Option<i64>, i64)> = tx
        .query_row(
            "SELECT i.deleted, t.delete_event
             FROM items i
             JOIN trash_state t ON t.item_id = i.id
             WHERE i.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((Some(deleted_at), active_event)) = row else {
        return Ok(EventOutcome::IgnoredStale);
    };
    if active_event != expected_event {
        return Ok(EventOutcome::IgnoredStale);
    }
    let cutoff = now - RETENTION;
    if deleted_at <= cutoff {
        return Ok(EventOutcome::RefusedExpired);
    }
    tx.execute("UPDATE items SET deleted = NULL WHERE id = ?1", [id])?;
    tx.execute("DELETE FROM trash_state WHERE item_id = ?1", [id])?;
    tx.commit()?;
    Ok(EventOutcome::Applied)
}

/// A deferred/retried delete action bound to an earlier delete event.
/// Ignored if that event is no longer active (item was restored or re-deleted under a newer event).
fn apply_redelete_by_event(
    c: &mut Connection,
    id: i64,
    expected_event: i64,
    deleted_at: i64,
) -> Result<EventOutcome> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let updated = tx.execute(
        "UPDATE items SET deleted = ?1
         WHERE id = ?2 AND deleted IS NOT NULL
           AND EXISTS (
               SELECT 1 FROM trash_state t
               WHERE t.item_id = items.id AND t.delete_event = ?3
           )",
        params![deleted_at, id, expected_event],
    )?;
    if updated == 0 {
        return Ok(EventOutcome::IgnoredStale);
    }
    tx.commit()?;
    Ok(EventOutcome::Applied)
}

fn search_trash(c: &Connection, query: &str, now: i64) -> Result<Vec<i64>> {
    let cutoff = now - RETENTION;
    let mut words = Vec::new();
    for word in query
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        words.push(format!("\"{}\"*", word.to_lowercase()));
        let mut start = 0;
        let mut prev = None;
        for (i, ch) in word.char_indices() {
            if prev.is_some_and(|p: char| {
                (p.is_lowercase() && ch.is_uppercase()) || p.is_numeric() != ch.is_numeric()
            }) {
                words.push(format!("\"{}\"*", word[start..i].to_lowercase()));
                start = i;
            }
            prev = Some(ch);
        }
        if start != 0 {
            words.push(format!("\"{}\"*", word[start..].to_lowercase()));
        }
    }
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let expr = words.join(" AND ");
    let mut stmt = c.prepare(
        "SELECT i.id FROM terms
         JOIN items i ON i.id = terms.rowid
         WHERE terms MATCH ?1 AND i.deleted IS NOT NULL AND i.deleted > ?2
         ORDER BY i.deleted DESC, i.id ASC",
    )?;
    Ok(stmt
        .query_map(params![expr, cutoff], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

#[test]
fn searchable_trash_exact_deadline_and_event_bound_restore() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("trash.db");
    let mut c = open(&db_path)?;
    setup_trash_events(&c)?;
    let mut v = Vault::default();
    v.setup(&c, PIN)?;

    {
        let tx = c.transaction()?;
        for (id, title, body) in [
            (1, "Survives One Sec", "trashNeedle survive boundary"),
            (2, "Exact Deadline", "trashNeedle exact boundary"),
            (3, "Past Deadline", "trashNeedle expired boundary"),
            (4, "Live Item", "trashNeedle live only"),
            (5, "Race Item", "raceNeedle undo token"),
        ] {
            insert_item(
                &tx,
                &ItemSeed {
                    id,
                    kind: "note",
                    title,
                    tags: "trash",
                    language: "Markdown",
                    body,
                    created: NOW - 100,
                    updated: NOW - 10,
                    uses: 0,
                    pinned: 0,
                    deleted: None,
                },
            )?;
        }
        v.insert(&tx, -10)?;
        v.insert(&tx, -20)?;
        v.insert(&tx, -30)?;
        tx.commit()?;
    }

    let check_now = NOW + RETENTION + 500;
    let cutoff = check_now - RETENTION;

    // Soft delete three ordinary items and three secrets around exact retention deadline.
    let ev1 = soft_delete(&mut c, 1, cutoff + 1)?.ok_or("missing ev1")?;
    let ev2 = soft_delete(&mut c, 2, cutoff)?.ok_or("missing ev2")?;
    let ev3 = soft_delete(&mut c, 3, cutoff - 1)?.ok_or("missing ev3")?;
    assert!(ev1 < ev2 && ev2 < ev3);
    c.execute(
        "UPDATE secrets SET deleted = ?1 WHERE id = -10",
        [cutoff + 1],
    )?;
    c.execute("UPDATE secrets SET deleted = ?1 WHERE id = -20", [cutoff])?;
    c.execute(
        "UPDATE secrets SET deleted = ?1 WHERE id = -30",
        [cutoff - 1],
    )?;

    // Live search sees only live item 4; Trash search at check_now sees only non-expired item 1.
    assert_eq!(search::find(&c, "trashNeedle")?, vec![4]);
    assert_eq!(search_trash(&c, "trashNeedle", check_now)?, vec![1]);
    // Secret markers must never appear in Trash search.
    assert!(search_trash(&c, vault::MARKER, check_now)?.is_empty());
    assert!(search_trash(&c, vault::LABEL, check_now)?.is_empty());

    // Exact deadline check for restore: cutoff + 1 allowed, cutoff and cutoff - 1 refused.
    assert_eq!(
        restore_by_event(&mut c, 2, ev2, check_now)?,
        EventOutcome::RefusedExpired
    );
    assert_eq!(
        restore_by_event(&mut c, 3, ev3, check_now)?,
        EventOutcome::RefusedExpired
    );
    // Item 1 at cutoff + 1 is still restorable right up to check_now.
    assert_eq!(
        restore_by_event(&mut c, 1, ev1, check_now)?,
        EventOutcome::Applied
    );
    assert_eq!(search::find(&c, "trashNeedle")?, vec![1, 4]);
    assert!(search_trash(&c, "trashNeedle", check_now)?.is_empty());

    // Purge removes exact-deadline and older rows from items, terms, and secrets.
    let purged = purge(&mut c, check_now)?;
    assert_eq!(purged, 4); // items 2, 3 and secrets -20, -30
    assert_eq!(
        count(&c, "SELECT count(*) FROM items WHERE id IN (2, 3)")?,
        0
    );
    assert_eq!(
        count(&c, "SELECT count(*) FROM terms WHERE rowid IN (2, 3)")?,
        0
    );
    assert_eq!(
        count(&c, "SELECT count(*) FROM secrets WHERE id IN (-20, -30)")?,
        0
    );
    assert_eq!(count(&c, "SELECT count(*) FROM secrets WHERE id = -10")?, 1);
    assert_eq!(count(&c, "SELECT count(*) FROM trash_state")?, 0);
    assert_fts_consistent(&c)?;

    // Event-bound restore ignoring stale re-delete and stale restore actions:
    let ev_first = soft_delete(&mut c, 5, check_now)?.ok_or("missing ev_first")?;
    assert!(search::find(&c, "raceNeedle")?.is_empty());
    assert_eq!(search_trash(&c, "raceNeedle", check_now)?, vec![5]);

    // First restore consumes ev_first.
    assert_eq!(
        restore_by_event(&mut c, 5, ev_first, check_now + 1)?,
        EventOutcome::Applied
    );
    assert_eq!(search::find(&c, "raceNeedle")?, vec![5]);

    // Duplicate restore with ev_first is ignored.
    assert_eq!(
        restore_by_event(&mut c, 5, ev_first, check_now + 2)?,
        EventOutcome::IgnoredStale
    );
    // Stale re-delete carrying consumed ev_first MUST NOT delete the restored live item!
    assert_eq!(
        apply_redelete_by_event(&mut c, 5, ev_first, check_now + 3)?,
        EventOutcome::IgnoredStale
    );
    assert_eq!(search::find(&c, "raceNeedle")?, vec![5]);

    // User deletes item 5 a second time -> strictly newer ev_second.
    let ev_second = soft_delete(&mut c, 5, check_now + 10)?.ok_or("missing ev_second")?;
    assert!(ev_second > ev_first);
    assert!(search::find(&c, "raceNeedle")?.is_empty());
    assert_eq!(search_trash(&c, "raceNeedle", check_now + 10)?, vec![5]);

    // Stale restore AND stale re-delete carrying ev_first are both ignored under ev_second.
    assert_eq!(
        restore_by_event(&mut c, 5, ev_first, check_now + 11)?,
        EventOutcome::IgnoredStale
    );
    assert_eq!(
        apply_redelete_by_event(&mut c, 5, ev_first, check_now + 999)?,
        EventOutcome::IgnoredStale
    );
    let current_deleted: i64 =
        c.query_row("SELECT deleted FROM items WHERE id = 5", [], |r| r.get(0))?;
    assert_eq!(current_deleted, check_now + 10);

    // Restore bound to the current ev_second succeeds cleanly.
    assert_eq!(
        restore_by_event(&mut c, 5, ev_second, check_now + 12)?,
        EventOutcome::Applied
    );
    assert_eq!(search::find(&c, "raceNeedle")?, vec![5]);
    assert!(search_trash(&c, "raceNeedle", check_now + 12)?.is_empty());

    // Advance 1 second past surviving secret -10's deadline and confirm purge removes it.
    assert_eq!(purge(&mut c, check_now + 1)?, 1);
    assert_eq!(count(&c, "SELECT count(*) FROM secrets WHERE id = -10")?, 0);
    assert_fts_consistent(&c)?;
    integrity(&c)?;
    residue(dir.path())?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutosaveMode {
    Enabled,
    Disabled,
}

#[derive(Debug, Clone)]
struct InFlightSave {
    rev: u64,
    body: String,
    updated_s: i64,
}

#[derive(Debug)]
struct AutosaveEngine {
    mode: AutosaveMode,
    item_id: i64,
    base_unix_s: i64,
    buffer: String,
    buffer_rev: u64,
    persisted_rev: u64,
    due_at_ms: Option<u64>,
    in_flight: Option<InFlightSave>,
    last_error: Option<String>,
    save_attempts: usize,
    save_successes: usize,
}

impl AutosaveEngine {
    fn new(mode: AutosaveMode, item_id: i64, base_unix_s: i64, initial_body: &str) -> Self {
        Self {
            mode,
            item_id,
            base_unix_s,
            buffer: initial_body.to_string(),
            buffer_rev: 0,
            persisted_rev: 0,
            due_at_ms: None,
            in_flight: None,
            last_error: None,
            save_attempts: 0,
            save_successes: 0,
        }
    }

    fn is_dirty(&self) -> bool {
        self.buffer_rev > self.persisted_rev
    }

    fn unix_at(&self, now_ms: u64) -> Result<i64> {
        let secs = i64::try_from(now_ms / 1_000)?;
        self.base_unix_s
            .checked_add(secs)
            .ok_or_else(|| "timestamp overflow".into())
    }

    fn edit(&mut self, now_ms: u64, next_body: &str) {
        self.buffer = next_body.to_string();
        self.buffer_rev += 1;
        if self.mode == AutosaveMode::Enabled {
            self.due_at_ms = Some(now_ms + AUTOSAVE_MS);
        }
    }

    fn poll_timer(&mut self, now_ms: u64) -> Result<bool> {
        if self.mode != AutosaveMode::Enabled
            || self.in_flight.is_some()
            || !self.is_dirty()
            || !self.due_at_ms.is_some_and(|due| now_ms >= due)
        {
            return Ok(false);
        }
        self.due_at_ms = None;
        self.in_flight = Some(InFlightSave {
            rev: self.buffer_rev,
            body: self.buffer.clone(),
            updated_s: self.unix_at(now_ms)?,
        });
        Ok(true)
    }

    fn complete_in_flight(&mut self, c: &mut Connection, now_ms: u64) -> Result<()> {
        let Some(flight) = self.in_flight.take() else {
            return Ok(());
        };
        self.save_attempts += 1;
        match save(c, self.item_id, &flight.body, flight.updated_s) {
            Ok(_) => {
                self.save_successes += 1;
                self.persisted_rev = flight.rev;
                self.last_error = None;
                // Keep dirty work queued if edits landed while this save was in flight.
                if self.is_dirty() && self.mode == AutosaveMode::Enabled && self.due_at_ms.is_none()
                {
                    self.due_at_ms = Some(now_ms + AUTOSAVE_MS);
                }
                Ok(())
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                if self.mode == AutosaveMode::Enabled && self.due_at_ms.is_none() {
                    self.due_at_ms = Some(now_ms + AUTOSAVE_MS);
                }
                Err(err)
            }
        }
    }

    fn shutdown(&mut self, c: &mut Connection, now_ms: u64) -> Result<()> {
        // Drain any in-flight save first.
        if self.in_flight.is_some() {
            self.complete_in_flight(c, now_ms)?;
        }
        // Flush any newer dirty edits immediately without waiting for the 1-second timer.
        if self.is_dirty() {
            self.due_at_ms = None;
            self.in_flight = Some(InFlightSave {
                rev: self.buffer_rev,
                body: self.buffer.clone(),
                updated_s: self.unix_at(now_ms)?,
            });
            self.complete_in_flight(c, now_ms)?;
        }
        Ok(())
    }
}

fn read_body(c: &Connection, id: i64) -> Result<String> {
    Ok(c.query_row("SELECT body FROM items WHERE id = ?1", [id], |r| r.get(0))?)
}

#[test]
fn enabled_autosave_virtual_timer_handles_in_flight_edits_failures_and_shutdown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("autosave.db");
    let mut c = open(&db_path)?;

    insert_item(
        &c,
        &ItemSeed {
            id: 1,
            kind: "note",
            title: "Draft",
            tags: "work",
            language: "Markdown",
            body: "seedToken",
            created: NOW,
            updated: NOW,
            uses: 0,
            pinned: 0,
            deleted: None,
        },
    )?;

    // Disabled autosave does not start saves on timer advance.
    let mut disabled = AutosaveEngine::new(AutosaveMode::Disabled, 1, NOW, "seedToken");
    disabled.edit(0, "disabledEdit");
    assert!(!disabled.poll_timer(5_000)?);
    assert_eq!(read_body(&c, 1)?, "seedToken");

    // Enabled autosave with 1-second virtual debounce timer.
    let mut engine = AutosaveEngine::new(AutosaveMode::Enabled, 1, NOW, "seedToken");

    // 1. Debounce coalesces rapid edits into one SQLite write at exact 1000 ms after last edit.
    engine.edit(0, "draftV1");
    assert!(!engine.poll_timer(500)?);
    engine.edit(600, "draftV2");
    assert!(!engine.poll_timer(1_000)?); // Old deadline ignored.
    assert!(!engine.poll_timer(1_599)?); // 1 ms before new deadline.
    assert_eq!(read_body(&c, 1)?, "seedToken");
    assert!(engine.poll_timer(1_600)?);
    engine.complete_in_flight(&mut c, 1_650)?;
    assert_eq!(engine.save_successes, 1);
    assert!(!engine.is_dirty());
    assert_eq!(read_body(&c, 1)?, "draftV2");
    assert_eq!(search::find(&c, "draftV2")?, vec![1]);
    assert!(search::find(&c, "draftV1")?.is_empty());

    // 2. Dirty edit arriving DURING an in-flight save stays queued and flushes after its own timer.
    engine.edit(2_000, "draftV3");
    assert!(engine.poll_timer(3_000)?);
    engine.edit(3_200, "draftV4"); // Arrives while draftV3 is in flight.
    assert!(!engine.poll_timer(3_300)?); // Cannot start second concurrent save.
    engine.complete_in_flight(&mut c, 3_400)?;
    assert_eq!(read_body(&c, 1)?, "draftV3");
    assert_eq!(search::find(&c, "draftV3")?, vec![1]);
    assert!(engine.is_dirty()); // draftV4 is still dirty!
    assert_eq!(engine.persisted_rev, 3);
    assert_eq!(engine.buffer_rev, 4);
    assert!(!engine.poll_timer(4_199)?);
    assert!(engine.poll_timer(4_200)?);
    engine.complete_in_flight(&mut c, 4_250)?;
    assert!(!engine.is_dirty());
    assert_eq!(read_body(&c, 1)?, "draftV4");
    assert_eq!(search::find(&c, "draftV4")?, vec![1]);
    assert!(search::find(&c, "draftV3")?.is_empty());

    // 3. Failed flush preserves dirty state, rolls back DB/FTS, and retries after 1s.
    c.execute_batch(
        "CREATE TEMP TRIGGER fail_autosave AFTER UPDATE ON items
         BEGIN SELECT RAISE(ABORT, 'injected autosave flush error'); END;",
    )?;
    engine.edit(5_000, "draftV5");
    assert!(engine.poll_timer(6_000)?);
    assert!(engine.complete_in_flight(&mut c, 6_050).is_err());
    assert!(engine.is_dirty());
    assert_eq!(engine.persisted_rev, 4);
    assert!(engine.last_error.is_some());
    assert_eq!(read_body(&c, 1)?, "draftV4");
    assert_eq!(search::find(&c, "draftV4")?, vec![1]);
    assert!(search::find(&c, "draftV5")?.is_empty());

    // Edit during retry backoff supersedes draftV5 and succeeds once fault clears.
    assert!(!engine.poll_timer(6_400)?);
    engine.edit(6_500, "draftV6");
    c.execute_batch("DROP TRIGGER temp.fail_autosave")?;
    assert!(!engine.poll_timer(7_499)?);
    assert!(engine.poll_timer(7_500)?);
    engine.complete_in_flight(&mut c, 7_550)?;
    assert!(!engine.is_dirty());
    assert!(engine.last_error.is_none());
    assert_eq!(read_body(&c, 1)?, "draftV6");
    assert_eq!(search::find(&c, "draftV6")?, vec![1]);
    assert!(search::find(&c, "draftV5")?.is_empty());

    // 4. Shutdown with in-flight save + newer dirty edit: failure preserves dirty state,
    //    retry drains and commits latest revision durably across reopen.
    engine.edit(8_000, "draftV7");
    assert!(engine.poll_timer(9_000)?);
    engine.edit(9_100, "draftV8");

    c.execute_batch(
        "CREATE TEMP TRIGGER fail_shutdown AFTER UPDATE ON items
         BEGIN SELECT RAISE(ABORT, 'injected shutdown flush error'); END;",
    )?;
    assert!(engine.shutdown(&mut c, 9_200).is_err());
    assert!(engine.is_dirty());
    assert_eq!(engine.persisted_rev, 6);
    assert_eq!(read_body(&c, 1)?, "draftV6");
    assert!(search::find(&c, "draftV8")?.is_empty());

    c.execute_batch("DROP TRIGGER temp.fail_shutdown")?;
    engine.shutdown(&mut c, 9_300)?;
    assert!(!engine.is_dirty());
    assert_eq!(engine.persisted_rev, engine.buffer_rev);
    assert!(engine.in_flight.is_none());
    assert!(engine.last_error.is_none());
    drop(c);

    // Reopen and confirm final revision and FTS index are durably persisted.
    let reopened = open(&db_path)?;
    assert_eq!(read_body(&reopened, 1)?, "draftV8");
    assert_eq!(search::find(&reopened, "draftV8")?, vec![1]);
    assert!(search::find(&reopened, "draftV7")?.is_empty());
    assert!(search::find(&reopened, "draftV6")?.is_empty());
    assert_fts_consistent(&reopened)?;
    integrity(&reopened)?;
    Ok(())
}
