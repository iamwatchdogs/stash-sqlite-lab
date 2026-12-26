pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub mod diagnostics;
pub mod search;
pub mod stress;
pub mod transfer;
pub mod variants;
pub mod vault;
use rusqlite::{Connection, params};
use std::{path::Path, time::Duration};
pub const RETENTION: i64 = 30 * 86400;
pub const NOW: i64 = 1_800_000_000;
pub const PAGE: i64 = 50;
pub const LIST: &str =
    "SELECT id,title FROM items WHERE deleted IS NULL ORDER BY updated DESC,id LIMIT 50 OFFSET ?1";
pub const SAVE_UPDATE: &str =
    "UPDATE items SET body=?1, updated=?2 WHERE id=?3 AND deleted IS NULL AND body<>?1";
pub const PURGE_SELECT_ITEMS: &str = "SELECT id FROM items WHERE deleted<=?";
pub const PURGE_DELETE_ITEMS: &str = "DELETE FROM items WHERE deleted<=?";
pub const PURGE_DELETE_SECRETS: &str = "DELETE FROM secrets WHERE deleted<=?";
pub fn open(path: &Path) -> Result<Connection> {
    let mut c = Connection::open(path)?;
    if rusqlite::version_number() < 3051003 {
        return Err("SQLite WAL fix required".into());
    }
    c.busy_timeout(Duration::from_millis(500))?;
    let v: i64 = c.query_one("PRAGMA user_version", [], |r| r.get(0))?;
    let app: i64 = c.query_one("PRAGMA application_id", [], |r| r.get(0))?;
    if v > 1
        || (v == 1 && app != 1398030664)
        || (v == 0
            && (app != 0
                || c.query_one("SELECT count(*) FROM sqlite_schema", [], |r| {
                    r.get::<_, i64>(0)
                })? != 0))
    {
        return Err("unsupported database".into());
    }
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")?;
    if v == 0 {
        let tx = c.transaction()?;
        for sql in [
            include_str!("../sql/schema.sql"),
            include_str!("../sql/search.sql"),
            include_str!("../sql/vault.sql"),
        ] {
            tx.execute_batch(sql)?
        }
        tx.commit()?;
    }
    Ok(c)
}
pub fn seed(c: &mut Connection, n: i64, v: &mut vault::Vault) -> Result<()> {
    let tx = c.transaction()?;
    for id in 1..=n {
        if id % 10 == 0 {
            v.insert(&tx, -id)?;
            continue;
        }
        let snippet = id % 2 == 0;
        let (kind, lang, source) = if snippet {
            (
                "snippet",
                "Rust",
                "let foo_bar = readFile2::<HTTP>(x)?; // C++ %_*\n",
            )
        } else {
            ("note", "", "# Café notes\nPlan daily release with team.\n")
        };
        let mut body = source.repeat(if id % 101 == 0 {
            256
        } else {
            1 + usize::try_from(id % 12)?
        });
        if id % 97 == 0 {
            body.push_str(" rareNeedle")
        }
        tx.execute(
            "INSERT INTO items VALUES(?,?,?,?,'fixture',?,?,?,?,?,?,?)",
            params![
                id,
                kind,
                format!("Entry {id}"),
                format!("group{}", id % 23),
                lang,
                body,
                NOW - id,
                NOW - id / 3,
                id % 17,
                id % 19 == 0,
                (id % 13 == 0).then_some(NOW - id)
            ],
        )?;
        search::index(&tx, id)?;
    }
    tx.commit()?;
    Ok(())
}
pub fn save(c: &mut Connection, id: i64, body: &str, now: i64) -> Result<usize> {
    let tx = c.transaction()?;
    let changed = tx.execute(SAVE_UPDATE, params![body, now, id])?;
    if changed > 0 {
        search::index(&tx, id)?
    }
    tx.commit()?;
    Ok(changed)
}
pub fn purge(c: &mut Connection, now: i64) -> Result<usize> {
    let tx = c.transaction()?;
    let cutoff = now - RETENTION;
    let ids = tx
        .prepare(PURGE_SELECT_ITEMS)?
        .query_map([cutoff], |r| r.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let count =
        tx.execute(PURGE_DELETE_ITEMS, [cutoff])? + tx.execute(PURGE_DELETE_SECRETS, [cutoff])?;
    for id in ids {
        search::index(&tx, id)?
    }
    tx.commit()?;
    Ok(count)
}
pub fn integrity(c: &Connection) -> Result<()> {
    let status: String = c.query_one("PRAGMA integrity_check", [], |r| r.get(0))?;
    if status != "ok" || c.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("integrity violation".into());
    }
    Ok(())
}
pub fn residue(dir: &Path) -> Result<()> {
    for entry in dir.read_dir()? {
        let path = entry?.path();
        if path.is_file() {
            let bytes = std::fs::read(path)?;
            for marker in [vault::MARKER, vault::LABEL] {
                if bytes.windows(marker.len()).any(|w| w == marker.as_bytes()) {
                    return Err("secret residue".into());
                }
            }
        }
    }
    Ok(())
}
