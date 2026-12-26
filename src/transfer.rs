use crate::Result;
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
    params,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub fn backup(c: &Connection, path: &Path) -> Result<()> {
    let temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing parent")?)?;
    c.backup("main", temp.path(), rusqlite::backup::NO_PROGRESS)?;
    {
        let snapshot = Connection::open(temp.path())?;
        snapshot.execute_batch("PRAGMA journal_mode=DELETE")?;
        crate::integrity(&snapshot)?;
    }
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    Ok(())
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
}
