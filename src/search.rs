use crate::{PAGE, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use zeroize::Zeroizing;

const MATCHES: &str = "SELECT i.id,i.updated,terms.heading FROM terms
    JOIN items i ON i.id=terms.rowid WHERE terms MATCH ?1 AND i.deleted IS NULL";
const RECENT: &str = "SELECT id FROM items WHERE deleted IS NULL ORDER BY updated DESC,id LIMIT ?1";

fn tokens(text: &str) -> Zeroizing<Vec<String>> {
    let mut out = Zeroizing::new(Vec::new());
    for word in text
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        out.push(word.to_lowercase());
        let mut start = 0;
        let mut prev = None;
        for (i, ch) in word.char_indices() {
            if prev.is_some_and(|p: char| {
                (p.is_lowercase() && ch.is_uppercase()) || p.is_numeric() != ch.is_numeric()
            }) {
                out.push(word[start..i].to_lowercase());
                start = i;
            }
            prev = Some(ch);
        }
        if start != 0 {
            out.push(word[start..].to_lowercase());
        }
    }
    out
}

// Only generated alphanumeric terms can enter the FTS grammar.
fn expression(words: &[String]) -> String {
    words
        .iter()
        .map(|w| format!("\"{w}\"*"))
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// Call inside the transaction that modified the ordinary item.
pub fn index(c: &Connection, id: i64) -> Result<()> {
    let fields = c
        .query_row(
            "SELECT title || ' ' || tags, description || ' ' || language || ' ' || body
         FROM items WHERE id=?1",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    c.execute("DELETE FROM terms WHERE rowid=?1", [id])?;
    if let Some((heading, detail)) = fields {
        c.execute(
            "INSERT INTO terms(rowid,heading,detail) VALUES(?1,?2,?3)",
            params![id, tokens(&heading).join(" "), tokens(&detail).join(" ")],
        )?;
    }
    Ok(())
}

/// Score eligible fields only. Never pass a secret value here.
pub fn score(primary: &str, secondary: &str, q: &str) -> Option<i64> {
    let words = tokens(q);
    if words.is_empty() {
        return q.trim().is_empty().then_some(0);
    }
    let heading = tokens(primary);
    let detail = tokens(secondary);
    let mut hits = 0;
    for w in words.iter() {
        if heading.iter().any(|t| t.starts_with(w)) {
            hits += 1;
        } else if !detail.iter().any(|t| t.starts_with(w)) {
            return None;
        }
    }
    Some(hits)
}

fn heading_hits(words: &[String], heading: &str) -> usize {
    words
        .iter()
        .filter(|w| {
            heading
                .split_whitespace()
                .any(|s| s.starts_with(w.as_str()))
        })
        .count()
}

/// Recreate an empty `terms` FTS table with prefix indexes 2, 3, and 4 when `variant == "prefix"`.
/// All other variants are a no-op.
pub fn configure(c: &Connection, variant: &str) -> Result<()> {
    if variant != "prefix" {
        return Ok(());
    }
    c.execute_batch("SAVEPOINT configure_terms_prefix;")?;
    let result = (|| -> Result<()> {
        let populated: bool =
            c.query_row("SELECT EXISTS(SELECT 1 FROM terms)", [], |r| r.get(0))?;
        if populated {
            return Err("cannot reconfigure non-empty terms table".into());
        }
        c.execute_batch(
            "DROP TABLE terms;
             CREATE VIRTUAL TABLE terms USING fts5(heading, detail, tokenize='ascii', prefix='2 3 4');",
        )?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            c.execute_batch("RELEASE SAVEPOINT configure_terms_prefix;")?;
            Ok(())
        }
        Err(err) => {
            let _ = c.execute_batch(
                "ROLLBACK TO SAVEPOINT configure_terms_prefix; RELEASE SAVEPOINT configure_terms_prefix;",
            );
            Err(err)
        }
    }
}

pub fn find(c: &Connection, q: &str) -> Result<Vec<i64>> {
    if q.trim().is_empty() {
        return Ok(c
            .prepare(RECENT)?
            .query_map([PAGE], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?);
    }
    let words = tokens(q);
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = c.prepare(MATCHES)?;
    let mut rows = stmt.query([expression(&words)])?;
    let mut ranked = Vec::new();
    while let Some(row) = rows.next()? {
        let heading: String = row.get(2)?;
        let hits = heading_hits(&words, &heading);
        ranked.push((
            Reverse(hits),
            Reverse(row.get::<_, i64>(1)?),
            row.get::<_, i64>(0)?,
        ));
    }
    ranked.sort_unstable();
    Ok(ranked
        .into_iter()
        .take(usize::try_from(PAGE)?)
        .map(|(_, _, id)| id)
        .collect())
}

/// Same ranking semantics as `find`, maintaining a bounded top-`PAGE` max-heap.
pub fn bounded(c: &Connection, q: &str) -> Result<Vec<i64>> {
    if q.trim().is_empty() {
        return Ok(c
            .prepare(RECENT)?
            .query_map([PAGE], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?);
    }
    let words = tokens(q);
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let limit = usize::try_from(PAGE)?;
    if limit == 0 {
        return Ok(Vec::new());
    }
    let max_hits = words.len();
    let mut stmt = c.prepare(MATCHES)?;
    let mut rows = stmt.query([expression(&words)])?;
    // BinaryHeap is a max-heap, so the root holds the worst entry under (Reverse(hits), Reverse(updated), id).
    let mut heap: BinaryHeap<(Reverse<usize>, Reverse<i64>, i64)> =
        BinaryHeap::with_capacity(limit);
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let updated: i64 = row.get(1)?;
        if heap.len() == limit
            && let Some(&(Reverse(worst_hits), worst_updated, worst_id)) = heap.peek()
            && worst_hits == max_hits
            && (Reverse(updated), id) >= (worst_updated, worst_id)
        {
            continue;
        }
        let heading = row.get_ref(2)?.as_str()?;
        let candidate = (Reverse(heading_hits(&words, heading)), Reverse(updated), id);
        if heap.len() < limit {
            heap.push(candidate);
        } else if let Some(mut worst) = heap.peek_mut()
            && candidate < *worst
        {
            *worst = candidate;
        }
    }
    Ok(heap
        .into_sorted_vec()
        .into_iter()
        .map(|(_, _, id)| id)
        .collect())
}

pub fn plan(c: &Connection, q: &str) -> Result<Vec<String>> {
    let sql = if q.trim().is_empty() { RECENT } else { MATCHES };
    let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
    Ok(stmt
        .query_map([expression(&tokens(q))], |row| row.get(3))?
        .collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_operators_match_as_literal_prefixes() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE items(id INTEGER PRIMARY KEY,title,tags,description,language,body,updated,deleted);
            INSERT INTO items VALUES
            (1,'readFile2','db','','Rust','a',1,NULL),
            (2,'other','db','','Rust','read_file2',5,NULL),
            (3,'readFile2','db','','Rust','a',6,4);")?;
        c.execute_batch(include_str!("../sql/search.sql"))?;
        for id in 1..=3 {
            index(&c, id)?;
        }
        for q in ["file db", "2 RUST", "\"file\" *"] {
            assert_eq!(find(&c, q)?, [1, 2]);
            assert_eq!(
                score("readFile2 db", "Rust a", q),
                Some(1 + i64::from(q == "file db"))
            );
        }
        assert_eq!(find(&c, "readfi")?, [1]);
        assert_eq!(find(&c, "  ")?, [2, 1]);
        for q in ["*", "file OR missing", "' ; DROP TABLE items; --"] {
            assert!(find(&c, q)?.is_empty());
            assert_eq!(score("readFile2 db", "Rust a", q), None);
        }
        c.execute("DELETE FROM items WHERE id=1", [])?;
        index(&c, 1)?;
        assert_eq!(
            c.query_row("SELECT count(*) FROM terms WHERE rowid=1", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    fn terms_sql(c: &Connection) -> Result<String> {
        Ok(c.query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='terms'",
            [],
            |r| r.get(0),
        )?)
    }

    #[test]
    fn configure_prefix_recreates_only_empty_terms_table() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch(
            "CREATE TABLE items(id INTEGER PRIMARY KEY,title,tags,description,language,body,updated,deleted);",
        )?;
        c.execute_batch(include_str!("../sql/search.sql"))?;

        for variant in ["", "baseline", "bounded", "other"] {
            configure(&c, variant)?;
            assert!(!terms_sql(&c)?.contains("prefix="));
        }

        configure(&c, "prefix")?;
        let sql = terms_sql(&c)?;
        assert!(sql.contains("prefix='2 3 4'"), "unexpected sql: {sql}");

        // Idempotent while empty.
        configure(&c, "prefix")?;
        assert!(terms_sql(&c)?.contains("prefix='2 3 4'"));

        // Non-empty terms must refuse reconfiguration without losing rows.
        c.execute(
            "INSERT INTO items VALUES(1,'readFile2','db','','Rust','body',10,NULL)",
            [],
        )?;
        index(&c, 1)?;
        assert!(configure(&c, "prefix").is_err());
        assert_eq!(find(&c, "read")?, [1]);
        configure(&c, "baseline")?;
        assert_eq!(find(&c, "read")?, [1]);
        Ok(())
    }

    fn populate_parity_fixture(c: &Connection) -> Result<()> {
        c.execute_batch(
            "CREATE TABLE items(id INTEGER PRIMARY KEY,title,tags,description,language,body,updated,deleted);",
        )?;
        c.execute_batch(include_str!("../sql/search.sql"))?;
        Ok(())
    }

    fn seed_parity_rows(c: &Connection) -> Result<()> {
        let mut insert = c.prepare("INSERT INTO items VALUES(?,?,?,?,?,?,?,?)")?;
        // Over PAGE (50) matching rows with heading/detail variation, ties, Unicode, identifiers, and punctuation.
        for id in 1..=90i64 {
            let (title, tags, desc, lang, body, updated, deleted) = match id % 6 {
                0 => (
                    "Café readFile2",
                    "db naïve",
                    "C++ %_* (a+b)",
                    "Rust",
                    "read_file2 HTTPServerV2 日本語 über Straße",
                    100 + (id / 12),
                    None,
                ),
                1 => (
                    "other",
                    "group",
                    "café résumé",
                    "Rust",
                    "readFile2 foo_bar a1b2c3 αβγδ",
                    150 + (id / 12),
                    None,
                ),
                2 => (
                    "read_file2 note",
                    "rust db",
                    "quote \"x\"* OR AND NOT NEAR",
                    "Markdown",
                    "東京 readFile2 col:bar ^prefix",
                    100 + (id / 12),
                    None,
                ),
                3 => (
                    "HTTPServerV2",
                    "api",
                    "getURLPath9",
                    "Rust",
                    "camelCase snake_case file db café",
                    120, // Deliberate wide tie block on updated=120
                    None,
                ),
                4 => (
                    "readFile2",
                    "db",
                    "desc",
                    "Rust",
                    "café extra",
                    120, // Deliberate tie with id%6==3 rows
                    None,
                ),
                _ => (
                    "readFile2 stale",
                    "db",
                    "deleted row",
                    "Rust",
                    "café 日本語",
                    999,
                    Some(500),
                ),
            };
            insert.execute(params![id, title, tags, desc, lang, body, updated, deleted])?;
            index(c, id)?;
        }
        drop(insert);

        // Truly stale orphan row in terms whose backing item was hard-deleted without calling index().
        c.execute(
            "INSERT INTO items VALUES(1000,'readFile2 orphan','db','','Rust','café',9999,NULL)",
            [],
        )?;
        index(c, 1000)?;
        c.execute("DELETE FROM items WHERE id=1000", [])?;

        // Updated row: old token must no longer match after re-indexing.
        c.execute(
            "INSERT INTO items VALUES(1001,'uniqueBefore','db','','Rust','body',5000,NULL)",
            [],
        )?;
        index(c, 1001)?;
        c.execute("UPDATE items SET title='uniqueAfter' WHERE id=1001", [])?;
        index(c, 1001)?;
        Ok(())
    }

    #[test]
    fn prefix_and_bounded_match_baseline_across_edge_cases() -> Result<()> {
        let base = Connection::open_in_memory()?;
        populate_parity_fixture(&base)?;
        seed_parity_rows(&base)?;

        let pref = Connection::open_in_memory()?;
        populate_parity_fixture(&pref)?;
        configure(&pref, "prefix")?;
        seed_parity_rows(&pref)?;

        let queries = [
            "",
            "   ",
            "\t\n",
            "r",
            "re",
            "rea",
            "read",
            "readf",
            "readfi",
            "file",
            "file db",
            "file file",
            "2 RUST",
            "http server v2",
            "get url 9",
            "a1 b2 c3",
            "ca",
            "caf",
            "café",
            "CAFÉ",
            "naï",
            "rés",
            "日本",
            "東京",
            "üb",
            "straß",
            "αβ",
            "\"file\" *",
            "file OR missing",
            "file AND db",
            "NOT file",
            "NEAR file",
            "col:bar",
            "^pref",
            "(a+b)",
            "C++",
            "foo\0bar",
            "***",
            "---",
            "\"\"\"",
            "()",
            "' ; DROP TABLE items; --",
            "uniqueBefore",
            "uniqueAfter",
            "orphan",
        ];

        for q in queries {
            let expected = find(&base, q)?;
            assert_eq!(
                bounded(&base, q)?,
                expected,
                "bounded base mismatch for {q:?}"
            );
            assert_eq!(find(&pref, q)?, expected, "prefix find mismatch for {q:?}");
            assert_eq!(
                bounded(&pref, q)?,
                expected,
                "prefix bounded mismatch for {q:?}"
            );
            assert!(expected.len() <= usize::try_from(PAGE)?);
            assert!(!expected.contains(&1000), "orphan row leaked for {q:?}");
        }

        // Verify stale/soft-deleted rows and replaced token never appear.
        assert!(find(&base, "stale")?.is_empty());
        assert!(bounded(&pref, "stale")?.is_empty());
        assert!(find(&base, "uniqueBefore")?.is_empty());
        assert_eq!(bounded(&pref, "uniqueAfter")?, [1001]);

        // Verify exact tie-breaking (hits DESC, updated DESC, id ASC).
        let tied = bounded(&pref, "readFile2 db")?;
        assert!(tied.len() >= 10);
        assert_eq!(tied, find(&base, "readFile2 db")?);
        assert_eq!(tied[0], 4);
        assert_eq!(tied[1], 10);
        assert_eq!(tied[2], 16);
        Ok(())
    }
}
