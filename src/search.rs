use crate::{PAGE, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::cmp::Reverse;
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
        let hits = words
            .iter()
            .filter(|w| {
                heading
                    .split_whitespace()
                    .any(|s| s.starts_with(w.as_str()))
            })
            .count();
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
}
