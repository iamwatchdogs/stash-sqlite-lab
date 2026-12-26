use rusqlite::Connection;
use serde_json::{Value, json};
use stash_sqlite_lab::*;
use std::{fs, time::Instant};
fn sample<T>(count: usize, mut work: impl FnMut() -> Result<T>) -> Result<Value> {
    let mut us = Vec::new();
    let start = Instant::now();
    for _ in 0..count {
        let t = Instant::now();
        std::hint::black_box(work()?);
        us.push(t.elapsed().as_secs_f64() * 1e6)
    }
    let elapsed = start.elapsed().as_secs_f64();
    us.sort_by(f64::total_cmp);
    let p = |pct: usize| us[(pct * count).div_ceil(100) - 1];
    Ok(
        json!({"n":count,"p50_us":p(50),"p95_us":p(95),"p99_us":p(99),"ops_s":f64::from(u32::try_from(count)?)/elapsed}),
    )
}
fn list(c: &Connection, offset: i64) -> Result<Vec<(i64, String)>> {
    Ok(c.prepare(LIST)?
        .query_map([offset], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}
fn rss() -> Result<usize> {
    Ok(memory_stats::memory_stats()
        .ok_or("RSS unavailable")?
        .physical_mem)
}
fn profile(n: i64, reps: usize) -> Result<Value> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("main.db");
    let mut vault = vault::Vault::default();
    let mut c = open(&path)?;
    vault.setup(&c, "0042")?;
    let seed_time = sample(1, || seed(&mut c, n, &mut vault))?;
    vault.lock();
    drop(c);
    let startup = || -> Result<_> {
        let mut db = open(&path)?;
        purge(&mut db, NOW)?;
        list(&db, 0)
    };
    let first = sample(1, startup)?;
    let warm = sample(5, startup)?;
    let mut c = open(&path)?;
    let plan = c
        .prepare(&format!("EXPLAIN QUERY PLAN {LIST}"))?
        .query_map([0], |r| r.get::<_, String>(3))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let search_plan = search::plan(&c, "file")?;
    if !search_plan.iter().any(|s| s.contains("VIRTUAL TABLE")) {
        return Err("missing FTS plan".into());
    }
    let mut out = json!({"n":n,"sqlite":rusqlite::version(),"seed":seed_time,"reopen_first":first,"warm":warm,"list_plan":plan,"search_plan":search_plan,"rss_start":rss()?});
    out["list"] = sample(reps, || list(&c, n / 2))?;
    out["common"] = sample(reps, || search::find(&c, "file"))?;
    out["rare"] = sample(reps, || search::find(&c, "rareNeed"))?;
    if n > 0 {
        out["open"] = sample(reps, || {
            Ok(c.query_one("SELECT body FROM items WHERE id=1", [], |r| {
                r.get::<_, String>(0)
            })?)
        })?;
        let mut revision = 0;
        out["save"] = sample(reps, || {
            revision += 1;
            save(&mut c, 1, &format!("draft {revision}"), NOW + revision)
        })?;
    }
    out["unlock"] = sample(3, || {
        vault.lock();
        vault.unlock(&c, "0042")
    })?;
    out["private"] = sample(3, || vault.find(&c, vault::LABEL))?;
    if !vault.find(&c, vault::MARKER)?.is_empty() {
        return Err("value searchable".into());
    }
    vault.lock();
    let snap = dir.path().join("snap");
    out["backup"] = sample(1, || transfer::backup(&c, &snap))?;
    let mut dest = open(&dir.path().join("restored"))?;
    out["restore"] = sample(1, || transfer::restore(&snap, &mut dest))?;
    integrity(&dest)?;
    integrity(&c)?;
    if list(&c, 0)? != list(&dest, 0)? {
        return Err("snapshot mismatch".into());
    }
    out["rss_end"] = json!(rss()?);
    out["db_bytes"] = json!(fs::metadata(&path)?.len());
    out["wal_bytes"] = json!(fs::metadata(path.with_extension("db-wal")).map_or(0, |m| m.len()));
    residue(dir.path())?;
    Ok(out)
}
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let n = args.next().unwrap_or_else(|| "10000".into()).parse()?;
    let reps = args.next().unwrap_or_else(|| "30".into()).parse()?;
    if reps == 0 || n < 0 {
        return Err("invalid profile parameters".into());
    }
    println!("{}", profile(n, reps)?);
    Ok(())
}
