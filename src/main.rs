use serde_json::{Value, json};
use stash_sqlite_lab::{variants::Variant, *};
use std::time::Instant;

fn sample<T>(count: usize, mut work: impl FnMut() -> Result<T>) -> Result<Value> {
    let mut raw_us = Vec::with_capacity(count);
    let start = Instant::now();
    for _ in 0..count {
        let t = Instant::now();
        std::hint::black_box(work()?);
        raw_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let mut sorted = raw_us.clone();
    sorted.sort_by(f64::total_cmp);
    let p = |pct: usize| sorted[(pct * count).div_ceil(100) - 1];
    Ok(json!({
        "n": count,
        "p50_us": p(50),
        "p95_us": p(95),
        "p99_us": p(99),
        "ops_s": f64::from(u32::try_from(count)?) / elapsed,
        "raw_us": raw_us,
    }))
}

fn rss() -> Result<usize> {
    Ok(memory_stats::memory_stats()
        .ok_or("RSS unavailable")?
        .physical_mem)
}

fn profile(n: i64, reps: usize, variant: Variant) -> Result<Value> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("main.db");
    let mut vault = vault::Vault::default();
    let mut c = variants::open_variant(&path, variant)?;
    if variant == Variant::Prefix {
        search::configure(&c, variant.as_str())?;
    }
    vault.setup(&c, "0042")?;
    let seed_time = sample(1, || seed(&mut c, n, &mut vault))?;
    let seed_checkpoint = if variant == Variant::Checkpoint {
        let wal_before = variants::file_len(&variants::sidecar_path(&path, "-wal"));
        let res = variants::wal_checkpoint_truncate(&c)?;
        let wal_after = variants::file_len(&variants::sidecar_path(&path, "-wal"));
        Some(json!({
            "busy": res.busy,
            "log": res.log,
            "checkpointed": res.checkpointed,
            "elapsed_us": res.elapsed_us,
            "wal_bytes_before": wal_before,
            "wal_bytes_after": wal_after,
        }))
    } else {
        None
    };
    vault.lock();
    drop(c);

    let startup = || -> Result<_> {
        let mut db = variants::open_variant(&path, variant)?;
        purge(&mut db, NOW)?;
        if variant == Variant::Prepared {
            variants::list_prepared(&db, 0)
        } else {
            variants::list_plain(&db, 0)
        }
    };
    let first = sample(1, startup)?;
    let warm = sample(5, startup)?;

    let mut c = variants::open_variant(&path, variant)?;
    let settings = variants::read_settings(&c, variant)?;
    let offset = n / 2;
    let (cursor, list_cursor_json) = if variant == Variant::Seek {
        let cur_start = Instant::now();
        let cur = variants::cursor_at(&c, offset)?;
        let lookup_us = cur_start.elapsed().as_secs_f64() * 1e6;
        let meta = match cur {
            Some(cval) => json!({
                "offset": offset,
                "cursor_updated": cval.updated,
                "cursor_id": cval.id,
                "cursor_lookup_us": lookup_us,
            }),
            None => json!({
                "offset": offset,
                "cursor_updated": Value::Null,
                "cursor_id": Value::Null,
                "cursor_lookup_us": lookup_us,
            }),
        };
        (cur, meta)
    } else {
        (None, Value::Null)
    };

    let plan = variants::list_plan(&c, variant, cursor.is_some())?;
    let search_plan = search::plan(&c, "file")?;
    let short_plan = search::plan(&c, "fi")?;
    if !search_plan.iter().any(|s| s.contains("VIRTUAL TABLE")) {
        return Err("missing FTS plan".into());
    }

    let mut out = json!({
        "variant": variant.as_str(),
        "n": n,
        "sqlite": rusqlite::version(),
        "settings": settings,
        "seed": seed_time,
        "seed_checkpoint": seed_checkpoint,
        "reopen_first": first,
        "warm": warm,
        "list_plan": plan,
        "list_cursor": list_cursor_json,
        "search_plan": search_plan,
        "short_plan": short_plan,
        "rss_start": rss()?,
    });

    let mut meta_cache = variants::MetadataCache::default();
    out["list"] = sample(reps, || {
        variants::list_for_variant(&c, offset, variant, cursor, &mut meta_cache)
    })?;
    if variant == Variant::Seek {
        let seek_rows = variants::list_seek_after(&c, cursor)?;
        let plain_rows = variants::list_plain(&c, offset)?;
        if seek_rows != plain_rows {
            return Err("seek list mismatch vs baseline".into());
        }
    }
    if variant == Variant::Metadata {
        let cached_rows = meta_cache.list(&c, offset)?;
        if cached_rows != variants::list_plain(&c, offset)? {
            return Err("metadata cache mismatch vs baseline".into());
        }
    }

    out["common"] = sample(reps, || variants::find_variant(&c, "file", variant))?;
    out["short"] = sample(reps, || variants::find_variant(&c, "fi", variant))?;
    out["rare"] = sample(reps, || variants::find_variant(&c, "rareNeed", variant))?;
    if variant == Variant::Bounded {
        for q in ["file", "fi", "rareNeed"] {
            if variants::find_variant(&c, q, variant)? != search::find(&c, q)? {
                return Err(format!("bounded search mismatch for query: {q}").into());
            }
        }
    }

    let mut save_checkpoints = variants::CheckpointTotals::default();
    if n > 0 {
        out["open"] = sample(reps, || variants::open_body(&c, 1, variant))?;
        let mut revision = 0;
        out["save"] = sample(reps, || {
            revision += 1;
            variants::save_variant(
                &mut c,
                1,
                &format!("draft {revision}"),
                NOW + revision,
                variant,
                &mut save_checkpoints,
            )
        })?;
        if variant == Variant::Metadata && meta_cache.list(&c, 0)? != variants::list_plain(&c, 0)? {
            return Err("metadata cache stale after save".into());
        }
    }
    out["save_checkpoints"] = if variant == Variant::Checkpoint {
        save_checkpoints.to_json()
    } else {
        Value::Null
    };
    out["metadata_cache"] = if variant == Variant::Metadata {
        meta_cache.stats_json()
    } else {
        Value::Null
    };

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
    out["backup"] = sample(1, || variants::backup_variant(&c, &snap, variant))?;
    let mut dest = variants::open_variant(&dir.path().join("restored"), variant)?;
    variants::configure_dest(&dest, variant)?;
    out["restore"] = sample(1, || transfer::restore(&snap, &mut dest))?;
    out["dest_settings"] = variants::read_settings(&dest, variant)?;
    integrity(&dest)?;
    integrity(&c)?;
    if variants::list_plain(&c, 0)? != variants::list_plain(&dest, 0)? {
        return Err("snapshot mismatch".into());
    }
    let db_bytes = variants::file_len(&path);
    let wal_bytes = variants::file_len(&variants::sidecar_path(&path, "-wal"));
    let shm_bytes = variants::file_len(&variants::sidecar_path(&path, "-shm"));
    let journal_bytes = variants::file_len(&variants::sidecar_path(&path, "-journal"));
    let snapshot_bytes = variants::file_len(&snap);
    out["rss_end"] = json!(rss()?);
    out["db_bytes"] = json!(db_bytes);
    out["wal_bytes"] = json!(wal_bytes);
    out["shm_bytes"] = json!(shm_bytes);
    out["journal_bytes"] = json!(journal_bytes);
    out["total_disk_bytes"] = json!(db_bytes + wal_bytes + shm_bytes + journal_bytes);
    out["snapshot_bytes"] = json!(snapshot_bytes);
    residue(dir.path())?;

    let probe_now = NOW + i64::try_from(reps)? + 100;
    out["busy_checkpoint"] = variants::probe_busy_checkpoint(&mut c, &path, variant, n, probe_now)?;
    out["canary_differential"] =
        variants::probe_deleted_ordinary_canary(&mut c, &path, variant, n + 1, probe_now + 10)?;
    out["rss_peak_after_probes"] = json!(rss()?);
    residue(dir.path())?;
    drop(c);

    // Run independent post-measurement diagnostics on a fresh synthetic DB so tracing
    // cannot bias benchmark timings or inspect benchmark vault operations.
    out["diagnostics"] = diagnostics::run_post_measurement(n, variant)?;
    Ok(out)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let n = args.next().unwrap_or_else(|| "10000".into()).parse()?;
    let reps = args.next().unwrap_or_else(|| "30".into()).parse()?;
    let variant_name = args.next().unwrap_or_else(|| "baseline".into());
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    if reps == 0 || n < 0 {
        return Err("invalid profile parameters".into());
    }
    let variant = Variant::parse(&variant_name)?;
    println!("{}", profile(n, reps, variant)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_preserves_metrics_and_records_ordered_raw_us() -> Result<()> {
        let mut idx = 0usize;
        let out = sample(5, || {
            idx += 1;
            std::thread::sleep(std::time::Duration::from_micros(50));
            Ok(idx)
        })?;
        assert_eq!(out["n"], 5);
        assert!(out["p50_us"].as_f64().is_some());
        assert!(out["p95_us"].as_f64().is_some());
        assert!(out["p99_us"].as_f64().is_some());
        assert!(out["ops_s"].as_f64().is_some_and(|v| v > 0.0));
        let raw = out["raw_us"]
            .as_array()
            .ok_or("raw_us missing or not array")?;
        assert_eq!(raw.len(), 5);
        let values: Vec<f64> = raw
            .iter()
            .map(|v| v.as_f64().ok_or("non-numeric raw_us"))
            .collect::<std::result::Result<_, _>>()?;
        assert!(values.iter().all(|v| v.is_finite() && *v >= 0.0));
        let mut sorted = values.clone();
        sorted.sort_by(f64::total_cmp);
        assert_eq!(out["p50_us"].as_f64(), Some(sorted[2]));
        assert_eq!(out["p95_us"].as_f64(), Some(sorted[4]));
        assert_eq!(out["p99_us"].as_f64(), Some(sorted[4]));
        Ok(())
    }

    #[test]
    fn profile_includes_raw_us_and_post_measurement_diagnostics() -> Result<()> {
        let out = profile(40, 5, Variant::Baseline)?;
        assert_eq!(out["variant"], "baseline");
        assert_eq!(out["list"]["raw_us"].as_array().map(Vec::len), Some(5));
        assert_eq!(out["seed"]["raw_us"].as_array().map(Vec::len), Some(1));
        assert_eq!(out["diagnostics"]["independent_post_measurement"], true);
        assert_eq!(out["diagnostics"]["trace"]["expanded_sql_captured"], false);
        assert_eq!(out["diagnostics"]["integrity_ok"], true);
        assert_eq!(out["diagnostics"]["secret_residue_ok"], true);
        Ok(())
    }
}
