use stash_sqlite_lab::{Result, stress};

fn check_invariants(report: &stress::StressReport) -> Result<()> {
    let mut failures = Vec::new();
    for mode in &report.modes {
        if !mode.final_text_verified {
            failures.push(format!("{}: final_text_verified=false", mode.mode));
        }
        if !mode.fts_consistent {
            failures.push(format!("{}: fts_consistent=false", mode.mode));
        }
        if !mode.integrity_ok {
            failures.push(format!("{}: integrity_ok=false", mode.mode));
        }
        if !mode.backup_restore_verified {
            failures.push(format!("{}: backup_restore_verified=false", mode.mode));
        }
        if !mode.residue_ok {
            failures.push(format!("{}: residue_ok=false", mode.mode));
        }
        if !mode.instance_lock_verified {
            failures.push(format!("{}: instance_lock_verified=false", mode.mode));
        }
        if mode.stale_delivered != 0 {
            failures.push(format!(
                "{}: stale_delivered={}",
                mode.mode, mode.stale_delivered
            ));
        }
        if mode.revoked_delivered != 0 {
            failures.push(format!(
                "{}: revoked_delivered={}",
                mode.mode, mode.revoked_delivered
            ));
        }
        if mode.lost_writes != 0 {
            failures.push(format!("{}: lost_writes={}", mode.mode, mode.lost_writes));
        }
    }
    if !failures.is_empty() {
        return Err(format!("stress invariants failed: {}", failures.join(", ")).into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let iterations = match args.next() {
        Some(raw) => raw.parse::<usize>()?,
        None => stress::DEFAULT_ITERATIONS,
    };
    let seed_rows = match args.next() {
        Some(raw) => raw.parse::<i64>()?,
        None => stress::DEFAULT_SEED_ROWS,
    };
    let config = stress::StressConfig {
        iterations,
        seed_rows,
    };
    let report = stress::run(&config)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    check_invariants(&report)?;
    Ok(())
}
