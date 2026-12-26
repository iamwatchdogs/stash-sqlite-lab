use stash_sqlite_lab::{Result, stress};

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
    Ok(())
}
