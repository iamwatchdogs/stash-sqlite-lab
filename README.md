# Stash SQLite lab

A disposable Rust database experiment. All records are synthetic. Never use it to store personal data. No UI, telemetry, external vault or production databases.

## Baseline before alternatives

Rust 1.100.1, edition 2024, MSRV 1.100. Cargo carries the lint levels. The separate Clippy config is excluded by the file policy, so avoid boolean parameters and test unwraps outright. Release uses stripping and thin LTO per acceptance requirements. SQLite 3.55.0 bundled (require at least 3.51.3 for the [WAL reset fix](https://sqlite.org/wal.html#walreset)). One blocking connection, WAL FULL, ordinary STRICT rows, integer seconds UTC, positive ordinary IDs, negative secret fixture IDs. An edit and its FTS replacement share one transaction. Search expands identifiers before folding, binds quoted AND prefixes and ranks heading hits before recency and ID. Encrypted payloads never enter FTS. A synthetic four-digit PIN wraps a random key via Argon2id (19 MiB, two iterations, one lane). XChaCha20-Poly1305 binds payloads to IDs. Four digits provide limited local privacy. No claim of offline attack resistance or forensic erasure.

Initial Apple Silicon run on a busy development machine, 29.13 s clean target with dependencies fetched, 2,493,328 bytes stripped. Fresh temporary database per process. Fixed input except random salts, keys and nonces. One in ten rows encrypted, alternating ordinary snippets and notes, periodic long bodies, tied updates and soft deletions. Nearest rank, 30 samples for hot paths. First reopen includes cleanup and first page with a warm OS cache. Snapshot and restore are single observations. RSS samples include allocator history.

|Rows|Deep list p95 ms|Common / rare FTS p95 ms|Save p95 ms|Backup / restore ms|DB / WAL bytes|End RSS bytes|
|---:|---:|---:|---:|---:|---:|---:|
|10000|2.49|13.98 / 0.441|0.834|67.9 / 74.1|10199040 / 2154792|35717120|
|50000|27.75|56.80 / 10.62|0.795|439 / 292|52699136 / 2331952|32047104|

The list scans items and creates a temporary sort tree. FTS visits the virtual table then looks up each candidate by integer key. A 10k open took 9.33 µs p95. First reopen took 5.62 ms. Unlock took 19.9 ms at the slowest of three trials. File marker checks passed. A rare token alone would seriously understate retrieval cost.

## Predictions registered before implementing alternatives

Compare each with baseline on the same logical rows, clock and order. A speed claim requires lower p95 with identical output. A wrong result, leaked canary, broken snapshot or failed integrity check disqualifies any speedup. Shared binaries mean common build and size costs. Compare compilers separately.

|ID|Cause and intervention|Prediction, costs and falsifier|
|---|---|---|
|H1|Sorting wide rows grows with depth. Add a partial covering live index, then seek from an existing timestamp/ID cursor.|Both avoid the sort. Seek beats indexed offset at depth, costs extra disk and writes, needs a stable cursor. A remaining sort, slower seek or changed ties refutes it.|
|H2|Repeated prefix expansion vs collecting every hit. Compare FTS prefix postings and bounded top-k ranking with the same heading priorities.|Postings help short terms at ingestion and disk cost. Bounded ranking cuts frequent-query work and memory. Reject separately if common-prefix p95 fails to fall or operators and identifiers diverge.|
|H3|Parsing and page faults recur. Compare prepared reuse, larger page cache with mapped reads, and invalidated metadata pages.|Reuse helps small repeated reads. Mapping may improve scans at higher RSS. Metadata wins unchanged repeats but requires coherent invalidation. No gain or stale data refutes each.|
|H4|Commit barriers and retained frames drive tails. Compare WAL NORMAL, explicit checkpointing and rollback FULL with WAL FULL. Test core and FTS secure deletion together.|NORMAL should reduce save tails but risks recent commits on power failure. Checkpoints reduce WAL size with latency cost. Rollback should impede overlapping reads. Secure deletion costs writes and cannot promise erased historical copies. Opposite latency, file or residue observations count against each.|
|H5|A long scan can block a writer. Compare serialized commands with a bounded writer and independent cancellable readers.|Overlap improves completed work under load at a memory and scheduling cost. Reject on lower throughput, stale deliveries, lock leaks or lost writes. A process lock should exclude a second owner until death.|
|H6|Online copying competes for pages. Compare incremental copying to whole snapshot. Kill a child across transaction boundaries.|Stepping may lower interference at higher elapsed time. Reject if write tails worsen. Any torn edit, missing acknowledged commit or accepted bad restore rejects recovery safety. Process kills cannot model power loss.|
|H7|Typing produces obsolete revisions. Compare eager saves with dirty debounce. Test migration refusal, retention and lock epochs on restart.|Coalescing reduces writes at risk of unsaved input before flush. Reject on stale final text after clean close, published revoked work, late restore or mutation of newer schemas.|

Design references include [SQLite query planner](https://sqlite.org/queryplanner.html), [FTS5](https://sqlite.org/fts5.html), [backup API](https://sqlite.org/backup.html), [PRAGMAs](https://sqlite.org/pragma.html), [interrupt](https://sqlite.org/c3ref/interrupt.html), [GitHub runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) and [Forge](https://github.com/0xtlt/forge/tree/v0.2.4).

## Reproduction (pinned Rust 1.100.1)

Run from the lab root with Rust `1.100.1` installed via `rustup`:

```sh
# Release build and full test suite (including contract, lifecycle, and child-kill crash tests)
cargo +1.100.1 build --release --locked
cargo +1.100.1 test --release --locked

# Single-variant profile: <rows> <hot-path-reps> <variant>
# Emits one JSON object per invocation; hot paths use nearest-rank p50/p95/p99.
for v in baseline covering seek prepared mapped metadata normal checkpoint rollback secure prefix bounded incremental; do
  ./target/release/stash-sqlite-lab 10000 100 "$v"
done

# Sustained mixed-workload stress harness: <iterations> <seed-rows>
# Runs serial_eager_whole, actor_eager_whole, actor_eager_incremental, and actor_coalesced_whole.
./target/release/stress 3000 10000
```

The profile CLI defaults to `10000 30 baseline`; the stress CLI defaults to `100 2000`. The matrix workflow is defined under `.github/workflows/lab.yml`, but no CI measurements are reported here and no final verdict has been made.

## Local Apple M2 measurements (10,000 rows, SQLite 3.55.0)

### Variant profiles (100 reps on hot paths)

One JSONL run per variant on a development Apple M2 machine (fresh temporary DB per process; `n=100` for list, FTS, open, and save; `n=5` for warm reopen; `n=3` for unlock and private search; `n=1` for seed, first reopen, backup, and restore). Times are nearest-rank p95 unless marked `n=1`.

|Variant|List p95 µs|Common / short / rare FTS p95 µs|Open / save p95 µs|Backup / restore ms|DB / WAL bytes|End / post-probe RSS bytes|
|---|---:|---:|---:|---:|---:|---:|
|baseline|1821.25|4464.00 / 6015.50 / 127.21|3.04 / 165.00|58.12 / 65.75|11444224 / 4136512|35258368 / 39583744|
|covering|29.96|4350.21 / 9730.96 / 108.62|2.92 / 150.38|129.03 / 68.59|11694080 / 4132392|32014336 / 36454400|
|seek|11.21|3956.46 / 7377.17 / 117.54|2.92 / 470.08|60.58 / 68.92|11694080 / 4132392|35405824 / 39698432|
|prepared|4543.25|7610.38 / 8366.00 / 145.67|1.83 / 155.83|54.39 / 60.37|11444224 / 4136512|33570816 / 37928960|
|mapped|1079.88|2543.17 / 5067.88 / 110.88|2.79 / 385.29|61.48 / 69.68|11444224 / 4136512|68534272 / 93192192|
|metadata|4.88|3790.88 / 6219.04 / 127.96|3.04 / 182.00|56.71 / 58.83|11444224 / 4136512|15351808 / 42696704|
|normal|1788.04|4451.08 / 6267.21 / 116.46|3.08 / 81.71|53.94 / 59.11|11444224 / 4136512|15532032 / 41598976|
|checkpoint|1843.71|5023.46 / 8308.50 / 147.62|3.04 / 537.42|86.19 / 71.59|11444224 / 0|35127296 / 33112064|
|rollback|2314.38|4111.46 / 6069.25 / 116.54|6.58 / 1295.54|61.42 / 79.69|11444224 / 0|35192832 / 34865152|
|secure|1984.42|4361.67 / 6308.38 / 121.21|4.92 / 157.04|62.25 / 61.16|11444224 / 4128272|35127296 / 39403520|
|prefix|2004.33|3970.62 / 6058.50 / 130.38|3.08 / 189.67|92.66 / 104.28|14381056 / 4120032|35553280 / 39862272|
|bounded|2001.83|3519.88 / 5794.54 / 119.00|2.79 / 187.58|57.87 / 61.04|11444224 / 4136512|35028992 / 39288832|
|incremental|2143.92|3552.75 / 5963.67 / 119.96|2.88 / 156.29|51.20 / 57.72|11444224 / 4136512|35356672 / 39616512|

Key structural observations from the same run:

- **Query plans (H1):** `baseline` reports `SCAN items` + `USE TEMP B-TREE FOR ORDER BY`; `covering` uses `SCAN items USING COVERING INDEX items_live_covering`; `seek` uses `SEARCH items USING COVERING INDEX items_live_covering (updated<?)` after a one-time cursor lookup of `72.88 µs` at offset `5000` (not included in the 100 seek samples). Both covering variants add `249,856` bytes to `main.db` and passed equality checks vs baseline.
- **Caching and FTS (H2/H3):** `metadata` recorded 100 cache hits, 2 misses, and 1 invalidation (verified fresh after save). `prepared` lowered single-row `open` p95 (`3.04` → `1.83 µs`), while broader queries were noisy on this busy run. `mapped` lowered list/FTS p95 at roughly double end RSS (`35.26` → `68.53 MB`, `93.19 MB` after probes). `prefix` (`prefix='2 3 4'`) increased DB size by `25.7%` (`+2.94 MB`), seed time (`180.69` → `223.52 ms`), and backup/restore times while leaving `short` p95 nearly unchanged (`6015.50` → `6058.50 µs`). `bounded` matched `find` exactly and lowered `common` p95 (`4464.00` → `3519.88 µs`).
- **Durability and residue (H4):** `normal` halved save p95 (`165.00` → `81.71 µs`); `checkpoint` (`TRUNCATE` after seed and every save) kept WAL at `0` bytes at `537.42 µs` save p95 (with `100` saves triggering checkpoints totaling `17.20 ms` and `0` busy events; seed checkpoint truncated `10,295,912` WAL bytes). In the concurrent-reader probe, every WAL variant allowed the writer (`73–250 µs`) while `rollback` failed with `database is locked` after `63.20 ms`. In the deleted ordinary-canary probe, `baseline` kept 7 raw byte hits after delete (WAL), 4 after checkpoint (DB), 4 after FTS `optimize` (DB), and 0 after `VACUUM`; `secure` (`secure_delete=ON`) kept 5 after delete (WAL), 2 after checkpoint (DB), and 0 after FTS `optimize` and `VACUUM`; `rollback` kept 4 in the DB until `VACUUM`. Secret markers passed residue checks in all variants.

### Sustained stress run (3,000 iterations, 10,000 seeded rows)

One Apple M2 run of `stress 3000 10000` (4-edit typing burst per iteration, `WRITER_QUEUE_BOUND=32`, `READER_THREADS=2`, 5 backups, 4 purges of 20 rows total, 2 vault unlock/lock cycles, 4 progress cancellations and 4 interrupt cancellations per mode). All four modes reported `lost_writes=0`, `stale_delivered=0`, `revoked_delivered=0`, `final_text_verified=true`, `fts_consistent=true`, `integrity_ok=true`, `residue_ok=true`, `backup_restore_verified=true`, `instance_lock_verified=true`, and `db_bytes=11448320` / `wal_bytes=0` at exit.

|Mode|Elapsed ms|Throughput ops/s|Save writes|Save p95 µs|Save during backup n / p95 µs|Backup p95 ms|Reads completed / stale rejected|Backpressure events|RSS start → end bytes|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|serial_eager_whole|16924.94|1064.64|12000|212.46|0 / —|70.29|3000 / 3000|0|1654784 → 24035328|
|actor_eager_whole|11374.64|1584.14|12000|301.83|141 / 727.08|79.89|10 / 5990|3704|24150016 → 31506432|
|actor_eager_incremental|11108.61|1622.07|12000|289.38|146 / 404.58|74.33|10 / 5990|3832|31506432 → 40501248|
|actor_coalesced_whole|9776.24|1843.14|3000|316.29|43 / 337.42|65.73|10 / 5990|3820|40550400 → 41418752|

Comparison ratios emitted by the harness:

- `h5_throughput_ratio_actor_vs_serial`: `1.488` (`save` p95 ratio `1.421`, because overlapping reads/backups add writer contention while raising total throughput).
- `h6_save_p95_ratio_incremental_vs_whole`: `0.959` (`save_during_backup` p95 fell `727.08` → `404.58 µs`); `h6_backup_p95_ratio_incremental_vs_whole`: `0.930`.
- `h7_write_ratio_coalesced_vs_eager`: `0.250` (`9,000` writes saved across the 3,000 four-edit bursts).

## H6 implementation correction

The original H6 phrasing contrasted "incremental copying" against a "whole snapshot." Inspecting the actual code and `rusqlite 0.44.0`:

- **`Whole` (`transfer::backup`):** calls `Connection::backup("main", temp_path, NO_PROGRESS)`, which in `rusqlite 0.44.0` already loops `backup.step(100)` while `StepResult::More` and returns immediately on `Done`, `Busy`, or `Locked` (no yield, no retry loop, no wall-clock deadline).
- **`Incremental` (`transfer::incremental`):** uses `Backup::new` directly to call `step(64)` (`BACKUP_PAGES_PER_STEP = 64`), calls `std::thread::yield_now()` on `StepResult::More`, retries `Busy` / `Locked` up to `64` times (`5 ms` sleep), and enforces a `10 s` deadline (`BACKUP_DEADLINE`).
- Both publish via a temp file in the destination directory, set `PRAGMA journal_mode=DELETE` on the snapshot, check `integrity_check` and `foreign_key_check`, call `sync_all()`, and use `persist_noclobber`. Only `transfer::restore` calls `Backup::step(-1)`.
- In `stress`, `BackupPolicy::Whole` and `BackupPolicy::Incremental` refer to `transfer::backup` and `transfer::incremental` respectively, so H6 actually compares two multi-step loops (100-page unyielding vs 64-page yielding with bounded retries and deadline), not a single-shot copy vs stepping.

## Interpretation caveats

- **Sampled vs idle and single observations:** These Apple M2 runs were executed on a busy development machine, not an isolated idle CI runner. Seed, first reopen, backup, and restore are `n=1` observations; unlock and private search are `n=3`; warm reopen is `n=5`. Treat small differences across variants (e.g., `prepared` tail spikes or single-run backup outliers such as `covering` at `129.03 ms`) as noisy until repeated across idle machines and platforms.
- **RSS snapshots vs true peak:** `memory-stats` `physical_mem` reports point-in-time RSS including allocator history, not an OS high-water peak RSS. In `stress`, all four modes execute sequentially in one process, so each mode's `rss_start_bytes` inherits the previous mode's allocator footprint.
- **Actor read rejection:** In the three `actor_*` stress modes, `latest_gen` advances on every loop iteration while queued reads run asynchronously on 2 reader threads, leaving `read_completed=10` and `stale_reads_rejected=5990`. Actor `read_latency` therefore reflects only 10 samples (vs 3,000 in `serial_eager_whole`).
- **Privacy limitations:** A four-digit synthetic PIN provides limited local privacy only. There is no claim of offline brute-force resistance or forensic erasure: deleted ordinary text persists in WAL/main DB pages until checkpoint + FTS `optimize` + `VACUUM` (even with `secure_delete=ON`), and OS/filesystem/SSD copies are outside SQLite's reach.
- **Headless scope and no hardware power loss:** Everything here is headless with synthetic fixtures (no UI, telemetry, external vault, or production databases). Child-process kills (`tests/crash.rs`) and synthetic stress runs do not model hardware power loss, disk-cache flush failures, or storage controller faults. No final adoption verdict is drawn pending cross-platform CI runs.
