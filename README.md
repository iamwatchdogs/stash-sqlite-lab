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
