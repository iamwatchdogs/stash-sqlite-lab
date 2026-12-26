# Stash SQLite lab

A disposable Rust database experiment in [`iamwatchdogs/stash-sqlite-lab`](https://github.com/iamwatchdogs/stash-sqlite-lab). All records are synthetic. Never use it to store personal data. No UI, telemetry, external vault or production databases.

## Executive summary and recommendation

Measured results come from commit [`cc50470`](https://github.com/iamwatchdogs/stash-sqlite-lab/commit/cc50470878916e0481fa911cbf6ecb1c87b7c91b) (`10` measured cells across `6` platforms: `8` from main run [`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313) plus `2` `macos-arm64` retries; `4` paired same-host backend comparisons; Rust `1.100.1`, SQLite `3.55.0`; all `11` downloaded `cc50470` artifacts verified with `0` issues). Separately, commit [`1ad09ce`](https://github.com/iamwatchdogs/stash-sqlite-lab/commit/1ad09cefbdab62f0698d75607faf27ff2bd05dc9) verified the two unmeasured Forge skip cells (`windows-arm64` [`52001717955`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001717955) and `macos-intel` [`52001724492`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001724492)) with no source fallback.

Plain decision summary for Stash:

- **Adopt `covering` + keyset `seek` (H1):** the clearest win in the lab. Both remove `USE TEMP B-TREE FOR ORDER BY` on all `10` cells (`covering` `list` p95 `0.03×`, `seek` `0.01×` of cell baseline) for `+249,856` bytes (`+2.4%`) in `main.db`. Keep offset pagination only where a stable timestamp/ID cursor cannot be carried.
- **Keep WAL `FULL` without per-save checkpointing (H4):** every WAL variant allowed concurrent writes during reads, while `rollback` hit `database is locked` on all `10` cells. Per-save `TRUNCATE` checkpoints slowed saves (`2.35×` median, up to `31.02×`). Do **not** switch to WAL `NORMAL` for durability-critical notes unless losing recent commits on power loss is explicitly accepted.
- **Treat `secure_delete=ON` as best-effort defense only (H4):** in this lab's canary probe, `secure` reached `0` observed raw hits after FTS `optimize` (`5` after delete, `2` after checkpoint, `0` after `optimize` and `VACUUM`), while `baseline` reached `0` only after `VACUUM` (`7, 4, 4, 0`). It provides **no guaranteed erase**—WAL, backups, snapshots, OS caches, and storage media can retain historical bytes.
- **Adopt coalesced typing saves (H7):** coalescing `4`-edit bursts cut writes to `0.250×` on all `10` cells with `0` lost writes and verified final text, FTS, integrity, and instance locks.
- **Adopt `metadata` cache conditionally (H3):** cuts repeated unchanged list pages to `0.01×` p95 (`30` hits / `2` misses / `1` invalidation on every cell), provided every write path strictly invalidates it and stale reads stay unacceptable/tested. Use `prepared` statement reuse only for hot single-row opens (`open` `0.68×`, range `0.18–1.95×`; neutral/noisy elsewhere). Skip `mmap` (`mapped`) by default because end RSS roughly doubled (`1.97×`, up to `3.50×`).
- **Use bounded top-k FTS only optionally (H2):** exact parity and `0` extra DB bytes, but the latency win is small and inconsistent (`common` `0.97×`, range `0.90–1.89×`; `short` `0.95×`, range `0.52–0.98×`; `save` median `1.11×` with tail spikes). Skip `prefix='2 3 4'` (`+3.94 MB` / `+39%` DB bytes, `save` `3.54×`, `backup` `1.62×`, `restore` `1.55×` for only `0.96×` on `short`).
- **Use actor overlap conditionally (H5):** median throughput rose `1.376×`, but results were host-dependent (`0.804–3.220×`, slower on all `3` Windows runners) with higher `save` p95 (`1.648×`, range `0.542–3.213×`). Also, async stale-read cancellation completed far fewer reads than serial (`10–136` vs. `100` in CI; `10` vs. `3,000` on M2). Adopt it only if keeping the UI responsive under concurrent work matters and cancelling obsolete reads is acceptable; otherwise prefer serialized execution or re-test on target Windows hardware.
- **Use `incremental` backup for control flow, not speed (H6):** latency was noisy and inconsistent (`save_during_backup` p95 `0.872×`, range `0.279–1.165×`; overall `backup` p95 `1.159×`, range `0.410–3.607×`; variant `save` p95 `1.36×`). Choose it when you specifically want `64`-page yielding, bounded `Busy`/`Locked` retries, and a `10 s` deadline over `rusqlite`'s unyielding `100`-page loop.
- **Keep default Rust/LLVM (`cargo +1.100.1`) for release builds:** across the `4` Forge-supported hosts with paired same-host trials (`AB`/`BA`/`BA`/`AB`), Forge [`v0.2.4`](https://github.com/0xtlt/forge/releases/tag/v0.2.4) matched parity (`8/8` profile, `8/8` stress) with `0.4–5.4%` smaller binaries and near-neutral hot-path medians (`list` `1.003×`, `common` `0.974×`, `short` `0.971×`, `rare` `0.982×`, `save` `0.882×`), but slower profile wall time (`1.083×`, `1.066–1.145×`), mixed stress regressions (`actor_coalesced_whole` save p95 `1.290×`), and no official native prebuilds for `x86_64-apple-darwin` or `aarch64-pc-windows-msvc`. Re-evaluate Forge when verified native stable prebuilds cover all targets or sustained throughput improves.
- **Not yet validated by this lab:** GUI rendering, true cold-disk startup, idle-after-60 s memory/CPU, 30-minute soak growth, or hardware power-loss durability.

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

## Cross-platform CI matrix (`cc50470`) and Forge skip runs (`1ad09ce`)

### Run provenance and Forge skip policy

All measured CI numbers below come from commit [`cc50470`](https://github.com/iamwatchdogs/stash-sqlite-lab/commit/cc50470878916e0481fa911cbf6ecb1c87b7c91b) (`rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, SQLite `3.55.0`):

- Main matrix: run [`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313) (`8` measured cells; the two `macos-arm64` jobs were cancelled and rerun below; `windows-arm64-forge` and `macos-intel-forge` failed under the pre-skip behavior, and the historic `windows-arm64-forge` artifact was downloaded from this run).
- `macos-arm64-default` retry: run [`51992703934`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51992703934).
- `macos-arm64-forge` rerun: run [`51993331697`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51993331697).
- Artifact integrity (`cc50470`): all `11` downloaded artifact directories (`10` measured + `1` historic `windows-arm64-forge` artifact) passed `script/verify.py` with `0` manifest, symlink, JSON, trace-count, or canary-leak issues.

Separate unmeasured Forge skip runs on commit [`1ad09ce`](https://github.com/iamwatchdogs/stash-sqlite-lab/commit/1ad09cefbdab62f0698d75607faf27ff2bd05dc9) (no benchmarks executed; verified only as skip evidence):

- `windows-arm64-forge`: run [`52001717955`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001717955) (success; `script/verify.py`: `SKIPPED`, `files=1`, `traces=0`, `issues=0`; `commands=[]`, `benchmarks=[]`, `measured=false`, `measurement_status="unmeasured"`; ran on `ubuntu-latest` for evidence only, no source fallback).
- `macos-intel-forge`: run [`52001724492`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001724492) (success; `script/verify.py`: `SKIPPED`, `files=1`, `traces=0`, `issues=0`; `commands=[]`, `benchmarks=[]`, `measured=false`, `measurement_status="unmeasured"`; ran on `ubuntu-latest` for evidence only, no source fallback).

**Official Forge manifest check, historic failures, and manual version gate:**

- **Official upstream support ([Forge `v0.2.4`](https://github.com/0xtlt/forge/releases/tag/v0.2.4)):** the official [`manifest.json`](https://github.com/0xtlt/forge/releases/download/v0.2.4/manifest.json) (`SHA-256`: `695e6cec11ad6b0f7a65de43ad45afd9b0edaebf1300a506e3c7f3cbea177cab`) omits prebuilt native binaries for `x86_64-apple-darwin` and `aarch64-pc-windows-msvc`. Signature verified with `ssh-keygen -Y verify` using identity `releases@forge.prismsdk.dev` and namespace `file` against the tagged [`keys/allowed_signers`](https://github.com/0xtlt/forge/blob/v0.2.4/keys/allowed_signers).
- **Historic `cc50470` behavior (run `51990552313`):** both unsupported Forge cells failed. `windows-arm64-forge` failed closed with `status=failed` / `forge=unsupported_windows_arm64` because the official PowerShell installer exited `0` while printing `forge-install: error: no prebuilt Forge for this Windows (ARM64): build it from source (https://github.com/0xtlt/forge#windows)`; `script/verify.py` classifies that historic artifact as `UPSTREAM_UNSUPPORTED` (`files=16`, `traces=0`, `issues=0`). `macos-intel-forge` failed in `51990552313` with no downloaded artifact in that snapshot.
- **Current skip policy and manual stable version gate (`1ad09ce`):** only `macos-intel-forge` and `windows-arm64-forge` are recorded as green explicit unmeasured skips with **no source fallback**, routed to `ubuntu-latest` purely to emit verified skip evidence. Both `.github/workflows/cell.yml` and `script/profiler.py` pin `AUDITED_FORGE_VERSION` to `v0.2.4`; changing `FORGE_VERSION` for either target under `method=forge` fails closed (`cell.yml` exits non-zero; `profiler.py` returns `require_review`) until a maintainer manually verifies the new stable release manifest and updates the gate. Every other cell—and every `default` cell—must pass build, tests, benchmarks, stress, and artifact verification.

### All 12 matrix cell statuses

Measured rows are from `cc50470`; the two explicit Forge skip rows are from separate single-cell runs at `1ad09ce`.

|Platform|Method|CI run|Cell status|Tests (pass/fail/ign)|Paired parity|Notes|
|---|---|---:|---|---|---|---|
|`windows-x64`|`default`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|—|Native `x86_64-pc-windows-msvc`|
|`windows-x64`|`forge`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|`ok` (8p / 8s)|Official Forge `v0.2.4`|
|`windows-arm64`|`default`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|—|Native `aarch64-pc-windows-msvc`|
|`windows-arm64`|`forge`|[`52001717955`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001717955)|Explicit unmeasured skip (`1ad09ce`)|—|—|`SKIPPED` (`files=1`, `traces=0`, `issues=0`, `measured=false`); `ubuntu-latest` evidence only, no source fallback. Historic `cc50470` run [`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313) failed (`UPSTREAM_UNSUPPORTED`, `files=16`, `traces=0`, `issues=0`).|
|`linux-x64`|`default`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|—|Native `x86_64-unknown-linux-gnu`|
|`linux-x64`|`forge`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|`ok` (8p / 8s)|Official Forge `v0.2.4`|
|`linux-arm64`|`default`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|—|Native `aarch64-unknown-linux-gnu`|
|`linux-arm64`|`forge`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|`ok` (8p / 8s)|Official Forge `v0.2.4`|
|`macos-arm64`|`default`|[`51992703934`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51992703934)|Measured (`ok`, `cc50470`)|46 / 0 / 0|—|Retry run; native `aarch64-apple-darwin`|
|`macos-arm64`|`forge`|[`51993331697`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51993331697)|Measured (`ok`, `cc50470`)|46 / 0 / 0|`ok` (8p / 8s)|Rerun; official Forge `v0.2.4`|
|`macos-intel`|`default`|[`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313)|Measured (`ok`, `cc50470`)|46 / 0 / 0|—|Native `x86_64-apple-darwin`|
|`macos-intel`|`forge`|[`52001724492`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001724492)|Explicit unmeasured skip (`1ad09ce`)|—|—|`SKIPPED` (`files=1`, `traces=0`, `issues=0`, `measured=false`); `ubuntu-latest` evidence only, no source fallback. Historic `cc50470` run [`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313) failed (no downloaded artifact in that snapshot).|

### Runner hardware and image specifications

Each cell from `cc50470` ran on a fresh GitHub-hosted VM (the `windows-arm64-forge` row below records the historic `51990552313` runner before the `1ad09ce` skip policy routed both unmeasured Forge skips to `ubuntu-latest` for evidence only). Do **not** compare `default` and `forge` cells across separate matrix jobs: `linux-x64` landed on Azure AMD EPYC (`default`) vs. AWS KVM Intel Xeon (`forge`), and `windows-x64` landed on Intel Xeon (`default`) vs. AMD EPYC (`forge`).

|Cell|Runner label|Image (`ImageOS`/`Version`)|OS / kernel|CPU (phys/log cores, clock)|RAM total / avail (GiB)|Temp disk / DB disk|
|---|---|---|---|---|---|---|
|`windows-x64-default`|`windows-latest`|`win25-vs2026/20261213.340.1`|Windows Server 2025 `10.0.26100`|`INTEL(R) XEON(R) PLATINUM 8573C` (2/4, 2300 MHz)|15.99 / 13.34|`D:` NTFS `Microsoft NVMe Direct Disk v2` NVMe SSD (220.0 GiB); `C:` NTFS `Virtual_Disk NVME Premium` NVMe SSD (149.9 / 24.9 free GiB)|
|`windows-x64-forge`|`windows-latest`|`win25-vs2026/20261213.340.1`|Windows Server 2025 `10.0.26100`|`AMD EPYC 9V74 80-Core Processor` (2/4, 2596 MHz)|15.99 / 13.29|`D:` NTFS `Microsoft NVMe Direct Disk v2` NVMe SSD (220.0 GiB); `C:` NTFS `Virtual_Disk NVME Premium` NVMe SSD (149.9 / 24.9 free GiB)|
|`windows-arm64-default`|`windows-11-arm`|`win11-vs2026-arm64/20261213.244.1`|Windows 11 Enterprise `10.0.26200`|`Cobalt 100` (4/4, 3399 MHz)|15.99 / 12.75|`D:` NTFS `Microsoft NVMe Direct Disk v2` NVMe SSD (220.0 GiB); `C:` NTFS `Virtual Disk` SAS (255.4 / 121.7 free GiB)|
|`windows-arm64-forge` (historic `51990552313`)|`windows-11-arm`|`win11-vs2026-arm64/20261213.244.1`|Windows 11 Enterprise `10.0.26200`|`Cobalt 100` (4/4, 3396 MHz)|15.99 / 12.72|`D:` NTFS `Microsoft NVMe Direct Disk v2` NVMe SSD (220.0 GiB); `C:` NTFS `Virtual Disk` SAS (255.4 / 121.6 free GiB)|
|`linux-x64-default`|`ubuntu-latest`|`ubuntu26/20261214.36.1`|Ubuntu 26.04.1 LTS (`7.0.0-1024-azure`, Microsoft)|`AMD EPYC 9V74 80-Core Processor` (2/4, 3699.9 MHz)|15.61 / 14.27|`/` ext4 `MSFT NVMe Accelerator v1.0` NVMe SSD/non-rotational (144.3 / 85.9 free GiB)|
|`linux-x64-forge`|`ubuntu-latest`|`ubuntu26/20261214.36.1`|Ubuntu 26.04.1 LTS (`7.0.0-1021-aws`, KVM)|`Intel(R) Xeon(R) 6975P-C` (2/4, 3873.5 MHz)|15.33 / 14.04|`/` ext4 SSD/non-rotational, model unreported (144.3 / 89.3 free GiB)|
|`linux-arm64-default`|`ubuntu-24.04-arm`|`ubuntu24-arm64/20261213.212.1`|Ubuntu 24.04.5 LTS (`7.0.0-1020-azure`, microsoft)|`Neoverse-N2` (4/4, clock unreported)|15.57 / 14.48|`/` ext4 `Virtual Disk` reported HDD (144.3 / 105.9 free GiB)|
|`linux-arm64-forge`|`ubuntu-24.04-arm`|`ubuntu24-arm64/20261213.212.1`|Ubuntu 24.04.5 LTS (`7.0.0-1020-azure`, microsoft)|`Neoverse-N2` (4/4, clock unreported)|15.57 / 14.46|`/` ext4 `Virtual Disk` reported HDD (144.3 / 105.9 free GiB)|
|`macos-arm64-default`|`macos-latest`|`macos26/20261215.0569.1`|macOS `26.7.3` (`25.6.0`)|`Apple M1 (Virtual)` (3/3, clock unreported)|7.00 / 3.06|`/System/Volumes/Data` APFS `Apple Inc. VirtIO Block Media` SSD (319.5 / 96.0 free GiB)|
|`macos-arm64-forge`|`macos-latest`|`macos26/20261215.0569.1`|macOS `26.7.3` (`25.6.0`)|`Apple M1 (Virtual)` (3/3, clock unreported)|7.00 / 3.10|`/System/Volumes/Data` APFS `Apple Inc. VirtIO Block Media` SSD (319.5 / 96.0 free GiB)|
|`macos-intel-default`|`macos-26-intel`|`macos26/20261215.0952.1`|macOS `26.7.3` (`25.6.0`)|`Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz` (4/4, 3190.0 MHz)|14.00 / 9.80|`/System/Volumes/Data` APFS `VEERTU ANKA` SATA reported HDD (324.7 / 131.8 free GiB)|

### Raw measured baseline per cell (10,000 rows, `reps=30`)

Every measured cell produced identical logical database sizes for `baseline` (`db_bytes=10,199,040`, `wal_bytes=2,154,792`). `cache` rebuilds into a separate target directory with the toolchain's cache; Forge's cache accelerates Linux and macOS ARM64 rebuilds (`33–118×`) more than Windows (`1.61×`).

|Cell|Clean s|Cache s (×)|`stash-sqlite-lab` / `stress` B|End / post-probe RSS B|List p95 ms|Common / short / rare p95 ms|Open p95 µs|Save p95 ms|Backup / restore ms|Reopen 1st / warm p95 ms|Unlock p95 ms|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|`windows-x64-default`|66.03|55.42 (1.19×)|2,845,184 / 2,796,544|13,619,200 / 13,660,160|4.438|9.870 / 13.300 / 0.249|6.30|25.043|281.27 / 229.75|12.40 / 13.22|24.93|
|`windows-x64-forge`|41.13|25.51 (1.61×)|2,831,872 / 2,758,144|13,758,464 / 13,852,672|3.246|7.122 / 10.797 / 0.207|6.90|14.314|178.39 / 178.15|9.82 / 9.11|22.43|
|`windows-arm64-default`|56.21|43.44 (1.29×)|2,518,528 / 2,519,040|13,967,360 / 13,848,576|4.662|9.125 / 12.975 / 0.264|8.60|30.561|297.89 / 224.68|12.12 / 11.54|18.56|
|`linux-x64-default`|58.87|60.38 (0.97×)|3,255,280 / 3,249,136|29,552,640 / 29,552,640|2.352|5.682 / 8.824 / 0.164|5.08|0.915|100.97 / 112.73|5.43 / 4.91|23.78|
|`linux-x64-forge`|52.87|0.45 (117.88×)|3,185,072 / 3,140,792|29,532,160 / 29,532,160|1.602|3.616 / 5.821 / 0.138|2.82|0.851|45.81 / 54.15|3.62 / 3.14|21.03|
|`linux-arm64-default`|56.19|55.37 (1.01×)|2,970,216 / 2,970,216|28,676,096 / 28,676,096|2.324|4.822 / 7.743 / 0.211|4.13|1.124|77.59 / 91.75|5.40 / 4.75|21.79|
|`linux-arm64-forge`|51.20|0.61 (84.40×)|2,810,112 / 2,824,328|28,106,752 / 28,106,752|2.282|4.501 / 7.526 / 0.186|4.14|1.171|72.74 / 92.25|5.12 / 4.55|23.63|
|`macos-arm64-default`|64.84|44.83 (1.45×)|2,779,568 / 2,799,024|35,323,904 / 37,601,280|3.897|9.370 / 17.174 / 0.161|4.25|8.335|80.32 / 72.89|11.02 / 9.85|20.88|
|`macos-arm64-forge`|61.30|1.86 (33.04×)|2,629,424 / 2,662,992|35,504,128 / 37,797,888|4.697|12.642 / 15.819 / 0.673|4.04|1.223|100.27 / 106.47|13.98 / 9.98|25.51|
|`macos-intel-default`|216.76|110.92 (1.95×)|2,878,808 / 2,857,112|36,216,832 / 40,513,536|5.941|8.857 / 37.262 / 0.433|31.69|1.518|166.60 / 126.85|12.79 / 128.03|32.90|

At `50,000` rows (`baseline`, `reps=30`), deep `list` p95 ranged `8.39–31.72 ms` across the other `9` measured cells (`160.18 ms` on `macos-intel-default`; note that `linux-arm64` also reported HDD storage above), `common` FTS p95 ranged `19.79–53.48 ms` (`109.95 ms` on `macos-intel-default`), `rare` FTS `1.33–5.03 ms`, `save` `0.671–33.627 ms`, `backup` `200.1–1931.8 ms`, `restore` `267.5–1786.3 ms`, and `reopen_first` `17.72–76.78 ms`.

### Compact variant results across 10 measured cells (ratio vs. cell's own `baseline`)

Each cell compares its variants strictly to its **own** `baseline` (`variant / baseline`; `< 1.0` is faster or smaller). Values show `median (min–max)` across the `10` measured cells (`10,000` rows, `reps=30`).

|Variant|List p95|Common FTS|Short FTS|Rare FTS|Open p95|Save p95|Backup (`n=1`)|Restore (`n=1`)|End RSS|DB bytes|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|`covering`|0.03 (0.01–0.04)|1.02 (0.98–1.75)|1.02 (0.75–1.66)|1.01 (0.25–10.62)|0.99 (0.47–1.21)|0.95 (0.27–2.96)|1.03 (0.94–2.24)|1.04 (0.94–1.16)|1.00 (0.98–1.17)|1.02 (1.02–1.02)|
|`seek`|0.01 (0.00–0.01)|1.01 (0.82–1.30)|1.00 (0.70–1.06)|1.11 (0.71–1.69)|1.02 (0.47–25.79)|1.14 (0.73–68.61)|1.05 (0.87–2.58)|1.02 (0.85–1.73)|1.00 (0.96–1.14)|1.02 (1.02–1.02)|
|`prepared`|1.01 (0.98–2.89)|1.04 (0.96–15.75)|1.00 (0.92–4.60)|1.05 (0.32–60.52)|0.68 (0.18–1.95)|0.97 (0.66–1.42)|0.99 (0.81–1.49)|0.98 (0.88–1.41)|1.00 (0.97–1.15)|1.00 (1.00–1.00)|
|`mapped`|0.62 (0.34–1.18)|0.66 (0.39–0.90)|0.80 (0.55–1.69)|0.97 (0.65–3.17)|1.00 (0.29–2.61)|1.02 (0.16–26.44)|0.98 (0.78–1.23)|1.01 (0.84–1.56)|1.97 (1.94–3.50)|1.00 (1.00–1.00)|
|`metadata`|0.01 (0.00–0.01)|1.01 (0.81–1.44)|1.01 (0.82–1.40)|1.02 (0.94–1.28)|1.02 (0.30–6.41)|0.96 (0.18–1.16)|1.01 (0.79–1.82)|1.00 (0.74–1.94)|1.00 (0.95–1.03)|1.00 (1.00–1.00)|
|`normal`|1.00 (0.73–1.54)|1.02 (0.81–2.33)|1.00 (0.68–1.13)|1.04 (0.73–3.19)|1.03 (0.84–14.40)|0.68 (0.10–0.78)|0.97 (0.76–1.19)|0.67 (0.45–1.79)|1.00 (0.96–1.01)|1.00 (1.00–1.00)|
|`checkpoint`|0.99 (0.62–1.31)|1.00 (0.60–1.95)|1.00 (0.82–1.03)|1.07 (0.71–3.43)|1.01 (0.30–1.25)|2.35 (0.17–31.02)|1.00 (0.74–3.10)|1.01 (0.77–1.20)|1.00 (0.96–1.21)|1.12 (1.12–1.12)|
|`rollback`|1.02 (0.67–6.59)|1.02 (0.69–3.39)|1.02 (0.87–1.21)|1.16 (0.30–16.40)|2.83 (1.12–8.57)|3.21 (0.20–13.85)|1.02 (0.74–2.40)|0.95 (0.72–4.04)|1.00 (0.95–1.00)|1.12 (1.12–1.12)|
|`secure`|1.00 (0.84–1.24)|1.04 (0.72–1.82)|1.02 (0.61–1.13)|1.03 (0.75–1.61)|1.01 (0.59–2.12)|1.02 (0.11–14.71)|0.96 (0.85–1.37)|1.00 (0.82–1.60)|1.00 (0.96–1.16)|1.00 (1.00–1.00)|
|`prefix`|1.00 (0.78–1.53)|1.02 (0.83–1.51)|0.96 (0.68–1.04)|1.11 (0.99–3.27)|1.05 (0.63–3.76)|3.54 (0.70–61.70)|1.62 (1.08–5.11)|1.55 (1.15–1.69)|1.00 (0.96–1.16)|1.39 (1.39–1.39)|
|`bounded`|1.00 (0.78–1.53)|0.97 (0.90–1.89)|0.95 (0.52–0.98)|1.02 (0.63–12.46)|1.06 (0.58–2.74)|1.11 (0.84–80.96)|0.99 (0.84–5.05)|0.99 (0.76–6.75)|1.00 (0.92–1.00)|1.00 (1.00–1.00)|
|`incremental`|1.01 (0.56–1.16)|1.01 (0.67–1.82)|1.00 (0.92–1.17)|1.02 (0.67–2.61)|1.03 (0.67–2.65)|1.36 (0.08–9.67)|0.97 (0.75–4.61)|0.99 (0.87–3.24)|1.00 (0.96–1.01)|1.00 (1.00–1.00)|

**Uniform structural checks across all `10` measured cells:**

- **Plans (H1):** `baseline` = `SCAN items` + `USE TEMP B-TREE FOR ORDER BY`; `covering` = `SCAN items USING COVERING INDEX items_live_covering`; `seek` = `SEARCH items USING COVERING INDEX items_live_covering (updated<?)` after a one-time offset-5000 cursor lookup of median `144.0 µs` (`98.0–265.7 µs`). Index overhead: `+249,856` bytes in `main.db`.
- **Prefix & metadata (H2/H3):** `prefix` (`prefix='2 3 4'`) added `+3,936,256` bytes (`+39%` `db_bytes`; total disk `17,122,136` vs. `12,386,600`) and `1.28×` (`0.56–1.45×`) seed time. `metadata` recorded `(hits=30, misses=2, invalidations=1)` on every cell.
- **WAL, checkpoints, locking, residue (H4):** `checkpoint` kept `wal_bytes=0` (`total_disk_bytes=11,476,992`, `0.927×` baseline) with `busy_count=0` after seed (`10,295,912` WAL bytes truncated to `0`). In the concurrent-reader probe, **every** WAL variant allowed the writer (`baseline` median `401.2 µs`, range `256.1–9800.4 µs`), while `rollback` failed with `database is locked` on all `10` cells (`50.57–262.16 ms`, median `95.29 ms`). Raw canary hit counts `(after_delete, after_checkpoint, after_fts_optimize, after_vacuum)` were identical across all `10` cells: `baseline (7, 4, 4, 0)`, `secure (5, 2, 0, 0)`, `rollback (4, 4, 4, 0)`.
- **CI stress harness (`100` iterations, `2,000` seed rows, `4`-edit burst, `n=10` cells):** every cell reported `lost_writes=0`, `stale_delivered=0`, `revoked_delivered=0`, `final_text_verified=true`, `fts_consistent=true`, `integrity_ok=true`, `residue_ok=true`, `backup_restore_verified=true`, `instance_lock_verified=true`.
  - `h5_throughput_ratio_actor_vs_serial`: median `1.376` (`0.804–3.220`); below `1.0` on all three Windows cells (`0.804–0.970`), above `1.0` on all Linux/macOS cells (`1.248–3.220`).
  - `h5_save_p95_ratio_actor_vs_serial`: median `1.648` (`0.542–3.213`).
  - `h6_save_p95_ratio_incremental_vs_whole`: median `0.939` (`0.665–1.124`); `save_during_backup` p95 ratio median `0.872` (`0.279–1.165`); `h6_backup_p95_ratio_incremental_vs_whole` median `1.159` (`0.410–3.607`).
  - `h7_write_ratio_coalesced_vs_eager`: `0.250` (`0.250–0.250`) on every cell.

### Hypothesis verdicts (H1–H7 subclaims)

|ID|Subclaim|Verdict|Key evidence (`10` measured CI cells)|
|---|---|---|---|
|**H1**|Partial covering index removes sort|**Supported**|`SCAN items USING COVERING INDEX` on all `10` cells; `list` p95 `0.03×` (`0.01–0.04×`), `+249,856` B.|
|**H1**|Keyset seek beats offset at depth|**Supported**|`SEARCH ... (updated<?)` on all `10` cells; `list` p95 `0.01×` (`0.00–0.01×`), cursor lookup `144.0 µs` median.|
|**H2**|FTS prefix postings speed short terms at disk cost|**Refuted (costly, minimal gain)**|`short` p95 `0.96×` (`0.68–1.04×`), while `db_bytes` `+39%` (`+3,936,256` B), `save` `3.54×`, `backup` `1.62×`, `restore` `1.55×`.|
|**H2**|Bounded top-k ranking lowers frequent-query work|**Supported (modest)**|Exact parity; `common` p95 `0.97×` (`0.90–1.89×`), `short` `0.95×` (`0.52–0.98×`), `0` disk overhead.|
|**H3**|Prepared reuse speeds small repeated reads|**Supported (narrow)**|`open` p95 `0.68×` (`0.18–1.95×`); broader queries neutral (`1.00–1.05×`).|
|**H3**|`mmap` (`mapped`) speeds scans at higher RSS|**Supported with RAM cost**|`list` `0.62×`, `common` `0.66×`, `short` `0.80×`; end RSS `1.97×` (`1.94–3.50×`).|
|**H3**|Invalidated metadata cache wins unchanged repeats|**Supported**|`list` p95 `0.01×` (`0.00–0.01×`), `(30 hits, 2 misses, 1 invalidation)` on all `10` cells, verified fresh post-save.|
|**H4**|WAL `NORMAL` lowers save tails (power-loss caveat)|**Supported (trade-off)**|`save` p95 `0.68×` (`0.10–0.78×`); risks recent commits on power failure.|
|**H4**|Per-save `TRUNCATE` checkpoint shrinks WAL at latency cost|**Supported**|`wal_bytes=0` (`0.927×` total disk), `save` p95 `2.35×` (`0.17–31.02×`).|
|**H4**|Rollback `FULL` impedes overlapping reads/writes|**Supported**|`database is locked` on all `10` cells (`50.57–262.16 ms`), `save` `3.21×`, `open` `2.83×`.|
|**H4**|`secure_delete=ON` reduces observed residue without guaranteed erase|**Supported (partial defense)**|Observed raw canary hits `(del, ckpt, opt, vac)`: `baseline (7,4,4,0)` (zero after `VACUUM`), `secure (5,2,0,0)` (zero after FTS `optimize`), `save` `1.02×`. No guaranteed erase of historical copies.|
|**H5**|Actor overlap improves throughput with contention cost|**Mixed / host-dependent**|`throughput` `1.376×` (`0.804–3.220×`, `< 1.0` on Windows); `save` p95 `1.648×` (`0.542–3.213×`); `0` lost writes/leaks/stale deliveries, process lock verified, but stale-read cancellation completed far fewer reads than serial.|
|**H6**|Bounded yielding backup reduces interference at elapsed cost|**Partially supported (noisy)**|`save_during_backup` p95 `0.872×` (`0.279–1.165×`), `backup` p95 `1.159×` (`0.410–3.607×`), crash/restore checks passed. See implementation correction below.|
|**H7**|Coalescing reduces writes without stale final state|**Supported**|`write_ratio=0.250` on all `10` cells; `final_text_verified=true`, `fts_consistent=true`, `integrity_ok=true`, lock/epoch/migration checks passed.|

### Paired same-host Forge vs. default ratios (`paired.json`)

Only the `4` Forge-supported hosts ran counterbalanced same-host trials (`AB`/`BA`/`BA`/`AB`, `profile 10000 100 baseline`, `stress 100 2000`; ratio is `forge / default`). **Never compare Forge vs. default across separate matrix jobs.** All `4` hosts passed parity (`8/8` profile, `8/8` stress).

|Metric (`forge / default`)|`windows-x64`|`linux-x64`|`linux-arm64`|`macos-arm64`|4-host median (range)|
|---|---:|---:|---:|---:|---:|
|`stash-sqlite-lab` bytes|0.996|0.979|0.946|0.946|0.963 (0.946–0.996)|
|`stress` bytes|0.986|0.966|0.949|0.945|0.958 (0.945–0.986)|
|Profile wall s|1.072 (1.014–1.124)|1.145 (1.142–1.150)|1.094 (1.083–1.113)|1.066 (0.873–1.225)|1.083 (1.066–1.145)|
|Profile end RSS|0.995 (0.957–0.998)|0.999 (0.997–1.000)|0.980 (0.980–0.980)|1.004 (1.002–1.013)|0.997 (0.980–1.004)|
|`list` p95|1.038 (0.978–1.167)|1.000 (0.988–1.013)|1.005 (0.948–1.013)|0.861 (0.603–1.461)|1.003 (0.861–1.038)|
|`common` FTS p95|0.960 (0.913–1.020)|0.984 (0.974–0.987)|0.995 (0.943–1.007)|0.963 (0.708–1.299)|0.974 (0.960–0.995)|
|`short` FTS p95|0.961 (0.927–0.983)|0.981 (0.976–0.997)|0.989 (0.955–0.999)|0.935 (0.760–1.209)|0.971 (0.935–0.989)|
|`rare` FTS p95|0.968 (0.925–0.990)|0.991 (0.989–0.998)|0.972 (0.954–0.987)|1.200 (0.795–1.496)|0.982 (0.968–1.200)|
|`open` p95|0.981 (0.857–1.019)|0.977 (0.949–0.990)|0.977 (0.952–0.991)|1.445 (1.033–1.738)|0.979 (0.977–1.445)|
|`save` p95|0.666 (0.556–1.409)|0.849 (0.743–1.868)|0.915 (0.786–1.162)|1.219 (0.709–14.344)|0.882 (0.666–1.219)|
|`backup` p95|0.918 (0.429–1.179)|1.007 (0.978–1.063)|0.998 (0.938–1.108)|0.945 (0.518–1.128)|0.971 (0.918–1.007)|
|`restore` p95|0.861 (0.812–1.048)|1.003 (0.978–1.007)|1.001 (0.935–1.079)|0.864 (0.772–0.966)|0.932 (0.861–1.003)|
|`unlock` p95|1.342 (1.316–1.940)|1.050 (1.047–1.054)|1.125 (1.033–1.130)|0.910 (0.753–1.146)|1.088 (0.910–1.342)|
|Stress `serial_eager_whole` thr|0.994 (0.840–1.062)|1.012 (0.963–1.033)|0.989 (0.982–1.035)|0.947 (0.579–1.016)|0.991 (0.947–1.012)|
|Stress `actor_eager_whole` thr|0.858 (0.674–0.915)|1.004 (0.915–1.060)|1.040 (0.981–1.053)|0.931 (0.730–1.194)|0.967 (0.858–1.040)|
|Stress `actor_eager_inc` thr|0.970 (0.586–1.354)|0.974 (0.947–1.014)|0.979 (0.933–1.054)|0.840 (0.509–0.934)|0.972 (0.840–0.979)|
|Stress `actor_coalesced` thr / save|1.038 / 0.993|0.967 / 1.277|0.964 / 1.542|0.858 / 1.304|0.965 / 1.290|

## Reproduction and CI workflows

### Local run (pinned Rust 1.100.1)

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

The profile CLI defaults to `10000 30 baseline`; the stress CLI defaults to `100 2000`.

### GitHub Actions dispatcher, verification, traces, and debugger limits

The matrix lives under `.github/workflows/`:

- **Combined dispatcher (`lab.yml`):** triggers both LLVM (`llvm.yml`) and Forge (`forge.yml`) reusable workflows, which call `cell.yml`.
  ```sh
  gh workflow run lab.yml -f platform=all -f method=both
  ```
  Inputs: `platform` (`all`, `windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`, `macos-arm64`, `macos-intel`), `method` (`both`, `default`, `forge`), and `macos_arm_runner` (`macos-latest`, `macos-15`, `macos-26`).
- **Single-backend workflows:** run `gh workflow run llvm.yml -f platform=<cell>` or `gh workflow run forge.yml -f platform=<cell>` to rerun one backend without repeating the other.
- **Artifact retrieval and independent verification:**
  ```sh
  gh run download <run-id> -D ./ci-artifacts
  python3 script/verify.py ./ci-artifacts/lab-*
  ```
  `script/verify.py` validates `diagnostics/manifest.json` (file count, byte sizes, SHA-256 digests, aggregate `manifest_sha256`, no symlinks or unlisted/missing files), parses every JSONL trace referenced by `summary.json` and `paired.json`, confirms line counts equal `full_trace_events`, and checks for secret-canary leaks.
- **Traces:** each measured `default` cell from `cc50470` uploaded `16` verified trace refs, and each measured `forge` cell from `cc50470` uploaded `24` verified trace refs (`16` matrix + `8` paired). For unsupported Forge targets, distinguish the historic `cc50470` failed artifact (`windows-arm64-forge` in run [`51990552313`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/51990552313): `UPSTREAM_UNSUPPORTED`, `files=16`, `traces=0`, `issues=0`) from the current `1ad09ce` skip evidence artifacts (`windows-arm64-forge` [`52001717955`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001717955) and `macos-intel-forge` [`52001724492`](https://github.com/iamwatchdogs/stash-sqlite-lab/actions/runs/52001724492): each `SKIPPED`, `files=1`, `traces=0`, `issues=0`).
- **Debugger probe limits (`diagnostics/after.json`):** post-run probes succeeded (`exit_code=0`) with `gdb` on Linux x64/ARM64, `lldb` on macOS ARM64, and `cdb` on Windows x64/ARM64 (`default`). On `macos-intel-default`, `lldb` version probing timed out after `10 s` so the probe reported `unavailable`. On Windows ARM64, `gdb` targets `x86_64-w64-mingw32` and is intentionally rejected as an architecture mismatch in favor of `cdb`. On the historic `cc50470` `windows-arm64-forge` run (`51990552313`), no executable was built so the probe reported `unavailable`; on the current `1ad09ce` skip runs (`52001717955`, `52001724492`), post-run diagnostics were skipped so no `after.json` probe ran.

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
- **Durability and residue (H4):** `normal` halved save p95 (`165.00` → `81.71 µs`); `checkpoint` (`TRUNCATE` after seed and every save) kept WAL at `0` bytes at `537.42 µs` save p95 (with `100` saves triggering checkpoints totaling `17.20 ms` and `0` busy events; seed checkpoint truncated `10,295,912` WAL bytes). In the concurrent-reader probe, every WAL variant allowed the writer (`73–250 µs`) while `rollback` failed with `database is locked` after `63.20 ms`. In the deleted ordinary-canary probe, `baseline` kept 7 raw byte hits after delete (WAL), 4 after checkpoint (DB), 4 after FTS `optimize` (DB), and 0 after `VACUUM`; `secure` (`secure_delete=ON`) kept 5 after delete (WAL), 2 after checkpoint (DB), and 0 after FTS `optimize` and `VACUUM`; `rollback` kept 4 in the DB until `VACUUM`. Secret markers passed residue checks in all variants; neither mode guarantees erasure of historical copies.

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

## Interpretation caveats and Stash budgets

- **Small samples and single observations:** CI variant profiles run `30` samples on hot paths (`list`, `common`, `short`, `rare`, `open`, `save`), `n=5` for warm reopen, `n=3` for unlock and private search, and `n=1` for `seed`, `reopen_first`, `backup`, and `restore` (`n=5` backups per stress mode). Single-run backup/restore ratios and tail spikes can swing sharply on virtualized runners.
- **Host load and heterogeneity:** GitHub-hosted runners share underlying hardware and land on varying CPU/disk SKUs even under the same runner label (e.g., `linux-x64` AMD EPYC on Azure vs. Intel Xeon on AWS KVM; `windows-x64` Intel Xeon vs. AMD EPYC). The Apple M2 runs were collected on a busy development machine.
- **Actor cancellation and read throughput:** In the three `actor_*` stress modes, `latest_gen` advances every iteration while queued reads run asynchronously on `2` reader threads. In CI (`100` iters), `read_completed` was `10–136` (`actor_eager_whole`), `12–136` (`actor_eager_incremental`), and `9–12` (`actor_coalesced_whole`) with `64–191` stale rejections; in the `3,000`-iter Apple M2 run, `read_completed=10` and `stale_reads_rejected=5990` (vs. `3,000` in serial). Actor `read_latency` therefore reflects far fewer completed reads than serial.
- **RSS snapshots vs. true peak:** `memory-stats` `physical_mem` reports point-in-time RSS including allocator history, not an OS high-water peak RSS. In `stress`, all four modes execute sequentially in one process, so each mode's `rss_start_bytes` inherits the prior mode's allocator footprint.
- **Privacy limitations:** A four-digit synthetic PIN provides limited local privacy only. There is no claim of offline brute-force resistance or forensic erasure: in the canary probe, `baseline` still had raw hits until `VACUUM` (`7, 4, 4, 0`), while `secure_delete=ON` reached `0` observed hits after FTS `optimize` (`5, 2, 0, 0`). Even so, `secure_delete=ON` provides no guaranteed erase because WAL files before checkpoint, backups, snapshots, and OS/filesystem/storage copies are outside SQLite's reach.
- **Process kills, not power loss:** Child-process kills (`tests/crash.rs`) and stress runs do not model hardware power loss, disk-cache flush failures, or storage controller faults.
- **Stash acceptance budgets (not fully covered here):** target budgets are `list < 50 ms`, `open < 20 ms`, `common` p95 `< 100 ms` (hard `150 ms`), 10k `cold < 500 ms` / `warm < 250 ms`, app binary `5–15 MB` (max `25 MB`), idle RAM after `60 s` `60–120 MB` (max `180 MB`), `30 m` growth `< 10 MB` (max `25 MB`), and idle CPU `≤ 0.3%` (max `1%`). Headless 10k baseline latencies and stripped lab binaries (`2.52–3.26 MB`) sit comfortably inside the query, open, warm-reopen, and binary budgets (at 50k rows, `macos-intel-default` `common` p95 `109.95 ms` exceeded the `100 ms` soft target but stayed under `150 ms`), **but this lab includes no GUI, no true cold-disk pass, no idle-after-60 s measurement, and no 30-minute soak test.**
