"""Run counterbalanced paired Forge vs default LLVM comparisons on one runner."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import statistics
import sys
from pathlib import Path

if __package__:
    from . import common
else:
    import common

ROUNDS = ["AB", "BA", "BA", "AB"]
ARM_MAP = {"A": "forge", "B": "default"}
PROFILE_ARGS = ["10000", "100", "baseline"]
STRESS_ARGS = ["100", "2000"]
PROFILE_PHASES = [
    "seed",
    "reopen_first",
    "warm",
    "list",
    "common",
    "short",
    "rare",
    "open",
    "save",
    "unlock",
    "private",
    "backup",
    "restore",
]
STRESS_LATENCIES = [
    "save_latency",
    "save_during_backup_latency",
    "read_latency",
    "backup_latency",
]
PARITY_FIELDS = ("sqlite", "settings", "dest_settings", "list_plan", "search_plan", "short_plan")


def sha256_file(path: Path) -> str | None:
    """Compute hex SHA-256 of a regular file, or None on error."""
    if not path.is_file():
        return None
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def binary_info(path: Path) -> dict:
    """Return existence, byte size, and SHA-256 metadata for a binary."""
    exists = path.is_file()
    return {
        "path": str(path),
        "exists": exists,
        "bytes": common.binary_size(path) if exists else None,
        "sha256": sha256_file(path) if exists else None,
    }


def clean_default_env(target_dir: Path, *, toolchain: str, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build an isolated environment for the offline default LLVM rebuild."""
    env = os.environ.copy() if base_env is None else base_env.copy()
    for key in list(env):
        if key.startswith("FORGE_") or key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
            env.pop(key, None)
    forge_bin = (Path.home() / ".forge" / "bin").resolve()
    cargo_bin = Path.home() / ".cargo" / "bin"
    parts: list[str] = []
    if cargo_bin.is_dir():
        parts.append(str(cargo_bin))
    for entry in env.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        try:
            if Path(entry).resolve() == forge_bin:
                continue
        except OSError:
            pass
        if entry not in parts:
            parts.append(entry)
    env["PATH"] = os.pathsep.join(parts)
    env["RUSTUP_TOOLCHAIN"] = toolchain
    env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def clean_trial_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return env with FORGE_* variables stripped for running compiled binaries."""
    env = os.environ.copy() if base_env is None else base_env.copy()
    for key in list(env):
        if key.startswith("FORGE_"):
            env.pop(key, None)
    return env


def extract_profile_metrics(parsed: dict, wall_s: float) -> dict:
    """Extract comparable summary metrics from stash-sqlite-lab JSON output."""
    phases = {}
    for phase in PROFILE_PHASES:
        block = parsed.get(phase)
        if isinstance(block, dict):
            phases[phase] = {k: block.get(k) for k in ("n", "p50_us", "p95_us", "p99_us", "ops_s")}
    return {
        "wall_duration_s": wall_s,
        "sqlite": parsed.get("sqlite"),
        "settings": parsed.get("settings"),
        "dest_settings": parsed.get("dest_settings"),
        "list_plan": parsed.get("list_plan"),
        "search_plan": parsed.get("search_plan"),
        "short_plan": parsed.get("short_plan"),
        "rss_start": parsed.get("rss_start"),
        "rss_end": parsed.get("rss_end"),
        "rss_peak_after_probes": parsed.get("rss_peak_after_probes"),
        "phases": phases,
    }


def extract_stress_metrics(parsed: dict, wall_s: float) -> dict:
    """Extract comparable mode and latency metrics from stress JSON output."""
    modes = {}
    scalar_fields = (
        "elapsed_ms",
        "throughput_ops_s",
        "rss_start_bytes",
        "rss_end_bytes",
        "db_bytes",
        "wal_bytes",
        "save_attempts",
        "save_writes",
        "lost_writes",
        "stale_delivered",
        "revoked_delivered",
        "final_text_verified",
        "fts_consistent",
        "integrity_ok",
        "backup_restore_verified",
        "residue_ok",
        "instance_lock_verified",
    )
    for entry in parsed.get("modes") or []:
        if not isinstance(entry, dict) or "mode" not in entry:
            continue
        mode_info = {k: entry.get(k) for k in scalar_fields}
        for lat in STRESS_LATENCIES:
            lb = entry.get(lat)
            if isinstance(lb, dict):
                mode_info[lat] = {k: lb.get(k) for k in ("count", "p50_us", "p95_us", "p99_us", "max_us")}
        modes[entry["mode"]] = mode_info
    return {
        "wall_duration_s": wall_s,
        "sqlite_version": parsed.get("sqlite_version"),
        "iterations": parsed.get("iterations"),
        "seed_rows": parsed.get("seed_rows"),
        "comparison": parsed.get("comparison"),
        "modes": modes,
    }


def check_parity(trials: list[dict]) -> dict:
    """Verify SQLite version, pragmas, and query plans match across all trials."""
    mismatches: list[str] = []
    reference: dict | None = None
    checked_profile = 0
    checked_stress = 0

    for t in trials:
        tag = f"r{t['round']}_{t['order']}_{t['arm']}"
        prof_raw = (t.get("profile") or {}).get("raw")
        if isinstance(prof_raw, dict):
            checked_profile += 1
            snap = {k: prof_raw.get(k) for k in PARITY_FIELDS}
            if reference is None:
                reference = {"source": tag, **snap}
            else:
                for k in PARITY_FIELDS:
                    if snap.get(k) != reference.get(k):
                        mismatches.append(f"{tag} profile.{k} differs from {reference['source']}")

        stress_raw = (t.get("stress") or {}).get("raw")
        if isinstance(stress_raw, dict):
            checked_stress += 1
            sv = stress_raw.get("sqlite_version")
            if reference is None:
                reference = {"source": tag, "sqlite": sv}
            elif sv != reference.get("sqlite"):
                mismatches.append(
                    f"{tag} stress.sqlite_version ({sv}) != {reference['source']} sqlite ({reference.get('sqlite')})"
                )

    return {
        "ok": checked_profile > 0 and checked_stress > 0 and not mismatches,
        "checked_profile_trials": checked_profile,
        "checked_stress_trials": checked_stress,
        "reference": reference,
        "mismatches": mismatches,
    }


def summarize_ratio_pairs(pairs: list[dict]) -> dict | None:
    """Compute per-round forge/default ratios and median/min/max summaries."""
    valid = []
    for p in pairs:
        fv = p.get("forge")
        dv = p.get("default")
        if (
            isinstance(fv, (int, float))
            and not isinstance(fv, bool)
            and isinstance(dv, (int, float))
            and not isinstance(dv, bool)
            and dv != 0
        ):
            valid.append({
                "round": p["round"],
                "order": p["order"],
                "forge": fv,
                "default": dv,
                "ratio": round(fv / dv, 6),
            })
    if not valid:
        return None
    ratios = [x["ratio"] for x in valid]
    return {
        "n": len(valid),
        "forge_median": round(statistics.median(x["forge"] for x in valid), 6),
        "default_median": round(statistics.median(x["default"] for x in valid), 6),
        "ratio_median": round(statistics.median(ratios), 6),
        "ratio_min": round(min(ratios), 6),
        "ratio_max": round(max(ratios), 6),
        "per_round": valid,
    }


def pair_metric(by_round: dict[int, dict[str, dict]], getter) -> dict | None:
    """Pair forge and default trials within each round and summarize their ratio."""
    pairs = []
    for r_idx in sorted(by_round):
        arms = by_round[r_idx]
        ft = arms.get("forge")
        dt = arms.get("default")
        if ft and dt:
            pairs.append({
                "round": r_idx,
                "order": ft["order"],
                "forge": getter(ft),
                "default": getter(dt),
            })
    return summarize_ratio_pairs(pairs)


def compute_ratios(trials: list[dict], binaries: dict) -> dict:
    """Compute paired Forge/default ratios for binary sizes, profile, and stress."""
    by_round: dict[int, dict[str, dict]] = {}
    for t in trials:
        by_round.setdefault(t["round"], {})[t["arm"]] = t

    bin_ratios = {}
    for bname in ("stash-sqlite-lab", "stress"):
        fb = ((binaries.get("forge") or {}).get(bname) or {}).get("bytes")
        db = ((binaries.get("default") or {}).get(bname) or {}).get("bytes")
        ratio = round(fb / db, 6) if isinstance(fb, int) and isinstance(db, int) and db > 0 else None
        bin_ratios[bname] = {"forge_bytes": fb, "default_bytes": db, "ratio_forge_over_default": ratio}

    profile_ratios = {
        "wall_duration_s": pair_metric(by_round, lambda t: (t.get("profile") or {}).get("duration_s")),
        "rss_start": pair_metric(by_round, lambda t: ((t.get("profile") or {}).get("metrics") or {}).get("rss_start")),
        "rss_end": pair_metric(by_round, lambda t: ((t.get("profile") or {}).get("metrics") or {}).get("rss_end")),
        "rss_peak_after_probes": pair_metric(
            by_round, lambda t: ((t.get("profile") or {}).get("metrics") or {}).get("rss_peak_after_probes")
        ),
        "phases": {},
    }
    for phase in PROFILE_PHASES:
        p95 = pair_metric(by_round, lambda t, ph=phase: (((t.get("profile") or {}).get("metrics") or {}).get("phases") or {}).get(ph, {}).get("p95_us"))
        ops = pair_metric(by_round, lambda t, ph=phase: (((t.get("profile") or {}).get("metrics") or {}).get("phases") or {}).get(ph, {}).get("ops_s"))
        if p95 or ops:
            profile_ratios["phases"][phase] = {"p95_us": p95, "ops_s": ops}

    mode_names: list[str] = []
    for t in trials:
        for m in ((t.get("stress") or {}).get("metrics") or {}).get("modes") or {}:
            if m not in mode_names:
                mode_names.append(m)

    stress_ratios = {
        "wall_duration_s": pair_metric(by_round, lambda t: (t.get("stress") or {}).get("duration_s")),
        "modes": {},
    }
    for mode in mode_names:
        m_entry = {}
        for scalar in ("elapsed_ms", "throughput_ops_s", "rss_start_bytes", "rss_end_bytes"):
            stat = pair_metric(by_round, lambda t, md=mode, sc=scalar: ((((t.get("stress") or {}).get("metrics") or {}).get("modes") or {}).get(md) or {}).get(sc))
            if stat:
                m_entry[scalar] = stat
        for lat in STRESS_LATENCIES:
            stat = pair_metric(by_round, lambda t, md=mode, lt=lat: (((((t.get("stress") or {}).get("metrics") or {}).get("modes") or {}).get(md) or {}).get(lt) or {}).get("p95_us"))
            if stat:
                m_entry[f"{lat}_p95_us"] = stat
        if m_entry:
            stress_ratios["modes"][mode] = m_entry

    return {
        "definition": "forge / default paired within each round (rounds: AB BA BA AB)",
        "binary_sizes": bin_ratios,
        "profile": profile_ratios,
        "stress": stress_ratios,
    }


def _ratio_row(name: str, stat: dict) -> str:
    return (
        f"| `{name}` | {stat['n']} | {common.fmt_num(stat['forge_median'])} | "
        f"{common.fmt_num(stat['default_median'])} | {common.fmt_num(stat['ratio_median'])} | "
        f"{common.fmt_num(stat['ratio_min'])}–{common.fmt_num(stat['ratio_max'])} |"
    )


def write_step_summary(report: dict, *, platform_name: str) -> None:
    """Append a Markdown summary of the paired comparison to GITHUB_STEP_SUMMARY."""
    db = report.get("default_build") or {}
    lines = [
        f"## {platform_name} / Paired Forge vs Default — {report['status'].upper()}",
        "",
        f"- Extra default LLVM build: `{db.get('cmd', '-')}` -> `{db.get('status', '-')}` "
        f"({common.fmt_num(db.get('duration_s'))} s, fresh `CARGO_TARGET_DIR`, not directly comparable to primary build)",
        f"- Rounds: `{', '.join(ROUNDS)}` (`A=forge`, `B=default`), same runner",
        f"- Profile args: `{' '.join(PROFILE_ARGS)}` | Stress args: `{' '.join(STRESS_ARGS)}`",
        f"- Window: `{report.get('start_utc', '-')}` -> `{report.get('end_utc', '-')}`",
        f"- Load proxy: before `{common.fmt_load(report.get('load_before'))}`, after `{common.fmt_load(report.get('load_after'))}`",
        "",
        "### Binary Sizes & Hashes",
        "",
        "| Binary | Forge bytes | Default bytes | Forge/Default | Forge SHA-256 (12) | Default SHA-256 (12) |",
        "|---|---:|---:|---:|---|---|",
    ]
    bins = (report.get("ratios") or {}).get("binary_sizes") or {}
    bin_info = report.get("binaries") or {}
    for bname in ("stash-sqlite-lab", "stress"):
        br = bins.get(bname) or {}
        fsha = (((bin_info.get("forge") or {}).get(bname) or {}).get("sha256") or "-")[:12]
        dsha = (((bin_info.get("default") or {}).get(bname) or {}).get("sha256") or "-")[:12]
        lines.append(
            f"| `{bname}` | {common.fmt_bytes(br.get('forge_bytes'))} | {common.fmt_bytes(br.get('default_bytes'))} | "
            f"{common.fmt_num(br.get('ratio_forge_over_default'))} | `{fsha}` | `{dsha}` |"
        )
    lines.append("")

    parity = report.get("parity") or {}
    ref = parity.get("reference") or {}
    lines.extend([
        "### Settings Parity",
        "",
        f"- Parity OK: `{parity.get('ok')}` (profile trials checked={parity.get('checked_profile_trials', 0)}, "
        f"stress trials checked={parity.get('checked_stress_trials', 0)}, SQLite=`{ref.get('sqlite', '-')}`)",
    ])
    lines.extend(f"- Mismatch: {mm}" for mm in parity.get("mismatches") or [])
    lines.append("")

    trials = report.get("trials") or []
    if trials:
        lines.extend([
            "### Counterbalanced Trials",
            "",
            "| Round | Order | Arm | Profile s | Profile status | Stress s | Stress status | Load before (prof) |",
            "|---:|---|---|---:|---|---:|---|---|",
        ])
        for t in trials:
            pr = t.get("profile") or {}
            st = t.get("stress") or {}
            lines.append(
                f"| {t['round']} | `{t['order']}` | `{t['arm']}` | "
                f"{common.fmt_num(pr.get('duration_s'))} | `{pr.get('status', '-')}` | "
                f"{common.fmt_num(st.get('duration_s'))} | `{st.get('status', '-')}` | "
                f"`{common.fmt_load(pr.get('load_before'))}` |"
            )
        lines.append("")

    prof_r = (report.get("ratios") or {}).get("profile") or {}
    lines.extend([
        "### Profile Paired Ratios (Forge / Default)",
        "",
        "| Metric | n | Forge median | Default median | Ratio median | Ratio range |",
        "|---|---:|---:|---:|---:|---|",
    ])
    for key in ("wall_duration_s", "rss_start", "rss_end", "rss_peak_after_probes"):
        if prof_r.get(key):
            lines.append(_ratio_row(key, prof_r[key]))
    for phase, pstats in (prof_r.get("phases") or {}).items():
        for field in ("p95_us", "ops_s"):
            if pstats.get(field):
                lines.append(_ratio_row(f"{phase}.{field}", pstats[field]))
    lines.append("")

    stress_r = (report.get("ratios") or {}).get("stress") or {}
    if stress_r.get("modes") or stress_r.get("wall_duration_s"):
        lines.extend([
            "### Stress Paired Ratios (Forge / Default)",
            "",
            "| Metric | n | Forge median | Default median | Ratio median | Ratio range |",
            "|---|---:|---:|---:|---:|---|",
        ])
        if stress_r.get("wall_duration_s"):
            lines.append(_ratio_row("wall_duration_s", stress_r["wall_duration_s"]))
        for mode, mstats in (stress_r.get("modes") or {}).items():
            for field, s in mstats.items():
                lines.append(_ratio_row(f"{mode}.{field}", s))
        lines.append("")

    if report.get("errors"):
        lines.extend(["### Errors", ""])
        lines.extend(f"- {err}" for err in report["errors"])
        lines.append("")

    common.append_github_summary(lines)


def _run_trial_step(
    label: str,
    cmd: list[str],
    *,
    env: dict[str, str],
    results_dir: Path,
    extractor,
    commands: list[dict],
    errors: list[str],
) -> dict:
    res = common.run_cmd(label, cmd, results_dir=results_dir, env=env, timeout=600, tag="paired")
    commands.append(common.command_record(res))
    raw, parse_err = common.parse_json_stdout(res)
    ok = res["returncode"] == 0 and parse_err is None
    if not ok:
        reason = parse_err or f"rc={res['returncode']}"
        errors.append(f"{label} failed: {reason}")
    return {
        "status": "ok" if ok else "failed",
        "returncode": res["returncode"],
        "start_utc": res["start_utc"],
        "end_utc": res["end_utc"],
        "duration_s": res["duration_s"],
        "load_before": res["load_before"],
        "load_after": res["load_after"],
        "parse_error": parse_err,
        "stdout_log": res["stdout_log"],
        "stderr_log": res["stderr_log"],
        "metrics": extractor(raw, res["duration_s"]) if isinstance(raw, dict) else None,
        "raw": raw,
    }


def main() -> int:
    """Rebuild default LLVM offline, run paired trials, write paired.json."""
    toolchain = os.environ.get("RUSTUP_TOOLCHAIN", common.DEFAULT_TOOLCHAIN)
    platform_name = os.environ["CELL_PLATFORM_NAME"]
    runner_os_label = os.environ["CELL_RUNNER_OS"]
    family = os.environ["CELL_FAMILY"]
    results_dir = Path(os.environ["RESULTS_DIR"])
    runner_temp = Path(os.environ.get("RUNNER_TEMP", str(results_dir.parent)))
    repo_root = Path.cwd()
    ext = common.exe_ext(family)

    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "logs").mkdir(parents=True, exist_ok=True)

    default_target = runner_temp / f"paired-default-target-{platform_name}"
    forge_lab = repo_root / "target" / "release" / f"stash-sqlite-lab{ext}"
    forge_stress = repo_root / "target" / "release" / f"stress{ext}"
    default_lab = default_target / "release" / f"stash-sqlite-lab{ext}"
    default_stress = default_target / "release" / f"stress{ext}"

    errors: list[str] = []
    commands: list[dict] = []
    trials: list[dict] = []
    report: dict = {
        "schema_version": 1,
        "platform": platform_name,
        "runner_os": runner_os_label,
        "family": family,
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "toolchain": toolchain,
        "start_utc": common.utc_now(),
        "end_utc": None,
        "load_before": common.get_load_proxy(),
        "load_after": None,
        "status": "failed",
        "design": {
            "rounds": ROUNDS,
            "arm_map": ARM_MAP,
            "profile_args": PROFILE_ARGS,
            "stress_args": STRESS_ARGS,
        },
        "default_build": {
            "status": "skipped",
            "target_dir": str(default_target),
            "comparability_note": (
                "Extra offline default LLVM build into a distinct fresh CARGO_TARGET_DIR in runner.temp; "
                "duration captured for reference only and not directly comparable to the primary build."
            ),
        },
        "binaries": {},
        "parity": {"ok": False, "checked_profile_trials": 0, "checked_stress_trials": 0, "mismatches": []},
        "trials": trials,
        "ratios": {},
        "commands": commands,
        "errors": errors,
    }

    try:
        build_env = clean_default_env(default_target, toolchain=toolchain)
        cargo_exe = shutil.which("cargo", path=build_env.get("PATH"))
        if not cargo_exe:
            errors.append("cargo not found on PATH for extra default LLVM build")
        else:
            if default_target.exists():
                shutil.rmtree(default_target)
            default_target.mkdir(parents=True, exist_ok=True)

            r_rustc = common.run_cmd("paired_default_rustc_vv", ["rustc", f"+{toolchain}", "-vV"], results_dir=results_dir, cwd=repo_root, env=build_env, timeout=60, tag="paired")
            commands.append(common.command_record(r_rustc))

            r_cargo_ver = common.run_cmd("paired_default_cargo_version", [cargo_exe, f"+{toolchain}", "--version"], results_dir=results_dir, cwd=repo_root, env=build_env, timeout=60, tag="paired")
            commands.append(common.command_record(r_cargo_ver))

            build_cmd = [cargo_exe, f"+{toolchain}", "build", "--release", "--locked", "--offline"]
            r_build = common.run_cmd("paired_default_build_release_offline", build_cmd, results_dir=results_dir, cwd=repo_root, env=build_env, timeout=1200, tag="paired")
            commands.append(common.command_record(r_build))
            timings_info = common.collect_cargo_timings(default_target, results_dir / "cargo-timings-paired-default", results_dir)

            report["default_build"].update({
                "status": "ok" if r_build["returncode"] == 0 else "failed",
                "cmd": f"cargo +{toolchain} build --release --locked --offline",
                "returncode": r_build["returncode"],
                "start_utc": r_build["start_utc"],
                "end_utc": r_build["end_utc"],
                "duration_s": r_build["duration_s"],
                "load_before": r_build["load_before"],
                "load_after": r_build["load_after"],
                "rustc_vv": r_rustc["stdout"].strip() if r_rustc["returncode"] == 0 else None,
                "cargo_version": r_cargo_ver["stdout"].strip() if r_cargo_ver["returncode"] == 0 else None,
                "stdout_log": r_build["stdout_log"],
                "stderr_log": r_build["stderr_log"],
                **timings_info,
            })
            if r_build["returncode"] != 0:
                errors.append(f"cargo +{toolchain} build --release --locked --offline failed (rc={r_build['returncode']})")

        report["binaries"] = {
            "forge": {"stash-sqlite-lab": binary_info(forge_lab), "stress": binary_info(forge_stress)},
            "default": {"stash-sqlite-lab": binary_info(default_lab), "stress": binary_info(default_stress)},
        }
        for arm, bdict in report["binaries"].items():
            for info in bdict.values():
                if not info["exists"]:
                    errors.append(f"missing {arm} binary: {info['path']}")

        if (
            report["default_build"]["status"] == "ok"
            and forge_lab.is_file()
            and forge_stress.is_file()
            and default_lab.is_file()
            and default_stress.is_file()
        ):
            trial_env = clean_trial_env()
            bins = {"forge": (forge_lab, forge_stress), "default": (default_lab, default_stress)}
            for r_idx, order in enumerate(ROUNDS, start=1):
                for s_idx, code in enumerate(order, start=1):
                    arm = ARM_MAP[code]
                    lab_bin, stress_bin = bins[arm]
                    prefix = f"paired_r{r_idx}_{order}_s{s_idx}_{arm}"
                    profile_entry = _run_trial_step(
                        f"{prefix}_profile", [str(lab_bin), *PROFILE_ARGS],
                        env=trial_env, results_dir=results_dir,
                        extractor=extract_profile_metrics, commands=commands, errors=errors,
                    )
                    stress_entry = _run_trial_step(
                        f"{prefix}_stress", [str(stress_bin), *STRESS_ARGS],
                        env=trial_env, results_dir=results_dir,
                        extractor=extract_stress_metrics, commands=commands, errors=errors,
                    )
                    trials.append({
                        "round": r_idx,
                        "order": order,
                        "slot": s_idx,
                        "arm_code": code,
                        "arm": arm,
                        "profile": profile_entry,
                        "stress": stress_entry,
                    })

            parity = check_parity(trials)
            report["parity"] = parity
            if not parity["ok"]:
                if parity["mismatches"]:
                    errors.extend(f"parity mismatch: {m}" for m in parity["mismatches"])
                else:
                    errors.append("parity check failed: missing profile or stress trial JSON")

        report["ratios"] = compute_ratios(trials, report["binaries"])
        report["status"] = "ok" if not errors else "failed"
    except Exception as exc:
        msg = f"Unhandled paired runner error: {type(exc).__name__}: {exc}"
        errors.append(msg)
        report["status"] = "failed"
        print(msg, file=sys.stderr, flush=True)
    finally:
        report["end_utc"] = common.utc_now()
        report["load_after"] = common.get_load_proxy()
        (results_dir / "paired.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        try:
            write_step_summary(report, platform_name=platform_name)
        except Exception as exc:
            print(f"[paired] failed to write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr, flush=True)

    if errors:
        print("\n=== PAIRED COMPARISON FAILURES ===", file=sys.stderr, flush=True)
        for err in errors:
            print(f"- {err}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
